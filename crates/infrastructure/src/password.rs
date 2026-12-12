//! Argon2id password hashing outside the Tokio worker threads.

use std::{sync::Arc, time::Duration};

use anyhow::{Result, anyhow, ensure};
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{
        Error as PasswordHashError, PasswordHasher, PasswordVerifier, phc::PasswordHash,
    },
};
use smartcard_domain::iam::Password;
use tokio::{
    sync::{OnceCell, Semaphore},
    task,
    time::{Instant, timeout_at},
};

use crate::crypto::SecretToken;

/// OWASP minimum memory cost for Argon2id: 19 MiB.
pub const OWASP_MIN_MEMORY_KIB: u32 = 19 * 1024;

/// OWASP minimum iteration count with 19 MiB.
pub const OWASP_MIN_ITERATIONS: u32 = 2;

const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ITERATIONS: u32 = 10;
const MAX_PARALLELISM: u32 = 8;
const MAX_CONCURRENCY: usize = 64;

/// Argon2id cost parameters and execution limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHashingConfig {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,

    /// Maximum number of simultaneous hash computations.
    pub max_concurrency: usize,

    /// Deadline covering queueing and computation.
    pub timeout: Duration,
}

impl PasswordHashingConfig {
    /// Starting point validated in LOT-04: m=19 MiB, t=2, p=1.
    pub fn owasp_minimum() -> Self {
        Self {
            memory_kib: OWASP_MIN_MEMORY_KIB,
            iterations: OWASP_MIN_ITERATIONS,
            parallelism: 1,
            max_concurrency: 4,
            timeout: Duration::from_secs(10),
        }
    }

    /// Rejects parameters below the OWASP minimum or above sane limits.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (OWASP_MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.memory_kib),
            "ARGON2_MEMORY_KIB must be between 19456 and 1048576"
        );

        ensure!(
            (OWASP_MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations),
            "ARGON2_ITERATIONS must be between 2 and 10"
        );

        ensure!(
            (1..=MAX_PARALLELISM).contains(&self.parallelism),
            "ARGON2_PARALLELISM must be between 1 and 8"
        );

        ensure!(
            (1..=MAX_CONCURRENCY).contains(&self.max_concurrency),
            "ARGON2_MAX_CONCURRENCY must be between 1 and 64"
        );

        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(30)).contains(&self.timeout),
            "ARGON2_TIMEOUT_SECS must be between 1 and 30"
        );

        self.params().map(|_| ())
    }

    fn params(&self) -> Result<Params> {
        Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|_| anyhow!("Invalid Argon2id parameters"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordHashingError {
    #[error("password hashing deadline exceeded")]
    Timeout,

    #[error("password hashing failed")]
    Failed,
}

/// Hashes and verifies passwords with Argon2id.
///
/// Computations run on Tokio's blocking pool. A semaphore bounds the
/// number of simultaneous computations so that a burst of requests
/// cannot exhaust memory (each hash allocates `memory_kib`).
#[derive(Clone)]
pub struct Argon2idHasher {
    params: Params,
    permits: Arc<Semaphore>,
    timeout: Duration,

    /// PHC prefix of hashes created with the current parameters.
    current_prefix: Arc<str>,

    /// Hash of a random secret, verified when an account has no hash,
    /// so unknown accounts cost the same time as known ones.
    dummy_hash: Arc<OnceCell<String>>,
}

impl Argon2idHasher {
    pub fn new(config: &PasswordHashingConfig) -> Result<Self> {
        config.validate()?;

        Ok(Self {
            params: config.params()?,
            permits: Arc::new(Semaphore::new(config.max_concurrency)),
            timeout: config.timeout,
            current_prefix: format!(
                "$argon2id$v=19$m={},t={},p={}$",
                config.memory_kib, config.iterations, config.parallelism
            )
            .into(),
            dummy_hash: Arc::new(OnceCell::new()),
        })
    }

    /// Reports whether a stored hash uses outdated parameters.
    ///
    /// Callers rehash opportunistically after a successful verification.
    pub fn needs_rehash(&self, stored_hash: &str) -> bool {
        !stored_hash.starts_with(&*self.current_prefix)
    }

    /// Verifies a password, or burns equivalent time when the account
    /// has no usable hash. A missing hash always returns `false`.
    pub async fn verify_or_dummy(
        &self,
        password: &str,
        stored_hash: Option<&str>,
    ) -> Result<bool, PasswordHashingError> {
        match stored_hash {
            Some(stored) => self.verify(password, stored).await,

            None => {
                let dummy = self.dummy_hash().await?;

                self.verify(password, &dummy).await.map(|_| false)
            }
        }
    }

    async fn dummy_hash(&self) -> Result<String, PasswordHashingError> {
        self.dummy_hash
            .get_or_try_init(|| async {
                let secret = SecretToken::generate().map_err(|_| PasswordHashingError::Failed)?;

                self.hash_secret(secret.expose_secret().to_owned()).await
            })
            .await
            .cloned()
    }

    /// Returns a PHC string such as `$argon2id$v=19$m=19456,t=2,p=1$...`.
    pub async fn hash(&self, password: &Password) -> Result<String, PasswordHashingError> {
        self.hash_secret(password.expose_secret().to_owned()).await
    }

    /// Hashes a secret that is not checked against the password policy.
    ///
    /// Only for rehashing an existing password after a successful
    /// verification: the policy applies when a password is chosen.
    pub(crate) async fn hash_raw(&self, secret: &str) -> Result<String, PasswordHashingError> {
        self.hash_secret(secret.to_owned()).await
    }

    async fn hash_secret(&self, secret: String) -> Result<String, PasswordHashingError> {
        let params = self.params.clone();

        self.run(move || {
            // A random salt is generated by the library (`getrandom` feature).
            let hash: PasswordHash = argon2id(params)
                .hash_password(secret.as_bytes())
                .map_err(|_| PasswordHashingError::Failed)?;

            Ok(hash.to_string())
        })
        .await
    }

    /// Verifies a password against a stored PHC string.
    ///
    /// The parameters embedded in the PHC string are used, so hashes
    /// created with older parameters remain verifiable.
    pub async fn verify(
        &self,
        password: &str,
        stored_hash: &str,
    ) -> Result<bool, PasswordHashingError> {
        let secret = password.to_owned();
        let stored = stored_hash.to_owned();
        let params = self.params.clone();

        self.run(move || {
            let hasher = argon2id(params);

            match PasswordVerifier::<str>::verify_password(
                &hasher,
                secret.as_bytes(),
                stored.as_str(),
            ) {
                Ok(()) => Ok(true),
                Err(PasswordHashError::PasswordInvalid) => Ok(false),
                Err(_) => Err(PasswordHashingError::Failed),
            }
        })
        .await
    }

    /// Runs a blocking computation under the concurrency limit.
    async fn run<T, F>(&self, operation: F) -> Result<T, PasswordHashingError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, PasswordHashingError> + Send + 'static,
    {
        let deadline = Instant::now() + self.timeout;

        let permit = timeout_at(deadline, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| PasswordHashingError::Timeout)?
            .map_err(|_| PasswordHashingError::Failed)?;

        let computation = task::spawn_blocking(move || {
            // The permit is released only when the computation ends,
            // even if the caller stopped waiting.
            let _permit = permit;

            operation()
        });

        match timeout_at(deadline, computation).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(PasswordHashingError::Failed),
            Err(_) => Err(PasswordHashingError::Timeout),
        }
    }
}

fn argon2id(params: Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

#[cfg(test)]
mod tests {
    use smartcard_domain::iam::EmailAddress;

    use super::*;

    fn password(value: &str) -> Password {
        let email = EmailAddress::parse("user@example.org").unwrap();

        Password::new(value.to_owned(), &email).unwrap()
    }

    #[test]
    fn accepts_owasp_minimum() {
        assert!(PasswordHashingConfig::owasp_minimum().validate().is_ok());
    }

    #[test]
    fn rejects_parameters_below_owasp_minimum() {
        let mut config = PasswordHashingConfig::owasp_minimum();
        config.memory_kib = OWASP_MIN_MEMORY_KIB - 1;
        assert!(config.validate().is_err());

        let mut config = PasswordHashingConfig::owasp_minimum();
        config.iterations = 1;
        assert!(config.validate().is_err());

        let mut config = PasswordHashingConfig::owasp_minimum();
        config.max_concurrency = 0;
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn saturation_is_bounded_by_the_deadline() {
        let mut config = PasswordHashingConfig::owasp_minimum();

        config.max_concurrency = 2;
        config.timeout = Duration::from_secs(1);

        let hasher = Argon2idHasher::new(&config).unwrap();

        // Every computation slot is busy: a new request waits for a
        // slot, then fails at its deadline instead of queueing forever.
        let busy = hasher.permits.clone().acquire_many_owned(2).await.unwrap();

        let started = Instant::now();
        let result = hasher.hash_raw("correct horse battery staple").await;

        assert!(matches!(result, Err(PasswordHashingError::Timeout)));
        assert!(started.elapsed() < Duration::from_secs(3));

        // The request that gave up holds no slot: once the busy slots
        // are released, every slot is available again. (A real hash is
        // not timed here: an unoptimized build running other Argon2id
        // tests in parallel can exceed this short deadline.)
        drop(busy);

        assert_eq!(hasher.permits.available_permits(), 2);
    }

    #[tokio::test]
    async fn hashes_with_argon2id_and_verifies() {
        let hasher = Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap();

        let hash = hasher
            .hash(&password("correct horse battery staple"))
            .await
            .unwrap();

        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(!hash.contains("horse"));

        assert!(
            hasher
                .verify("correct horse battery staple", &hash)
                .await
                .unwrap()
        );

        assert!(
            !hasher
                .verify("wrong horse battery staple", &hash)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn uses_a_unique_salt_per_hash() {
        let hasher = Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap();
        let value = password("correct horse battery staple");

        let first = hasher.hash(&value).await.unwrap();
        let second = hasher.hash(&value).await.unwrap();

        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn detects_outdated_parameters() {
        let hasher = Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap();

        let hash = hasher
            .hash(&password("correct horse battery staple"))
            .await
            .unwrap();

        assert!(!hasher.needs_rehash(&hash));

        let stronger = Argon2idHasher::new(&PasswordHashingConfig {
            iterations: 3,
            ..PasswordHashingConfig::owasp_minimum()
        })
        .unwrap();

        assert!(stronger.needs_rehash(&hash));

        // Older hashes stay verifiable with newer parameters.
        assert!(
            stronger
                .verify("correct horse battery staple", &hash)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn missing_hashes_never_verify() {
        let hasher = Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap();

        assert!(
            !hasher
                .verify_or_dummy("correct horse battery staple", None)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn malformed_stored_hashes_are_errors() {
        let hasher = Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap();

        assert_eq!(
            hasher.verify("whatever", "not-a-phc-string").await,
            Err(PasswordHashingError::Failed)
        );
    }
}
