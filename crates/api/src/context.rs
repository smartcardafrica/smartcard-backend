use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use sqlx::PgPool;

use crate::config::settings::Config;
use anyhow::Result;
use smartcard_infrastructure::{
    cards::CardBatches, database, iam::IamAccounts, password::Argon2idHasher,
};

/// Shared application state available to HTTP handlers.
#[derive(Clone)]
pub struct AppContext {
    inner: Arc<AppContextInner>,
}

struct AppContextInner {
    config: Config,
    ready: AtomicBool,
    database: Option<PgPool>,
    iam: Option<IamAccounts>,
    cards: Option<CardBatches>,
}

impl AppContext {
    /// Creates an isolated context for HTTP tests.
    ///
    /// The real application must use `with_database`.
    pub fn new(config: Config) -> Self {
        Self {
            inner: Arc::new(AppContextInner {
                config,
                ready: AtomicBool::new(false),
                database: None,
                iam: None,
                cards: None,
            }),
        }
    }

    /// Creates the runtime context with initialized PostgreSQL access.
    ///
    /// Builds the IAM account service from the validated configuration.
    pub fn with_database(config: Config, pool: PgPool) -> Result<Self> {
        let hasher = Argon2idHasher::new(&config.iam.password_hashing)?;

        let iam = IamAccounts::new(
            pool.clone(),
            hasher,
            config.crypto.envelope_keyring.clone(),
            config.crypto.mfa_keyring.clone(),
            config.crypto.lookup_key.clone(),
            config.iam.account_settings(),
        )?;
        let cards = CardBatches::new(
            pool.clone(),
            iam.clone(),
            config.crypto.nfc_keyring.clone(),
            config.cards.public_base_url.clone(),
        )?;

        Ok(Self {
            inner: Arc::new(AppContextInner {
                config,
                ready: AtomicBool::new(false),
                database: Some(pool),
                iam: Some(iam),
                cards: Some(cards),
            }),
        })
    }

    /// Returns the account service when PostgreSQL is available.
    pub fn iam(&self) -> Option<&IamAccounts> {
        self.inner.iam.as_ref()
    }

    /// Returns the card batch service when PostgreSQL is available.
    pub fn cards(&self) -> Option<&CardBatches> {
        self.inner.cards.as_ref()
    }

    /// Returns immutable application configuration.
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn database(&self) -> Option<&PgPool> {
        self.inner.database.as_ref()
    }

    /// Reports whether the application is ready to accept traffic.
    pub fn is_ready(&self) -> bool {
        self.inner.ready.load(Ordering::Acquire)
    }

    /// Updates the shared application readiness state.
    pub fn set_ready(&self, ready: bool) {
        self.inner.ready.store(ready, Ordering::Release);
    }

    /// Reports readiness using both lifecycle and PostgreSQL state.
    pub async fn check_readiness(&self) -> bool {
        if !self.is_ready() {
            return false;
        }

        let database_ready = match self.database() {
            Some(pool) => database::is_ready(pool, self.config().database.readiness_timeout).await,

            None => self.config().app.environment.is_testing(),
        };

        database_ready && self.is_ready()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_in_not_ready_state() {
        let context = AppContext::new(Config::for_testing());

        assert!(!context.is_ready());
    }

    #[test]
    fn shares_readiness_across_clones() {
        let context = AppContext::new(Config::for_testing());

        let cloned = context.clone();

        context.set_ready(true);

        assert!(cloned.is_ready());

        cloned.set_ready(false);

        assert!(!context.is_ready());
    }

    #[test]
    fn exposes_application_configuration() {
        let context = AppContext::new(Config::for_testing());

        assert_eq!(context.config().app.name, "smartcard-api");
    }

    #[tokio::test]
    async fn isolated_testing_context_supports_readiness() {
        let context = AppContext::new(Config::for_testing());

        context.set_ready(true);

        assert!(context.check_readiness().await);
    }

    #[tokio::test]
    async fn development_context_requires_database() {
        let mut config = Config::for_testing();

        config.app.environment = crate::config::environment::Environment::Development;

        let context = AppContext::new(config);

        context.set_ready(true);

        assert!(!context.check_readiness().await);
    }

    #[test]
    fn isolated_context_has_no_iam_service() {
        let context = AppContext::new(Config::for_testing());

        assert!(context.iam().is_none());
    }

    #[tokio::test]
    async fn database_context_builds_the_iam_service_with_its_own_keys() {
        // Never connects: building the service runs no query.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://smartcard_api@127.0.0.1/unused")
            .unwrap();

        // `IamAccounts::new` refuses envelope keys as MFA keys.
        let context = AppContext::with_database(Config::for_testing(), pool).unwrap();

        assert!(context.iam().is_some());
        assert!(context.cards().is_some());
    }

    #[tokio::test]
    async fn card_batches_need_the_dedicated_nfc_keyring() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://smartcard_api@127.0.0.1/unused")
            .unwrap();

        let mut config = Config::for_testing();

        // Same keys, MFA context: refused.
        config.crypto.nfc_keyring = config.crypto.mfa_keyring.clone();

        assert!(AppContext::with_database(config, pool).is_err());
    }
}
