use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use url::Url;

use smartcard_infrastructure::{
    iam::{AccountSettings, RateLimitPolicy},
    password::PasswordHashingConfig,
};

use super::{
    environment::Environment,
    settings::{parse_env, read_env},
};

const HOUR: Duration = Duration::from_secs(60 * 60);

/// Account and authentication settings of the API process.
#[derive(Debug, Clone)]
pub struct IamConfig {
    /// Public origin of the web application used in email links.
    pub web_public_base_url: Url,

    pub email_verification_ttl: Duration,
    pub email_envelope_ttl: Duration,

    pub registration_limit_per_hour: u32,
    pub resend_limit_per_hour: u32,

    pub password_hashing: PasswordHashingConfig,
}

impl IamConfig {
    pub fn from_env() -> Result<Self> {
        let base_url = read_env("WEB_PUBLIC_BASE_URL", "http://localhost:3000")?;

        Ok(Self {
            web_public_base_url: Url::parse(&base_url)
                .map_err(|_| anyhow!("Invalid WEB_PUBLIC_BASE_URL"))?,

            email_verification_ttl: HOUR
                * parse_env::<u32>("IAM_EMAIL_VERIFICATION_TTL_HOURS", "24")?,

            email_envelope_ttl: Duration::from_secs(
                60 * parse_env::<u64>("IAM_EMAIL_ENVELOPE_TTL_MINUTES", "60")?,
            ),

            registration_limit_per_hour: parse_env("IAM_REGISTER_LIMIT_PER_HOUR", "5")?,
            resend_limit_per_hour: parse_env("IAM_RESEND_LIMIT_PER_HOUR", "3")?,

            password_hashing: PasswordHashingConfig {
                memory_kib: parse_env("ARGON2_MEMORY_KIB", "19456")?,
                iterations: parse_env("ARGON2_ITERATIONS", "2")?,
                parallelism: parse_env("ARGON2_PARALLELISM", "1")?,
                max_concurrency: parse_env("ARGON2_MAX_CONCURRENCY", "4")?,
                timeout: Duration::from_secs(parse_env("ARGON2_TIMEOUT_SECS", "10")?),
            },
        })
    }

    /// Returns deterministic settings for isolated tests.
    pub fn for_testing() -> Self {
        Self {
            web_public_base_url: Url::parse("http://localhost:3000")
                .expect("Static testing URL must be valid"),
            email_verification_ttl: 24 * HOUR,
            email_envelope_ttl: HOUR,
            registration_limit_per_hour: 5,
            resend_limit_per_hour: 3,
            password_hashing: PasswordHashingConfig::owasp_minimum(),
        }
    }

    pub fn validate(&self, environment: Environment) -> Result<()> {
        validate_base_url(&self.web_public_base_url, environment)?;

        ensure!(
            (HOUR..=72 * HOUR).contains(&self.email_verification_ttl),
            "IAM_EMAIL_VERIFICATION_TTL_HOURS must be between 1 and 72"
        );

        ensure!(
            (Duration::from_secs(5 * 60)..=24 * HOUR).contains(&self.email_envelope_ttl),
            "IAM_EMAIL_ENVELOPE_TTL_MINUTES must be between 5 and 1440"
        );

        ensure!(
            self.email_envelope_ttl <= self.email_verification_ttl,
            "Email envelopes must not outlive verification challenges"
        );

        ensure!(
            (1..=100).contains(&self.registration_limit_per_hour),
            "IAM_REGISTER_LIMIT_PER_HOUR must be between 1 and 100"
        );

        ensure!(
            (1..=100).contains(&self.resend_limit_per_hour),
            "IAM_RESEND_LIMIT_PER_HOUR must be between 1 and 100"
        );

        self.password_hashing.validate()
    }

    /// Builds the settings consumed by the account use cases.
    pub fn account_settings(&self) -> AccountSettings {
        AccountSettings {
            web_public_base_url: self
                .web_public_base_url
                .as_str()
                .trim_end_matches('/')
                .to_owned(),
            email_verification_ttl: self.email_verification_ttl,
            email_envelope_ttl: self.email_envelope_ttl,
            registration_limit: RateLimitPolicy {
                max_hits: self.registration_limit_per_hour,
                window: HOUR,
            },
            resend_limit: RateLimitPolicy {
                max_hits: self.resend_limit_per_hour,
                window: HOUR,
            },
        }
    }
}

/// Accepts an origin with an optional path prefix, nothing else.
fn validate_base_url(url: &Url, environment: Environment) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "WEB_PUBLIC_BASE_URL must use HTTP or HTTPS"
    );

    ensure!(
        url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "WEB_PUBLIC_BASE_URL must not contain credentials, queries or fragments"
    );

    let public_environment = environment.is_production() || environment.is_staging();

    ensure!(
        !public_environment || url.scheme() == "https",
        "Public environments require an HTTPS WEB_PUBLIC_BASE_URL"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_testing_configuration() {
        assert!(
            IamConfig::for_testing()
                .validate(Environment::Testing)
                .is_ok()
        );
    }

    #[test]
    fn public_environments_require_https_links() {
        let config = IamConfig::for_testing();

        assert!(config.validate(Environment::Production).is_err());

        let config = IamConfig {
            web_public_base_url: Url::parse("https://smartcard.example").unwrap(),
            ..IamConfig::for_testing()
        };

        assert!(config.validate(Environment::Production).is_ok());
    }

    #[test]
    fn rejects_invalid_base_urls() {
        for value in [
            "ftp://example.org",
            "https://user:pass@example.org",
            "https://example.org/?next=x",
            "https://example.org/#x",
        ] {
            let config = IamConfig {
                web_public_base_url: Url::parse(value).unwrap(),
                ..IamConfig::for_testing()
            };

            assert!(config.validate(Environment::Testing).is_err(), "{value}");
        }
    }

    #[test]
    fn rejects_envelopes_outliving_challenges() {
        let config = IamConfig {
            email_verification_ttl: HOUR,
            email_envelope_ttl: 2 * HOUR,
            ..IamConfig::for_testing()
        };

        assert!(config.validate(Environment::Testing).is_err());
    }

    #[test]
    fn rejects_weak_argon2_parameters() {
        let mut config = IamConfig::for_testing();

        config.password_hashing.memory_kib = 4096;

        assert!(config.validate(Environment::Testing).is_err());
    }

    #[test]
    fn account_settings_remove_trailing_slash() {
        let config = IamConfig {
            web_public_base_url: Url::parse("https://smartcard.example/app/").unwrap(),
            ..IamConfig::for_testing()
        };

        assert_eq!(
            config.account_settings().web_public_base_url,
            "https://smartcard.example/app"
        );
    }
}
