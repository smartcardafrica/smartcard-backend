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

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Account and authentication settings of the API process.
#[derive(Debug, Clone)]
pub struct IamConfig {
    /// Public origin of the web application used in email links.
    pub web_public_base_url: Url,

    pub email_verification_ttl: Duration,
    pub email_envelope_ttl: Duration,

    pub registration_limit_per_hour: u32,
    pub resend_limit_per_hour: u32,

    /// Customer session inactivity and absolute lifetimes.
    pub session_idle_ttl: Duration,
    pub session_absolute_ttl: Duration,

    pub password_reset_ttl: Duration,

    /// Window shared by sign-in, reset and reauthentication limits.
    pub abuse_window: Duration,
    pub login_failures_per_account_ip: u32,
    pub login_failures_per_account: u32,
    pub password_reset_requests: u32,
    pub reauth_failures: u32,

    /// Public origin of the administration application (staff links,
    /// `Origin` and CSRF checks of the `/admin` routes).
    pub admin_web_public_base_url: Url,

    /// Staff session inactivity and absolute lifetimes.
    pub staff_session_idle_ttl: Duration,
    pub staff_session_absolute_ttl: Duration,

    pub staff_enrollment_ttl: Duration,

    /// Failed second-factor verifications allowed per `MFA_WINDOW`.
    pub mfa_failures: u32,

    pub password_hashing: PasswordHashingConfig,
}

/// Validity of the second sign-in step (password already verified).
const MFA_CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);

/// Window of the second-factor failure limit.
const MFA_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Maximum age of the last authentication for sensitive staff actions.
const REAUTH_MAX_AGE: Duration = Duration::from_secs(5 * 60);

impl IamConfig {
    pub fn from_env() -> Result<Self> {
        let base_url = read_env("WEB_PUBLIC_BASE_URL", "http://localhost:3000")?;
        let admin_url = read_env("ADMIN_WEB_PUBLIC_BASE_URL", "http://localhost:3001")?;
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

            session_idle_ttl: HOUR * parse_env::<u32>("IAM_SESSION_IDLE_TTL_HOURS", "24")?,
            session_absolute_ttl: DAY * parse_env::<u32>("IAM_SESSION_ABSOLUTE_TTL_DAYS", "7")?,

            password_reset_ttl: MINUTE * parse_env::<u32>("IAM_PASSWORD_RESET_TTL_MINUTES", "30")?,

            abuse_window: MINUTE * parse_env::<u32>("IAM_ABUSE_WINDOW_MINUTES", "15")?,
            login_failures_per_account_ip: parse_env("IAM_LOGIN_FAILURES_PER_ACCOUNT_IP", "5")?,
            login_failures_per_account: parse_env("IAM_LOGIN_FAILURES_PER_ACCOUNT", "20")?,
            password_reset_requests: parse_env("IAM_PASSWORD_RESET_REQUESTS", "3")?,
            reauth_failures: parse_env("IAM_REAUTH_FAILURES", "5")?,

            admin_web_public_base_url: Url::parse(&admin_url)
                .map_err(|_| anyhow!("Invalid ADMIN_WEB_PUBLIC_BASE_URL"))?,

            staff_session_idle_ttl: MINUTE
                * parse_env::<u32>("IAM_STAFF_SESSION_IDLE_TTL_MINUTES", "15")?,
            staff_session_absolute_ttl: HOUR
                * parse_env::<u32>("IAM_STAFF_SESSION_ABSOLUTE_TTL_HOURS", "8")?,
            staff_enrollment_ttl: HOUR * parse_env::<u32>("IAM_STAFF_ENROLLMENT_TTL_HOURS", "24")?,
            mfa_failures: parse_env("IAM_MFA_FAILURES", "5")?,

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
            session_idle_ttl: 24 * HOUR,
            session_absolute_ttl: 7 * DAY,
            password_reset_ttl: 30 * MINUTE,
            abuse_window: 15 * MINUTE,
            login_failures_per_account_ip: 5,
            login_failures_per_account: 20,
            password_reset_requests: 3,
            reauth_failures: 5,
            admin_web_public_base_url: Url::parse("http://localhost:3001")
                .expect("Static testing URL must be valid"),
            staff_session_idle_ttl: 15 * MINUTE,
            staff_session_absolute_ttl: 8 * HOUR,
            staff_enrollment_ttl: 24 * HOUR,
            mfa_failures: 5,
            password_hashing: PasswordHashingConfig::owasp_minimum(),
        }
    }

    /// Exact origin of the web application, as sent in `Origin` headers.
    pub fn web_origin(&self) -> String {
        self.web_public_base_url.origin().ascii_serialization()
    }

    /// Exact origin of the administration application.
    pub fn admin_web_origin(&self) -> String {
        self.admin_web_public_base_url
            .origin()
            .ascii_serialization()
    }

    pub fn validate(&self, environment: Environment) -> Result<()> {
        validate_base_url(
            "WEB_PUBLIC_BASE_URL",
            &self.web_public_base_url,
            environment,
        )?;

        validate_base_url(
            "ADMIN_WEB_PUBLIC_BASE_URL",
            &self.admin_web_public_base_url,
            environment,
        )?;

        // Separate origins: a customer page can never send an accepted
        // request to the administration routes, and the reverse.
        ensure!(
            self.admin_web_origin() != self.web_origin(),
            "ADMIN_WEB_PUBLIC_BASE_URL must use another origin than WEB_PUBLIC_BASE_URL"
        );

        ensure!(
            (5 * MINUTE..=HOUR).contains(&self.staff_session_idle_ttl),
            "IAM_STAFF_SESSION_IDLE_TTL_MINUTES must be between 5 and 60"
        );

        ensure!(
            (HOUR..=12 * HOUR).contains(&self.staff_session_absolute_ttl),
            "IAM_STAFF_SESSION_ABSOLUTE_TTL_HOURS must be between 1 and 12"
        );

        ensure!(
            (HOUR..=72 * HOUR).contains(&self.staff_enrollment_ttl),
            "IAM_STAFF_ENROLLMENT_TTL_HOURS must be between 1 and 72"
        );

        ensure!(
            (1..=20).contains(&self.mfa_failures),
            "IAM_MFA_FAILURES must be between 1 and 20"
        );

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

        ensure!(
            (HOUR..=7 * DAY).contains(&self.session_idle_ttl),
            "IAM_SESSION_IDLE_TTL_HOURS must be between 1 and 168"
        );

        ensure!(
            (DAY..=30 * DAY).contains(&self.session_absolute_ttl),
            "IAM_SESSION_ABSOLUTE_TTL_DAYS must be between 1 and 30"
        );

        ensure!(
            self.session_idle_ttl <= self.session_absolute_ttl,
            "Session inactivity timeout must not exceed the absolute lifetime"
        );

        ensure!(
            (10 * MINUTE..=2 * HOUR).contains(&self.password_reset_ttl),
            "IAM_PASSWORD_RESET_TTL_MINUTES must be between 10 and 120"
        );

        ensure!(
            (MINUTE..=24 * HOUR).contains(&self.abuse_window),
            "IAM_ABUSE_WINDOW_MINUTES must be between 1 and 1440"
        );

        for (value, name) in [
            (
                self.login_failures_per_account_ip,
                "IAM_LOGIN_FAILURES_PER_ACCOUNT_IP",
            ),
            (
                self.login_failures_per_account,
                "IAM_LOGIN_FAILURES_PER_ACCOUNT",
            ),
            (self.password_reset_requests, "IAM_PASSWORD_RESET_REQUESTS"),
            (self.reauth_failures, "IAM_REAUTH_FAILURES"),
        ] {
            ensure!(
                (1..=1000).contains(&value),
                "{name} must be between 1 and 1000"
            );
        }

        ensure!(
            self.login_failures_per_account_ip <= self.login_failures_per_account,
            "IAM_LOGIN_FAILURES_PER_ACCOUNT must not be lower than the per-IP limit"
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
            session_idle_ttl: self.session_idle_ttl,
            session_absolute_ttl: self.session_absolute_ttl,
            password_reset_ttl: self.password_reset_ttl,
            login_account_ip_limit: self.abuse_policy(self.login_failures_per_account_ip),
            login_account_limit: self.abuse_policy(self.login_failures_per_account),
            password_reset_limit: self.abuse_policy(self.password_reset_requests),
            reauth_limit: self.abuse_policy(self.reauth_failures),
            admin_web_public_base_url: self
                .admin_web_public_base_url
                .as_str()
                .trim_end_matches('/')
                .to_owned(),
            staff_session_idle_ttl: self.staff_session_idle_ttl,
            staff_session_absolute_ttl: self.staff_session_absolute_ttl,
            staff_enrollment_ttl: self.staff_enrollment_ttl,
            mfa_challenge_ttl: MFA_CHALLENGE_TTL,
            mfa_limit: RateLimitPolicy {
                max_hits: self.mfa_failures,
                window: MFA_WINDOW,
            },
            reauth_max_age: REAUTH_MAX_AGE,
        }
    }

    fn abuse_policy(&self, max_hits: u32) -> RateLimitPolicy {
        RateLimitPolicy {
            max_hits,
            window: self.abuse_window,
        }
    }
}

/// Accepts an origin with an optional path prefix, nothing else.
fn validate_base_url(name: &str, url: &Url, environment: Environment) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "{name} must use HTTP or HTTPS"
    );

    ensure!(
        url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "{name} must not contain credentials, queries or fragments"
    );

    let public_environment = environment.is_production() || environment.is_staging();

    ensure!(
        !public_environment || url.scheme() == "https",
        "Public environments require an HTTPS {name}"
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
            admin_web_public_base_url: Url::parse("https://admin.smartcard.example").unwrap(),
            ..IamConfig::for_testing()
        };

        assert!(config.validate(Environment::Production).is_ok());

        let config = IamConfig {
            admin_web_public_base_url: Url::parse("http://admin.smartcard.example").unwrap(),
            ..config
        };

        assert!(config.validate(Environment::Production).is_err());
    }

    #[test]
    fn admin_origin_must_differ_from_customer_origin() {
        let config = IamConfig {
            admin_web_public_base_url: Url::parse("http://localhost:3000/admin").unwrap(),
            ..IamConfig::for_testing()
        };

        assert!(config.validate(Environment::Testing).is_err());
    }

    #[test]
    fn staff_settings_use_short_sessions() {
        let settings = IamConfig::for_testing().account_settings();

        assert_eq!(settings.staff_session_idle_ttl, 15 * MINUTE);
        assert_eq!(settings.staff_session_absolute_ttl, 8 * HOUR);
        assert_eq!(settings.admin_web_public_base_url, "http://localhost:3001");
        assert_eq!(settings.mfa_limit.max_hits, 5);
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

    #[test]
    fn rejects_idle_timeout_longer_than_session() {
        let config = IamConfig {
            session_idle_ttl: 7 * DAY,
            session_absolute_ttl: DAY,
            ..IamConfig::for_testing()
        };

        assert!(config.validate(Environment::Testing).is_err());
    }

    #[test]
    fn web_origin_has_no_path() {
        let config = IamConfig {
            web_public_base_url: Url::parse("https://smartcard.example/app/").unwrap(),
            ..IamConfig::for_testing()
        };

        assert_eq!(config.web_origin(), "https://smartcard.example");
    }
}
