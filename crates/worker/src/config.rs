//! Worker configuration loaded from environment variables.
//!
//! The worker has its own variables and secrets (`.env.worker`): it does
//! not receive the API lookup key, and the API never receives SMTP
//! credentials.

use std::{
    env::{self, VarError},
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use lettre::message::Mailbox;
use smartcard_infrastructure::{
    crypto::EnvelopeKeyring,
    database::{DatabaseConfig, WORKER_ROLE},
    retention::{BATCH_SIZE_RANGE, MAX_GRACE_DAYS, RetentionPolicy},
};

const SECONDS_PER_DAY: u64 = 24 * 3600;

/// Transport security of the SMTP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// Plain SMTP. Only for a local Mailpit instance.
    None,

    /// STARTTLS upgrade, usually on port 587 (Gmail, Brevo).
    StartTls,

    /// Implicit TLS, usually on port 465.
    Tls,
}

impl FromStr for SmtpSecurity {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "starttls" => Ok(Self::StartTls),
            "tls" => Ok(Self::Tls),
            _ => bail!("SMTP_SECURITY must be none, starttls or tls"),
        }
    }
}

/// SMTP credentials. The password is never printed.
#[derive(Clone)]
pub struct SmtpCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for SmtpCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Generic SMTP settings: switching provider only changes variables.
#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub credentials: Option<SmtpCredentials>,
    pub from: Mailbox,
    pub timeout: Duration,
}

impl SmtpConfig {
    /// Local Mailpit defaults.
    pub fn for_testing() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 1025,
            security: SmtpSecurity::None,
            credentials: None,
            from: "SmartCard <no-reply@smartcard.test>"
                .parse()
                .expect("Static testing mailbox must be valid"),
            timeout: Duration::from_secs(10),
        }
    }

    fn validate(&self, public_environment: bool) -> Result<()> {
        ensure!(
            !self.host.trim().is_empty() && self.host.len() <= 253,
            "SMTP_HOST is invalid"
        );

        ensure!(self.port > 0, "SMTP_PORT must be greater than zero");

        ensure!(
            !public_environment || self.security != SmtpSecurity::None,
            "Public environments require SMTP_SECURITY=starttls or tls"
        );

        ensure!(
            !public_environment || self.credentials.is_some(),
            "Public environments require SMTP credentials"
        );

        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(20)).contains(&self.timeout),
            "SMTP_TIMEOUT_SECS must be between 1 and 20"
        );

        Ok(())
    }
}

/// Periodic purge of expired data (LOT-04.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeConfig {
    pub enabled: bool,

    /// Delay between two purge runs (the first run happens at startup).
    pub interval: Duration,

    pub policy: RetentionPolicy,
}

impl PurgeConfig {
    fn validate(&self) -> Result<()> {
        ensure!(
            (Duration::from_secs(60)..=Duration::from_secs(SECONDS_PER_DAY))
                .contains(&self.interval),
            "WORKER_PURGE_INTERVAL_SECS must be between 60 and 86400"
        );

        ensure!(
            BATCH_SIZE_RANGE.contains(&self.policy.batch_size),
            "WORKER_PURGE_BATCH_SIZE must be between 100 and 10000"
        );

        let days = self.policy.grace.as_secs() / SECONDS_PER_DAY;

        ensure!(
            self.policy.grace.as_secs().is_multiple_of(SECONDS_PER_DAY)
                && (1..=u64::from(MAX_GRACE_DAYS)).contains(&days),
            "WORKER_RETENTION_GRACE_DAYS must be between 1 and 365"
        );

        Ok(())
    }
}

/// Private Prometheus endpoint of the worker (never public).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub address: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

/// Validated worker configuration.
#[derive(Clone)]
pub struct WorkerConfig {
    pub public_environment: bool,
    pub log_filter: String,
    pub log_format: LogFormat,
    pub database: DatabaseConfig,
    pub poll_interval: Duration,
    pub envelope_keyring: EnvelopeKeyring,
    pub smtp: SmtpConfig,
    pub purge: PurgeConfig,
    pub metrics: MetricsConfig,
}

impl WorkerConfig {
    pub fn from_env() -> Result<Self> {
        let environment = read_env("APP_ENV", "development")?.to_ascii_lowercase();

        let public_environment = match environment.as_str() {
            "development" | "testing" => false,
            "staging" | "production" => true,
            _ => bail!("Invalid APP_ENV"),
        };

        let log_format = match read_env("LOG_FORMAT", "json")?
            .to_ascii_lowercase()
            .as_str()
        {
            "pretty" => LogFormat::Pretty,
            "json" => LogFormat::Json,
            _ => bail!("LOG_FORMAT must be pretty or json"),
        };

        let mut database = DatabaseConfig::from_url(&read_env("WORKER_DATABASE_URL", "")?)
            .context("Invalid WORKER_DATABASE_URL")?;

        database.min_connections = 1;
        database.max_connections = parse_env("WORKER_DB_MAX_CONNECTIONS", "4")?;

        let username = read_env("SMTP_USERNAME", "")?;
        let password = read_env("SMTP_PASSWORD", "")?;

        let credentials = match (username.is_empty(), password.is_empty()) {
            (true, true) => None,
            (false, false) => Some(SmtpCredentials { username, password }),
            _ => bail!("SMTP_USERNAME and SMTP_PASSWORD must be set together"),
        };

        let from = read_env("SMTP_FROM", "SmartCard <no-reply@smartcard.test>")?
            .parse::<Mailbox>()
            .map_err(|_| anyhow!("Invalid SMTP_FROM mailbox"))?;

        let config = Self {
            public_environment,

            log_filter: read_env("RUST_LOG", "info")?,
            log_format,

            database,

            poll_interval: Duration::from_millis(parse_env("WORKER_POLL_INTERVAL_MS", "1000")?),

            envelope_keyring: EnvelopeKeyring::parse(
                &read_env("CRYPTO_ENVELOPE_KEYS", "")?,
                &read_env("CRYPTO_ENVELOPE_ACTIVE_KEY_ID", "")?,
            )
            .context("Invalid worker envelope keyring")?,

            smtp: SmtpConfig {
                host: read_env("SMTP_HOST", "127.0.0.1")?,
                port: parse_env("SMTP_PORT", "1025")?,
                security: parse_env("SMTP_SECURITY", "none")?,
                credentials,
                from,
                timeout: Duration::from_secs(parse_env("SMTP_TIMEOUT_SECS", "10")?),
            },
            purge: PurgeConfig {
                enabled: parse_env("WORKER_PURGE_ENABLED", "true")?,
                interval: Duration::from_secs(parse_env("WORKER_PURGE_INTERVAL_SECS", "600")?),
                policy: RetentionPolicy {
                    grace: Duration::from_secs(
                        parse_env::<u64>("WORKER_RETENTION_GRACE_DAYS", "30")?
                            .saturating_mul(SECONDS_PER_DAY),
                    ),
                    batch_size: parse_env("WORKER_PURGE_BATCH_SIZE", "1000")?,
                },
            },

            metrics: MetricsConfig {
                enabled: parse_env("WORKER_METRICS_ENABLED", "false")?,
                address: SocketAddr::new(
                    parse_env::<IpAddr>("WORKER_METRICS_HOST", "127.0.0.1")?,
                    parse_env("WORKER_METRICS_PORT", "9092")?,
                ),
            },
        };

        config.validate()?;

        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.database
            .validate_for_role(WORKER_ROLE, self.public_environment)?;

        ensure!(
            (1..=16).contains(&self.database.max_connections),
            "WORKER_DB_MAX_CONNECTIONS must be between 1 and 16"
        );

        ensure!(
            (Duration::from_millis(100)..=Duration::from_secs(60)).contains(&self.poll_interval),
            "WORKER_POLL_INTERVAL_MS must be between 100 and 60000"
        );
        ensure!(
            self.metrics.address.port() > 0,
            "WORKER_METRICS_PORT must be greater than zero"
        );

        self.purge.validate()?;
        self.smtp.validate(self.public_environment)
    }
}

fn read_env(key: &str, default: &str) -> Result<String> {
    match env::var(key) {
        Ok(value) => Ok(value),
        Err(VarError::NotPresent) => Ok(default.to_owned()),
        Err(VarError::NotUnicode(_)) => bail!("Environment variable {key} is not valid Unicode"),
    }
}

fn parse_env<T: FromStr>(key: &str, default: &str) -> Result<T> {
    read_env(key, default)?
        .trim()
        .parse::<T>()
        .map_err(|_| anyhow!("Invalid value for {key}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> WorkerConfig {
        let mut database = DatabaseConfig::from_url(
            "postgresql://smartcard_worker:test-only@127.0.0.1:55432/smartcard_test",
        )
        .unwrap();

        database.max_connections = 4;

        WorkerConfig {
            public_environment: false,
            log_filter: "info".to_owned(),
            log_format: LogFormat::Json,
            database,
            poll_interval: Duration::from_secs(1),
            envelope_keyring: EnvelopeKeyring::for_testing(),
            smtp: SmtpConfig::for_testing(),
            purge: PurgeConfig {
                enabled: true,
                interval: Duration::from_secs(600),
                policy: RetentionPolicy::reference(),
            },
            metrics: MetricsConfig {
                enabled: false,
                address: "127.0.0.1:9092".parse().unwrap(),
            },
        }
    }

    #[test]
    fn purge_settings_are_bounded() {
        let day = Duration::from_secs(SECONDS_PER_DAY);

        for (interval, batch_size, grace, valid) in [
            (Duration::from_secs(600), 1_000, day * 30, true),
            (Duration::from_secs(60), 100, day, true),
            (
                Duration::from_secs(SECONDS_PER_DAY),
                10_000,
                day * 365,
                true,
            ),
            (Duration::from_secs(59), 1_000, day * 30, false),
            (Duration::from_secs(600), 99, day * 30, false),
            (Duration::from_secs(600), 10_001, day * 30, false),
            (Duration::from_secs(600), 1_000, Duration::ZERO, false),
            (Duration::from_secs(600), 1_000, day * 366, false),
            (
                Duration::from_secs(600),
                1_000,
                day + Duration::from_secs(1),
                false,
            ),
        ] {
            let mut config = config();

            config.purge.interval = interval;
            config.purge.policy = RetentionPolicy { grace, batch_size };

            assert_eq!(
                config.validate().is_ok(),
                valid,
                "{interval:?} {batch_size} {grace:?}"
            );
        }
    }

    #[test]
    fn metrics_need_a_port() {
        let mut config = config();

        config.metrics.address = "127.0.0.1:0".parse().unwrap();

        assert!(config.validate().is_err());
    }

    #[test]
    fn accepts_local_mailpit_configuration() {
        assert!(config().validate().is_ok());
    }

    #[test]
    fn rejects_api_database_role() {
        let mut config = config();

        config.database = DatabaseConfig::for_testing();

        assert!(config.validate().is_err());
    }

    #[test]
    fn public_environments_require_secure_authenticated_smtp() {
        let mut config = config();

        config.public_environment = true;

        // Plain SMTP and insecure PostgreSQL are both rejected.
        assert!(config.smtp.validate(true).is_err());
        assert!(config.validate().is_err());

        config.smtp.security = SmtpSecurity::StartTls;
        assert!(config.smtp.validate(true).is_err());

        config.smtp.credentials = Some(SmtpCredentials {
            username: "user".to_owned(),
            password: "app-password".to_owned(),
        });

        assert!(config.smtp.validate(true).is_ok());
    }

    #[test]
    fn parses_smtp_security_modes() {
        assert_eq!("none".parse::<SmtpSecurity>().unwrap(), SmtpSecurity::None);
        assert_eq!(
            "STARTTLS".parse::<SmtpSecurity>().unwrap(),
            SmtpSecurity::StartTls
        );
        assert_eq!("tls".parse::<SmtpSecurity>().unwrap(), SmtpSecurity::Tls);
        assert!("ssl".parse::<SmtpSecurity>().is_err());
    }

    #[test]
    fn credentials_debug_output_is_redacted() {
        let credentials = SmtpCredentials {
            username: "sender@gmail.com".to_owned(),
            password: "abcd efgh ijkl mnop".to_owned(),
        };

        let output = format!("{credentials:?}");

        assert!(!output.contains("sender"));
        assert!(!output.contains("abcd"));
    }
}
