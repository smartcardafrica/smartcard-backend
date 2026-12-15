use super::http::HttpConfig;
use anyhow::{Context, Result, bail};
use console::style;
use std::{
    env::{self, VarError},
    net::{IpAddr, SocketAddr},
    str::FromStr,
};
use tracing_subscriber::EnvFilter;

use super::cards::CardsConfig;
use super::crypto::CryptoConfig;
use super::database::{self, DatabaseConfig};
use super::iam::IamConfig;
use super::telemetry::settings::TelemetryConfig;
use super::{environment::Environment, log::LogFormat};

#[derive(Clone)]
pub struct Config {
    pub app: ApplicationConfig,
    pub server: ServerConfig,
    pub http: HttpConfig,
    pub log: LogConfig,
    pub telemetry: TelemetryConfig,
    pub database: DatabaseConfig,
    pub iam: IamConfig,
    pub crypto: CryptoConfig,
    pub cards: CardsConfig,
}

#[derive(Debug, Clone)]
pub struct ApplicationConfig {
    pub name: String,
    pub environment: Environment,
    pub version: &'static str,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub filter: String,
    pub format: LogFormat,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let app_name = read_env("APP_NAME", "smartcard-api")?;

        let environment: Environment = parse_env("APP_ENV", "development")?;

        let telemetry = TelemetryConfig::from_env(&app_name)?;

        let http = HttpConfig::from_env(environment)?;
        let database = database::from_env()?;
        let iam = IamConfig::from_env()?;
        let crypto = CryptoConfig::from_env()?;
        let cards = CardsConfig::from_env()?;

        let config = Self {
            app: ApplicationConfig {
                name: app_name,
                environment,
                version: env!("CARGO_PKG_VERSION"),
            },

            server: ServerConfig {
                host: parse_env("HOST", "127.0.0.1")?,
                port: parse_env("PORT", "8000")?,
            },

            http,

            log: LogConfig {
                filter: read_env("RUST_LOG", "info")?,
                format: parse_env("LOG_FORMAT", "json")?,
            },

            telemetry,
            database,
            iam,
            crypto,
            cards,
        };

        config.validate()?;

        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.app.name.is_empty()
            || self.app.name.len() > 100
            || !self
                .app
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphabetic() || byte == b'-' || byte == b'_')
        {
            bail!("Invalid APP_NAME");
        }
        if self.server.port == 0 {
            bail!("PORT must be greater than zero");
        }

        EnvFilter::try_new(&self.log.filter).context("Invalid RUST_LOG configuration")?;
        self.http.validate(self.app.environment)?;
        self.telemetry.validate()?;

        if self.telemetry.metrics.enabled && self.telemetry.metrics.port == self.server.port {
            bail!("METRICS_PORT must differ from PORT");
        }

        let public_environment =
            self.app.environment.is_production() || self.app.environment.is_staging();

        self.database.validate(public_environment)?;

        anyhow::ensure!(
            self.database.readiness_timeout < self.http.request_timeout,
            "Database readiness timeout must be shorter than HTTP request timeout"
        );

        self.iam.validate(self.app.environment)?;
        self.crypto.validate()?;
        self.cards.validate(self.app.environment)?;

        anyhow::ensure!(
            self.iam.password_hashing.timeout < self.http.request_timeout,
            "ARGON2_TIMEOUT_SECS must be shorter than HTTP_REQUEST_TIMEOUT_SECS"
        );

        Ok(())
    }

    /// Returns deterministic configuration without reading environment variables.
    pub fn for_testing() -> Self {
        Self {
            app: ApplicationConfig {
                name: "smartcard-api".to_owned(),
                environment: Environment::Testing,
                version: env!("CARGO_PKG_VERSION"),
            },

            server: ServerConfig {
                host: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port: 8000,
            },

            http: HttpConfig::for_environment(Environment::Testing),

            log: LogConfig {
                filter: "info".to_owned(),
                format: LogFormat::Json,
            },

            telemetry: TelemetryConfig {
                enabled: false,
                ..Default::default()
            },

            database: DatabaseConfig::for_testing(),
            iam: IamConfig::for_testing(),
            crypto: CryptoConfig::for_testing(),
            cards: CardsConfig::for_testing(),
        }
    }
}

impl ServerConfig {
    pub fn address(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}

pub(super) fn read_env(key: &str, default: &str) -> Result<String> {
    match env::var(key) {
        Ok(value) => Ok(value),
        Err(VarError::NotPresent) => Ok(default.to_owned()),
        Err(VarError::NotUnicode(_)) => {
            bail!("Environment variable {key} is not valid Unicode")
        }
    }
}

pub(super) fn parse_env<T: FromStr>(key: &str, default: &str) -> Result<T> {
    read_env(key, default)?
        .parse::<T>()
        .map_err(|_| anyhow::anyhow!("Invalid value for {key}"))
}

pub fn print_startup_banner(base_url: &str) {
    let swagger_url = format!("{base_url}/docs/");
    let openapi_url = format!("{base_url}/api/v1/openapi.json");

    println!();

    println!(
        "{}",
        style(
            r#"                ⚒️
       ╔═══════════════╗
       ║  AXUM FORGE   ║
       ╚═══════════════╝"#
        )
        .color256(208)
        .bold()
    );

    println!();

    println!(
        "           {}",
        style("●  DEVELOPMENT SERVER READY").green().bold()
    );

    println!("           {}", style("Forge your next API.").dim());

    println!();
    println!(
        "  {}",
        style("────────────────────────────────────────────────────────────").dim()
    );

    println!(
        "  {}  {}",
        style("SERVER  ").color256(208).bold(),
        style(format!("{base_url} ↗")).cyan().underlined()
    );

    println!(
        "  {}  {}",
        style("SWAGGER ").color256(208).bold(),
        style(format!("{swagger_url} ↗")).cyan().underlined()
    );

    println!(
        "  {}  {}",
        style("OPENAPI ").color256(208).bold(),
        style(format!("{openapi_url} ↗")).cyan().underlined()
    );

    println!(
        "  {}",
        style("────────────────────────────────────────────────────────────").dim()
    );

    println!();

    println!(
        "  {}  {} to stop the server\n",
        style("●").green(),
        style("Ctrl+C").bold()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> Config {
        Config::for_testing()
    }

    #[test]
    fn accepts_valid_configuration() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn rejects_empty_application_name() {
        let mut config = valid_config();

        config.app.name = String::new();

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_zero_port() {
        let mut config = valid_config();

        config.server.port = 0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_invalid_log_filter() {
        let mut config = valid_config();

        config.log.filter = "[".to_owned();

        assert!(config.validate().is_err());
    }

    #[test]
    fn builds_server_address() {
        let config = valid_config();

        assert_eq!(config.server.address().to_string(), "127.0.0.1:8000");
    }

    #[test]
    fn rejects_metrics_port_conflict() {
        let mut config = valid_config();

        config.telemetry.enabled = true;
        config.telemetry.metrics.enabled = true;
        config.telemetry.metrics.port = config.server.port;

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_password_hashing_slower_than_requests() {
        let mut config = valid_config();

        config.iam.password_hashing.timeout = config.http.request_timeout;

        assert!(config.validate().is_err());
    }
}
