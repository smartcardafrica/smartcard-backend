use std::time::Duration;

use anyhow::{Result, ensure};
use axum::http::HeaderValue;
use url::Url;

use super::{
    environment::Environment,
    proxy::TrustedProxies,
    settings::{parse_env, read_env},
};

const DEFAULT_BODY_LIMIT: usize = 256 * 1024;
const MAX_BODY_LIMIT: usize = 2 * 1024 * 1024;
const MAX_CORS_ORIGINS: usize = 16;

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub request_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub max_body_bytes: usize,
    pub docs_enabled: bool,
    pub cors_allowed_origins: Vec<HeaderValue>,

    /// Reverse proxies (Traefik) allowed to set `X-Forwarded-For`.
    pub trusted_proxies: TrustedProxies,
}

impl HttpConfig {
    /// Returns safe defaults for the selected environment.
    pub fn for_environment(environment: Environment) -> Self {
        Self {
            request_timeout: Duration::from_secs(15),
            shutdown_timeout: Duration::from_secs(20),
            max_body_bytes: DEFAULT_BODY_LIMIT,

            docs_enabled: environment.is_development() || environment.is_testing(),

            cors_allowed_origins: Vec::new(),

            trusted_proxies: TrustedProxies::default(),
        }
    }

    /// Loads HTTP configuration from environment variables.
    pub fn from_env(environment: Environment) -> Result<Self> {
        let defaults = Self::for_environment(environment);

        let request_timeout_secs: u64 = parse_env("HTTP_REQUEST_TIMEOUT_SECS", "15")?;

        let shutdown_timeout_secs: u64 = parse_env("HTTP_SHUTDOWN_TIMEOUT_SECS", "20")?;

        let origins = read_env("HTTP_CORS_ALLOWED_ORIGINS", "")?;

        Ok(Self {
            request_timeout: Duration::from_secs(request_timeout_secs),

            shutdown_timeout: Duration::from_secs(shutdown_timeout_secs),

            max_body_bytes: parse_env("HTTP_MAX_BODY_BYTES", "262144")?,

            docs_enabled: parse_env(
                "HTTP_DOCS_ENABLED",
                if defaults.docs_enabled {
                    "true"
                } else {
                    "false"
                },
            )?,

            cors_allowed_origins: parse_origins(&origins)?,

            trusted_proxies: TrustedProxies::parse(&read_env("HTTP_TRUSTED_PROXIES", "")?)?,
        })
    }

    /// Rejects unsafe or inconsistent HTTP configuration.
    pub fn validate(&self, environment: Environment) -> Result<()> {
        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.request_timeout),
            "HTTP_REQUEST_TIMEOUT_SECS must be between 1 and 60"
        );

        ensure!(
            (Duration::from_secs(1)..=Duration::from_secs(120)).contains(&self.shutdown_timeout),
            "HTTP_SHUTDOWN_TIMEOUT_SECS must be between 1 and 120"
        );

        ensure!(
            self.shutdown_timeout >= self.request_timeout,
            "Shutdown timeout must not be shorter than request timeout"
        );

        ensure!(
            (1024..=MAX_BODY_LIMIT).contains(&self.max_body_bytes),
            "HTTP_MAX_BODY_BYTES must be between 1024 and 2097152"
        );

        let public_environment = environment.is_production() || environment.is_staging();

        ensure!(
            !public_environment || !self.docs_enabled,
            "API documentation is disabled in public environments"
        );

        ensure!(
            self.cors_allowed_origins.len() <= MAX_CORS_ORIGINS,
            "Too many CORS origins"
        );

        for origin in &self.cors_allowed_origins {
            validate_origin(origin, public_environment)?;
        }

        Ok(())
    }
}

/// Parses a comma-separated list of exact browser origins.
fn parse_origins(value: &str) -> Result<Vec<HeaderValue>> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }

    value
        .split(',')
        .map(str::trim)
        .map(|origin| {
            ensure!(
                !origin.is_empty() && origin.len() <= 512,
                "Invalid CORS origin"
            );

            HeaderValue::from_str(origin).map_err(|_| anyhow::anyhow!("Invalid CORS origin"))
        })
        .collect()
}

/// Validates an exact HTTP or HTTPS origin.
fn validate_origin(value: &HeaderValue, require_https: bool) -> Result<()> {
    let value = value
        .to_str()
        .map_err(|_| anyhow::anyhow!("Invalid CORS origin"))?;

    ensure!(value.len() <= 512, "CORS origin is too long");

    let url = Url::parse(value).map_err(|_| anyhow::anyhow!("Invalid CORS origin"))?;

    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "CORS origins must use HTTP or HTTPS"
    );

    ensure!(url.host_str().is_some(), "CORS origin must contain a host");

    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "CORS origin must not contain credentials, paths, queries or fragments"
    );

    ensure!(
        url.origin().ascii_serialization() == value && !value.contains('*'),
        "CORS origin must be an exact canonical origin"
    );

    ensure!(
        !require_https || url.scheme() == "https",
        "Public environments require HTTPS CORS origins"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_development_defaults() {
        let config = HttpConfig::for_environment(Environment::Development);

        assert!(config.validate(Environment::Development).is_ok());

        assert_eq!(config.max_body_bytes, 262_144);
        assert!(config.docs_enabled);
    }

    #[test]
    fn public_environments_disable_docs_by_default() {
        for environment in [Environment::Production, Environment::Staging] {
            let config = HttpConfig::for_environment(environment);

            assert!(!config.docs_enabled);
            assert!(config.validate(environment).is_ok());
        }
    }

    #[test]
    fn rejects_docs_in_production() {
        let config = HttpConfig {
            docs_enabled: true,
            ..HttpConfig::for_environment(Environment::Production)
        };

        assert!(config.validate(Environment::Production).is_err());
    }

    #[test]
    fn rejects_invalid_body_limits() {
        for limit in [0, 1023, MAX_BODY_LIMIT + 1] {
            let config = HttpConfig {
                max_body_bytes: limit,
                ..HttpConfig::for_environment(Environment::Testing)
            };

            assert!(config.validate(Environment::Testing).is_err());
        }
    }

    #[test]
    fn rejects_invalid_request_timeout() {
        let config = HttpConfig {
            request_timeout: Duration::ZERO,
            ..HttpConfig::for_environment(Environment::Testing)
        };

        assert!(config.validate(Environment::Testing).is_err());
    }

    #[test]
    fn rejects_short_shutdown_timeout() {
        let config = HttpConfig {
            shutdown_timeout: Duration::from_secs(1),
            ..HttpConfig::for_environment(Environment::Testing)
        };

        assert!(config.validate(Environment::Testing).is_err());
    }

    #[test]
    fn accepts_exact_origins() {
        let origins = parse_origins("http://localhost:3000,https://app.example.invalid").unwrap();

        assert_eq!(origins.len(), 2);

        for origin in &origins {
            assert!(validate_origin(origin, false).is_ok());
        }
    }

    #[test]
    fn rejects_invalid_origins() {
        for value in [
            "*",
            "null",
            "https://*.example.invalid",
            "https://example.invalid/path",
            "https://example.invalid/",
            "https://example.invalid?token=value",
            "https://user@example.invalid",
        ] {
            let origin = HeaderValue::from_str(value).unwrap();

            assert!(validate_origin(&origin, false).is_err());
        }
    }

    #[test]
    fn rejects_insecure_public_origins() {
        let origin = HeaderValue::from_static("http://example.invalid");

        assert!(validate_origin(&origin, true).is_err());
    }
}
