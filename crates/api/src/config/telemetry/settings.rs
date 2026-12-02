use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
};

use anyhow::{Result, bail, ensure};
use url::Url;

use crate::config::settings::{parse_env, read_env};

#[derive(Clone)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub http: HttpTelemetryConfig,
    pub loki: LokiConfig,
    pub metrics: MetricsConfig,
    pub otlp: OtlpConfig,
}

#[derive(Debug, Clone)]
pub struct HttpTelemetryConfig {
    pub capture_profile: CaptureProfile,
    pub queue_capacity: usize,
}

#[derive(Clone)]
pub struct LokiConfig {
    pub enabled: bool,
    pub endpoint: Url,
}

#[derive(Debug, Clone)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub host: IpAddr,
    pub port: u16,
}

#[derive(Clone)]
pub struct OtlpConfig {
    pub enabled: bool,
    pub service_name: String,
    pub endpoint: Url,
    pub sample_ratio: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaptureProfile {
    #[default]
    Minimal,
}

impl FromStr for CaptureProfile {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "minimal" => Ok(Self::Minimal),
            _ => bail!("Unsupported TELEMETRY_CAPTURE_PROFILE"),
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,

            http: HttpTelemetryConfig {
                capture_profile: CaptureProfile::Minimal,
                queue_capacity: 4096,
            },

            loki: LokiConfig {
                enabled: false,
                endpoint: Url::parse("http://localhost:3100/loki/api/v1/push")
                    .expect("Valid default Loki URL"),
            },

            metrics: MetricsConfig {
                enabled: false,
                host: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 9091,
            },

            otlp: OtlpConfig {
                enabled: false,
                service_name: "smartcard-api".to_owned(),
                endpoint: Url::parse("http://localhost:4317").expect("Valid default OTLP URL"),
                sample_ratio: 1.0,
            },
        }
    }
}

impl TelemetryConfig {
    pub fn from_env(app_name: &str) -> Result<Self> {
        let defaults = Self::default();

        let protocol = read_env("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")?;

        ensure!(protocol == "grpc", "Only OTLP/gRPC is currently supported");

        let sampler = read_env("OTEL_TRACES_SAMPLER", "parentbased_traceidratio")?;

        ensure!(
            sampler == "parentbased_traceidratio",
            "Unsupported OTEL_TRACES_SAMPLER"
        );

        Ok(Self {
            enabled: parse_env("TELEMETRY_ENABLED", "true")?,

            http: HttpTelemetryConfig {
                capture_profile: parse_env("TELEMETRY_CAPTURE_PROFILE", "minimal")?,
                queue_capacity: parse_env(
                    "TELEMETRY_QUEUE_CAPACITY",
                    &defaults.http.queue_capacity.to_string(),
                )?,
            },

            loki: LokiConfig {
                enabled: parse_env("LOKI_ENABLED", "false")?,
                endpoint: parse_env("LOKI_ENDPOINT", defaults.loki.endpoint.as_str())?,
            },

            metrics: MetricsConfig {
                enabled: parse_env("METRICS_ENABLED", "false")?,
                host: parse_env("METRICS_HOST", &defaults.metrics.host.to_string())?,
                port: parse_env("METRICS_PORT", &defaults.metrics.port.to_string())?,
            },

            otlp: OtlpConfig {
                enabled: parse_env("OTEL_ENABLED", "false")?,
                service_name: read_env("OTEL_SERVICE_NAME", app_name)?,
                endpoint: parse_env(
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    defaults.otlp.endpoint.as_str(),
                )?,
                sample_ratio: parse_env("OTEL_TRACES_SAMPLER_ARG", "1.0")?,
            },
        })
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=65_536).contains(&self.http.queue_capacity),
            "TELEMETRY_QUEUE_CAPACITY must be between 1 and 65536"
        );

        ensure!(
            self.enabled || !(self.loki.enabled || self.metrics.enabled || self.otlp.enabled),
            "Telemetry exporters require TELEMETRY_ENABLED=true"
        );

        self.loki.validate()?;
        self.metrics.validate()?;
        self.otlp.validate()?;

        Ok(())
    }
}

impl LokiConfig {
    fn validate(&self) -> Result<()> {
        validate_endpoint(&self.endpoint, "LOKI_ENDPOINT")?;

        ensure!(
            self.endpoint.path().ends_with("/loki/api/v1/push"),
            "LOKI_ENDPOINT must target /loki/api/v1/push"
        );

        Ok(())
    }
}

impl MetricsConfig {
    pub fn address(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.port > 0, "METRICS_PORT must be greater than zero");

        Ok(())
    }
}

impl OtlpConfig {
    fn validate(&self) -> Result<()> {
        validate_endpoint(&self.endpoint, "OTEL_EXPORTER_OTLP_ENDPOINT")?;

        ensure!(
            self.endpoint.path() == "/",
            "OTLP/gRPC endpoint must not contain a path"
        );

        ensure!(
            !self.service_name.trim().is_empty()
                && self.service_name.len() <= 100
                && !self.service_name.chars().any(char::is_control),
            "Invalid OTEL_SERVICE_NAME"
        );

        ensure!(
            self.sample_ratio.is_finite() && (0.0..=1.0).contains(&self.sample_ratio),
            "OTEL_TRACES_SAMPLER_ARG must be between 0 and 1"
        );

        Ok(())
    }
}

fn validate_endpoint(endpoint: &Url, variable: &str) -> Result<()> {
    ensure!(
        matches!(endpoint.scheme(), "http" | "https"),
        "{variable} must use HTTP or HTTPS"
    );

    ensure!(
        endpoint.host_str().is_some(),
        "{variable} must contain a valid host"
    );

    ensure!(
        endpoint.username().is_empty() && endpoint.password().is_none(),
        "{variable} must not contain credentials"
    );

    ensure!(
        endpoint.query().is_none() && endpoint.fragment().is_none(),
        "{variable} must not contain a query or fragment"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_default_telemetry_configuration() {
        let config = TelemetryConfig::default();

        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_zero_queue_capacity() {
        let mut config = TelemetryConfig::default();

        config.http.queue_capacity = 0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_excessive_queue_capacity() {
        let mut config = TelemetryConfig::default();

        config.http.queue_capacity = 65_537;

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_invalid_loki_endpoint() {
        let mut config = TelemetryConfig::default();

        config.loki.endpoint = Url::parse("http://localhost:3100").unwrap();

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_credentials_in_endpoint() {
        let mut config = TelemetryConfig::default();

        config.loki.endpoint =
            Url::parse("http://user:secret@localhost:3100/loki/api/v1/push").unwrap();

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_unsupported_endpoint_scheme() {
        let mut config = TelemetryConfig::default();

        config.otlp.endpoint = Url::parse("ftp://localhost:4317").unwrap();

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_invalid_otlp_path() {
        let mut config = TelemetryConfig::default();

        config.otlp.endpoint = Url::parse("http://localhost:4317/v1/traces").unwrap();

        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_invalid_sampling_ratios() {
        for ratio in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            let mut config = TelemetryConfig::default();

            config.otlp.sample_ratio = ratio;

            assert!(config.validate().is_err());
        }
    }

    #[test]
    fn accepts_valid_sampling_ratios() {
        for ratio in [0.0, 0.1, 0.5, 1.0] {
            let mut config = TelemetryConfig::default();

            config.otlp.sample_ratio = ratio;

            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn rejects_zero_metrics_port() {
        let mut config = TelemetryConfig::default();

        config.metrics.port = 0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn builds_metrics_address() {
        let config = TelemetryConfig::default();

        assert_eq!(config.metrics.address().to_string(), "127.0.0.1:9091");
    }

    #[test]
    fn rejects_unsupported_capture_profile() {
        assert!("detailed".parse::<CaptureProfile>().is_err());
    }

    #[test]
    fn rejects_exporter_when_telemetry_is_disabled() {
        let mut config = TelemetryConfig {
            enabled: false,
            ..Default::default()
        };

        config.loki.enabled = true;

        assert!(config.validate().is_err());
    }

    #[test]
    fn accepts_fully_disabled_telemetry() {
        let config = TelemetryConfig {
            enabled: false,
            ..Default::default()
        };

        assert!(config.validate().is_ok());
    }
}
