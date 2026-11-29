use std::{io::IsTerminal, str::FromStr};

use anyhow::{Context, Result, bail};

use opentelemetry::trace::TracerProvider;

use opentelemetry_sdk::trace::SdkTracerProvider;

use safe_http_telemetry::{
    config::{CaptureLimits, RedactionConfig},
    redaction::Redactor,
    runtime::queue::BoundedEventQueue,
    tracing_integration::business::{BusinessLogConfig, BusinessLogLayer},
};

use tracing_subscriber::{EnvFilter, filter::filter_fn, prelude::*};

use super::settings::LogConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    Pretty,

    #[default]
    Json,
}

impl FromStr for LogFormat {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "pretty" => Ok(Self::Pretty),

            "json" => Ok(Self::Json),

            _ => bail!("Invalid LOG_FORMAT: expected pretty or json"),
        }
    }
}

/// Installs the application's global tracing subscriber.
///
/// Call this function only once during application startup.
pub fn setup(
    config: &LogConfig,
    loki_queue: Option<&BoundedEventQueue>,
    provider: Option<&SdkTracerProvider>,
) -> Result<()> {
    let filter = EnvFilter::try_new(&config.filter).context("Invalid RUST_LOG configuration")?;

    // Forward application events to the bounded Loki queue.
    let business = loki_queue
        .map(|queue| {
            let redactor = Redactor::new(
                &RedactionConfig::default(),
                &CaptureLimits::default(),
                queue.telemetry(),
            )?;

            let layer =
                BusinessLogLayer::new(queue.clone(), redactor, BusinessLogConfig::default())?;

            Ok::<_, anyhow::Error>(layer)
        })
        .transpose()?;

    // Keep span context while restricting exported business events.
    let business = business.map(|layer| {
        layer.with_filter(filter_fn(|metadata| {
            metadata.is_span() || metadata.target().starts_with("smartcard_backend")
        }))
    });

    // Create an OpenTelemetry layer only when tracing is enabled.
    let otel = provider.map(|provider| {
        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer("smartcard-backend"))
            .with_filter(filter_fn(|metadata| {
                metadata.is_span()
                    && (metadata.target().starts_with("smartcard_backend")
                        || metadata.target().starts_with("safe_http_telemetry"))
            }))
    });

    let subscriber = tracing_subscriber::registry()
        .with(filter)
        .with(otel)
        .with(business);

    // Select the local output format.
    match config.format {
        LogFormat::Json => {
            subscriber
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_ansi(false)
                        .with_current_span(true)
                        .with_span_list(false)
                        .with_writer(std::io::stdout),
                )
                .try_init()
                .map_err(|_| anyhow::anyhow!("Failed to initialize tracing subscriber"))?;
        }

        LogFormat::Pretty => {
            subscriber
                .with(
                    tracing_subscriber::fmt::layer()
                        .pretty()
                        .with_ansi(std::io::stdout().is_terminal())
                        .with_writer(std::io::stdout),
                )
                .try_init()
                .map_err(|_| anyhow::anyhow!("Failed to initialize tracing subscriber"))?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_format() {
        assert_eq!("json".parse::<LogFormat>().unwrap(), LogFormat::Json,);
    }

    #[test]
    fn parses_pretty_format() {
        assert_eq!("pretty".parse::<LogFormat>().unwrap(), LogFormat::Pretty,);
    }

    #[test]
    fn rejects_invalid_format() {
        assert!("invalid".parse::<LogFormat>().is_err());
    }
}
