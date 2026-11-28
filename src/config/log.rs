use std::{io::IsTerminal, str::FromStr};

use anyhow::{Context, Result, bail};
use tracing_subscriber::EnvFilter;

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

pub fn setup(config: &LogConfig) -> Result<()> {
    let filter = EnvFilter::try_new(&config.filter).context("Invalid RUST_LOG configuration")?;

    match config.format {
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_ansi(false)
                .with_current_span(true)
                .with_span_list(false)
                .with_writer(std::io::stdout)
                .try_init()
                .map_err(|error| anyhow::anyhow!("Failed to initialize tracing: {error}"))?;
        }

        LogFormat::Pretty => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .pretty()
                .with_ansi(std::io::stdout().is_terminal())
                .with_writer(std::io::stdout)
                .try_init()
                .map_err(|error| anyhow::anyhow!("Failed to initialize tracing: {error}"))?;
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
