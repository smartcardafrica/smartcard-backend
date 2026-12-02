use std::time::Duration;

use anyhow::Result;

pub use smartcard_infrastructure::database::DatabaseConfig;

use super::settings::{parse_env, read_env};

/// Loads API database configuration from environment variables.
pub fn from_env() -> Result<DatabaseConfig> {
    let url = read_env("DATABASE_URL", "")?;

    let mut config = DatabaseConfig::from_url(&url)?;

    config.min_connections = parse_env("DB_MIN_CONNECTIONS", "1")?;

    config.max_connections = parse_env("DB_MAX_CONNECTIONS", "10")?;

    config.acquire_timeout = Duration::from_secs(parse_env("DB_ACQUIRE_TIMEOUT_SECS", "3")?);

    config.startup_timeout = Duration::from_secs(parse_env("DB_STARTUP_TIMEOUT_SECS", "10")?);

    config.readiness_timeout = Duration::from_millis(parse_env("DB_READINESS_TIMEOUT_MS", "2000")?);

    config.idle_timeout = Duration::from_secs(parse_env("DB_IDLE_TIMEOUT_SECS", "300")?);

    config.max_lifetime = Duration::from_secs(parse_env("DB_MAX_LIFETIME_SECS", "1800")?);

    Ok(config)
}
