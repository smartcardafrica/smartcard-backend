//! Worker process bootstrap.

use std::time::Duration;

use anyhow::{Context, Result};
use smartcard_infrastructure::database;
use tracing_subscriber::EnvFilter;

use crate::{
    config::{LogFormat, WorkerConfig},
    dispatcher::Dispatcher,
    email::SmtpSender,
    runtime,
};

/// Local secrets file of the worker, ignored by Git.
const WORKER_ENV_FILE: &str = ".env.worker";

pub async fn run() -> Result<()> {
    load_env_file()?;

    let config = WorkerConfig::from_env()?;

    init_tracing(&config)?;

    let pool = database::connect_worker(&config.database).await?;

    let sender = SmtpSender::new(&config.smtp)?;

    let dispatcher = Dispatcher::new(pool.clone(), config.envelope_keyring.clone(), sender);

    tracing::info!(
        poll_interval_ms = config.poll_interval.as_millis() as u64,
        event_types = ?Dispatcher::<SmtpSender>::supported_event_types(),
        smtp_security = ?config.smtp.security,
        "SmartCard worker started"
    );

    runtime::run_until(
        &pool,
        &dispatcher,
        config.poll_interval,
        runtime::shutdown_signal(),
    )
    .await;

    if database::shutdown(&pool, Duration::from_secs(5)).await {
        tracing::info!("PostgreSQL pool closed");
    } else {
        tracing::warn!("PostgreSQL pool shutdown deadline exceeded");
    }

    tracing::info!("SmartCard worker stopped");

    Ok(())
}

fn load_env_file() -> Result<()> {
    match dotenvy::from_filename(WORKER_ENV_FILE) {
        Ok(_) => Ok(()),

        Err(dotenvy::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),

        Err(error) => Err(error).context("Failed to load .env.worker configuration"),
    }
}

fn init_tracing(config: &WorkerConfig) -> Result<()> {
    let filter = EnvFilter::try_new(&config.log_filter).context("Invalid RUST_LOG")?;

    let builder = tracing_subscriber::fmt().with_env_filter(filter);

    let result = match config.log_format {
        LogFormat::Json => builder.json().try_init(),
        LogFormat::Pretty => builder.pretty().try_init(),
    };

    result.map_err(|_| anyhow::anyhow!("Failed to initialize tracing"))
}
