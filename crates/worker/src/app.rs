//! Worker process bootstrap.

use std::time::Duration;

use anyhow::{Context, Result};
use smartcard_infrastructure::database;
use tokio::{net::TcpListener, task::JoinHandle};
use tracing_subscriber::EnvFilter;

use crate::{
    config::{LogFormat, WorkerConfig},
    dispatcher::Dispatcher,
    email::SmtpSender,
    metrics::WorkerMetrics,
    runtime::{self, LoopSettings},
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

    let metrics = WorkerMetrics::new()?;
    let metrics_server = serve_metrics(&config, &metrics).await?;

    tracing::info!(
        poll_interval_ms = config.poll_interval.as_millis() as u64,
        event_types = ?Dispatcher::<SmtpSender>::supported_event_types(),
        smtp_security = ?config.smtp.security,
        purge_enabled = config.purge.enabled,
        purge_interval_secs = config.purge.interval.as_secs(),
        retention_grace_days = config.purge.policy.grace.as_secs() / 86_400,
        metrics_enabled = config.metrics.enabled,
        "SmartCard worker started"
    );

    runtime::run_until(
        &pool,
        &dispatcher,
        LoopSettings {
            poll_interval: config.poll_interval,
            purge: config.purge,
        },
        &metrics,
        runtime::shutdown_signal(),
    )
    .await;

    // The metrics listener holds no state to flush.
    if let Some(server) = metrics_server {
        server.abort();
    }

    if database::shutdown(&pool, Duration::from_secs(5)).await {
        tracing::info!("PostgreSQL pool closed");
    } else {
        tracing::warn!("PostgreSQL pool shutdown deadline exceeded");
    }

    tracing::info!("SmartCard worker stopped");

    Ok(())
}

/// Starts the private metrics listener when enabled.
///
/// Binding happens before the loop starts: a port conflict stops the
/// worker at startup instead of silently losing the metrics.
async fn serve_metrics(
    config: &WorkerConfig,
    metrics: &WorkerMetrics,
) -> Result<Option<JoinHandle<()>>> {
    if !config.metrics.enabled {
        return Ok(None);
    }

    let listener = TcpListener::bind(config.metrics.address)
        .await
        .context("Failed to bind worker metrics listener")?;

    let router = metrics.router();

    tracing::info!(address = %config.metrics.address, "Worker metrics listener started");

    Ok(Some(tokio::spawn(async move {
        if axum::serve(listener, router).await.is_err() {
            tracing::error!("Worker metrics listener stopped");
        }
    })))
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
