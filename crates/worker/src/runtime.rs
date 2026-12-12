//! Polling loop with bounded error backoff, periodic maintenance and
//! graceful shutdown.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use smartcard_infrastructure::{outbox, retention};
use sqlx::PgPool;
use tokio::time::sleep;

use crate::{
    config::PurgeConfig,
    dispatcher::Dispatcher,
    email::EmailSender,
    metrics::WorkerMetrics,
    processor::{self, RunOutcome},
};

const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(30);

/// Minimum delay between two outbox backlog measurements.
const BACKLOG_INTERVAL: Duration = Duration::from_secs(15);

/// Settings of the processing loop.
#[derive(Debug, Clone, Copy)]
pub struct LoopSettings {
    pub poll_interval: Duration,
    pub purge: PurgeConfig,
}

/// Processes outbox events until `shutdown` resolves.
///
/// An in-flight event is always finished before shutdown is honored, so
/// a deployment never abandons a claimed lease on purpose. Busy periods
/// are drained without waiting; idle periods sleep `poll_interval`.
/// The purge runs at startup, then every `purge.interval`, between two
/// events; a failed purge never stops event processing.
pub async fn run_until<S, F>(
    pool: &PgPool,
    dispatcher: &Dispatcher<S>,
    settings: LoopSettings,
    metrics: &WorkerMetrics,
    shutdown: F,
) where
    S: EmailSender,
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);

    let mut consecutive_errors: u32 = 0;
    let mut next_purge = Instant::now();
    let mut next_backlog = Instant::now();

    loop {
        if settings.purge.enabled && Instant::now() >= next_purge {
            purge(pool, &settings.purge, metrics).await;

            next_purge = Instant::now() + settings.purge.interval;
        }

        let outcome = processor::run_once(pool, |event| dispatcher.dispatch(event)).await;

        metrics.record_iteration(&outcome);

        if Instant::now() >= next_backlog {
            match outbox::backlog(pool).await {
                Ok(backlog) => metrics.record_backlog(backlog),
                Err(_) => tracing::warn!("Outbox backlog measurement failed"),
            }

            next_backlog = Instant::now() + BACKLOG_INTERVAL;
        }

        let delay = match outcome {
            Ok(RunOutcome::Idle) => {
                consecutive_errors = 0;
                settings.poll_interval
            }

            Ok(_) => {
                consecutive_errors = 0;
                Duration::ZERO
            }

            Err(_) => {
                consecutive_errors = consecutive_errors.saturating_add(1);

                tracing::warn!(consecutive_errors, "Outbox processing iteration failed");

                error_backoff(settings.poll_interval, consecutive_errors)
            }
        };

        tokio::select! {
            biased;

            () = &mut shutdown => {
                tracing::info!("Worker shutdown requested");
                return;
            }

            () = sleep(delay) => {}
        }
    }
}

/// Runs one purge and reports it (counts only, never row contents).
async fn purge(pool: &PgPool, config: &PurgeConfig, metrics: &WorkerMetrics) {
    let started = Instant::now();
    let outcome = retention::purge_expired(pool, &config.policy).await;

    metrics.record_purge(&outcome);

    match outcome {
        Ok(report) => {
            let rows: u64 = report.iter().map(|purged| purged.rows).sum();

            for purged in report.iter().filter(|purged| purged.truncated) {
                tracing::warn!(
                    purge_target = purged.target.as_str(),
                    rows = purged.rows,
                    "Purge batch limit reached, the rest is deleted at the next run"
                );
            }

            tracing::info!(
                rows,
                duration_ms = started.elapsed().as_millis() as u64,
                "Expired data purged"
            );
        }

        Err(_) => tracing::warn!("Purge of expired data failed"),
    }
}

/// Exponential backoff capped at 30 seconds.
fn error_backoff(poll_interval: Duration, consecutive_errors: u32) -> Duration {
    let exponent = consecutive_errors.saturating_sub(1).min(8);

    poll_interval
        .saturating_mul(1_u32 << exponent)
        .min(MAX_ERROR_BACKOFF)
}

/// Waits for SIGTERM or CTRL+C.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }

            return;
        }

        tracing::warn!("SIGTERM handler unavailable");
    }

    if tokio::signal::ctrl_c().await.is_err() {
        tracing::error!("Failed to receive shutdown signal");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        let base = Duration::from_secs(1);

        assert_eq!(error_backoff(base, 1), Duration::from_secs(1));
        assert_eq!(error_backoff(base, 2), Duration::from_secs(2));
        assert_eq!(error_backoff(base, 4), Duration::from_secs(8));
        assert_eq!(error_backoff(base, 50), MAX_ERROR_BACKOFF);
    }
}
