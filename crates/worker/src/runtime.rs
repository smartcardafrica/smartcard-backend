//! Polling loop with bounded error backoff and graceful shutdown.

use std::{future::Future, time::Duration};

use sqlx::PgPool;
use tokio::time::sleep;

use crate::{
    dispatcher::Dispatcher,
    email::EmailSender,
    processor::{self, RunOutcome},
};

const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(30);

/// Processes outbox events until `shutdown` resolves.
///
/// An in-flight event is always finished before shutdown is honored, so
/// a deployment never abandons a claimed lease on purpose. Busy periods
/// are drained without waiting; idle periods sleep `poll_interval`.
pub async fn run_until<S, F>(
    pool: &PgPool,
    dispatcher: &Dispatcher<S>,
    poll_interval: Duration,
    shutdown: F,
) where
    S: EmailSender,
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);

    let mut consecutive_errors: u32 = 0;

    loop {
        let outcome = processor::run_once(pool, |event| dispatcher.dispatch(event)).await;

        let delay = match outcome {
            Ok(RunOutcome::Idle) => {
                consecutive_errors = 0;
                poll_interval
            }

            Ok(_) => {
                consecutive_errors = 0;
                Duration::ZERO
            }

            Err(_) => {
                consecutive_errors = consecutive_errors.saturating_add(1);

                tracing::warn!(consecutive_errors, "Outbox processing iteration failed");

                error_backoff(poll_interval, consecutive_errors)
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
