use std::{future::Future, time::Duration};

use smartcard_infrastructure::outbox::{self, ClaimedEvent, FailureKind};

use sqlx::PgPool;
use tokio::time::timeout;

const HANDLER_TIMEOUT: Duration = Duration::from_secs(30);

/// Outcome returned by an event-specific handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerOutcome {
    Success,
    RetryableFailure,
    PermanentFailure,
}

/// Result of a single worker processing iteration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Idle,
    Processed,
    FailureRecorded,
    LeaseLost,
}

/// Claims and processes at most one event.
///
/// No database transaction remains open during handler execution.
pub async fn run_once<H, F>(pool: &PgPool, handler: H) -> Result<RunOutcome, sqlx::Error>
where
    H: FnOnce(ClaimedEvent) -> F,
    F: Future<Output = HandlerOutcome>,
{
    let Some(event) = outbox::claim(pool).await? else {
        return Ok(RunOutcome::Idle);
    };

    let result = timeout(HANDLER_TIMEOUT, handler(event.clone())).await;

    let (acknowledged, outcome) = match result {
        Ok(HandlerOutcome::Success) => {
            (outbox::complete(pool, &event).await?, RunOutcome::Processed)
        }

        Ok(HandlerOutcome::RetryableFailure) => (
            outbox::fail(pool, &event, FailureKind::Retryable).await?,
            RunOutcome::FailureRecorded,
        ),

        Ok(HandlerOutcome::PermanentFailure) => (
            outbox::fail(pool, &event, FailureKind::Permanent).await?,
            RunOutcome::FailureRecorded,
        ),

        Err(_) => (
            outbox::fail(pool, &event, FailureKind::Timeout).await?,
            RunOutcome::FailureRecorded,
        ),
    };

    if !acknowledged {
        tracing::warn!("Outbox event acknowledgement rejected because the lease was lost");

        return Ok(RunOutcome::LeaseLost);
    }

    tracing::debug!(
        outcome = ?outcome,
        "Outbox processing iteration completed"
    );

    Ok(outcome)
}
