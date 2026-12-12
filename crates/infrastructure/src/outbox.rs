use serde_json::Value;

use smartcard_application::outbox::OutboxEvent;
use smartcard_domain::identifiers::EventId;

use sqlx::{PgPool, Postgres, Transaction};

use uuid::Uuid;

pub const MAX_ATTEMPTS: i32 = 8;
pub const LEASE_SECONDS: i32 = 60;

/// An event temporarily owned by a worker.
#[derive(Debug, Clone)]
pub struct ClaimedEvent {
    pub id: EventId,
    pub event_type: String,
    pub payload: Value,
    pub attempts: i32,
    pub lease_token: Uuid,
}

type ClaimedRow = (Uuid, String, Value, i32, Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    Retryable,
    Permanent,
    Timeout,
}

impl FailureKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Retryable => "HANDLER_FAILED",
            Self::Permanent => "PERMANENT_FAILURE",
            Self::Timeout => "HANDLER_TIMEOUT",
        }
    }

    const fn is_permanent(self) -> bool {
        matches!(self, Self::Permanent)
    }
}

/// Persists an event inside the caller-owned transaction.
pub async fn append(
    transaction: &mut Transaction<'_, Postgres>,
    event: &OutboxEvent,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO operations.outbox (
            id,
            event_type,
            payload,
            dedupe_key
        )
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(event.id.as_uuid())
    .bind(&event.event_type)
    .bind(&event.payload)
    .bind(event.dedupe_key.as_deref())
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

/// Marks exhausted events with expired leases as dead.
async fn reap_exhausted(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        WITH expired AS (
            SELECT id
            FROM operations.outbox
            WHERE status = 'PROCESSING'
                AND lease_until <= clock_timestamp()
                AND attempts >= $1
            ORDER BY lease_until, id
            LIMIT 100
            FOR UPDATE SKIP LOCKED
        )
        UPDATE operations.outbox AS event
        SET status = 'DEAD',
            lease_token = NULL,
            lease_until = NULL,
            last_error_redacted = 'LEASE_EXPIRED',
            updated_at = clock_timestamp()
        FROM expired
        WHERE event.id = expired.id
        "#,
    )
    .bind(MAX_ATTEMPTS)
    .execute(pool)
    .await?;

    Ok(())
}

/// Claims one available event without retaining a database transaction.
pub async fn claim(pool: &PgPool) -> Result<Option<ClaimedEvent>, sqlx::Error> {
    reap_exhausted(pool).await?;

    let lease_token = Uuid::now_v7();

    let row = sqlx::query_as::<_, ClaimedRow>(
        r#"
        WITH candidate AS (
            SELECT id
            FROM operations.outbox
            WHERE attempts < $1
                AND (
                    (
                        status = 'PENDING'
                        AND available_at <= clock_timestamp()
                    )
                    OR
                    (
                        status = 'PROCESSING'
                        AND lease_until <= clock_timestamp()
                    )
                )
            ORDER BY available_at, id
            LIMIT 1
            FOR UPDATE SKIP LOCKED
        )
        UPDATE operations.outbox AS event
        SET status = 'PROCESSING',
            attempts = event.attempts + 1,
            lease_token = $2,
            lease_until = clock_timestamp()
                + make_interval(secs => $3::double precision),
            updated_at = clock_timestamp()
        FROM candidate
        WHERE event.id = candidate.id
        RETURNING
            event.id,
            event.event_type,
            event.payload,
            event.attempts,
            event.lease_token
        "#,
    )
    .bind(MAX_ATTEMPTS)
    .bind(lease_token)
    .bind(f64::from(LEASE_SECONDS))
    .fetch_optional(pool)
    .await?;

    Ok(row.map(
        |(id, event_type, payload, attempts, lease_token)| ClaimedEvent {
            id: EventId::from_uuid(id),
            event_type,
            payload,
            attempts,
            lease_token,
        },
    ))
}

/// Acknowledges an event only while the worker owns a valid lease.
pub async fn complete(pool: &PgPool, event: &ClaimedEvent) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        r#"
        UPDATE operations.outbox
        SET status = 'PUBLISHED',
            published_at = clock_timestamp(),
            lease_token = NULL,
            lease_until = NULL,
            last_error_redacted = NULL,
            updated_at = clock_timestamp()
        WHERE id = $1
            AND lease_token = $2
            AND status = 'PROCESSING'
            AND lease_until > clock_timestamp()
        "#,
    )
    .bind(event.id.as_uuid())
    .bind(event.lease_token)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Schedules a bounded retry or marks the event as dead.
pub async fn fail(
    pool: &PgPool,
    event: &ClaimedEvent,
    failure: FailureKind,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        r#"
        UPDATE operations.outbox
        SET status = CASE
                WHEN $3 OR attempts >= $4 THEN 'DEAD'
                ELSE 'PENDING'
            END,
            available_at = CASE
                WHEN $3 OR attempts >= $4
                    THEN available_at
                ELSE clock_timestamp() + make_interval(
                    secs => LEAST(
                        300.0,
                        power(
                            2.0::double precision,
                            (attempts - 1)::double precision
                        ) + random()
                    )
                )
            END,
            lease_token = NULL,
            lease_until = NULL,
            last_error_redacted = $5,
            updated_at = clock_timestamp()
        WHERE id = $1
            AND lease_token = $2
            AND status = 'PROCESSING'
            AND lease_until > clock_timestamp()
        "#,
    )
    .bind(event.id.as_uuid())
    .bind(event.lease_token)
    .bind(failure.is_permanent())
    .bind(MAX_ATTEMPTS)
    .bind(failure.as_str())
    .execute(pool)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Events waiting for delivery and events that exhausted their retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxBacklog {
    pub pending: i64,

    /// `DEAD` events: never retried, kept for diagnosis.
    pub dead: i64,
}

/// Counts pending and dead events (worker metrics).
pub async fn backlog(pool: &PgPool) -> Result<OutboxBacklog, sqlx::Error> {
    let (pending, dead) = sqlx::query_as::<_, (i64, i64)>(
        r#"
        SELECT
            count(*) FILTER (WHERE status = 'PENDING'),
            count(*) FILTER (WHERE status = 'DEAD')
        FROM operations.outbox
        "#,
    )
    .fetch_one(pool)
    .await?;

    Ok(OutboxBacklog { pending, dead })
}
