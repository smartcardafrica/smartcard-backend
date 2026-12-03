//! Fixed-window anti-abuse counters stored in PostgreSQL.

use std::time::Duration;

use sqlx::PgPool;

/// Maximum number of hits allowed during a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub max_hits: u32,
    pub window: Duration,
}

/// Result of registering one hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,

    /// Remaining time before the current window resets.
    pub retry_after: Duration,
}

/// Records one hit and reports whether the caller is within the limit.
///
/// The statement runs outside any business transaction so that rejected
/// or failed operations are still counted. `key_digest` must already be
/// a keyed pseudonym (see `LookupKey`): raw identifiers are never stored.
pub async fn hit(
    pool: &PgPool,
    scope: &str,
    key_digest: &[u8; 32],
    policy: RateLimitPolicy,
) -> Result<RateLimitDecision, sqlx::Error> {
    let (hits, remaining_seconds) = sqlx::query_as::<_, (i32, f64)>(
        r#"
        INSERT INTO iam.rate_limit_buckets AS bucket (
            scope,
            key_digest,
            window_started_at,
            hits,
            expires_at
        )
        VALUES (
            $1,
            $2,
            clock_timestamp(),
            1,
            clock_timestamp() + make_interval(secs => $3::double precision)
        )
        ON CONFLICT (scope, key_digest) DO UPDATE
        SET window_started_at = CASE
                WHEN bucket.expires_at <= clock_timestamp()
                    THEN clock_timestamp()
                ELSE bucket.window_started_at
            END,
            hits = CASE
                WHEN bucket.expires_at <= clock_timestamp() THEN 1
                ELSE LEAST(bucket.hits, 1000000) + 1
            END,
            expires_at = CASE
                WHEN bucket.expires_at <= clock_timestamp()
                    THEN clock_timestamp()
                        + make_interval(secs => $3::double precision)
                ELSE bucket.expires_at
            END
        RETURNING
            bucket.hits,
            GREATEST(
                EXTRACT(EPOCH FROM (bucket.expires_at - clock_timestamp())),
                0
            )::double precision
        "#,
    )
    .bind(scope)
    .bind(&key_digest[..])
    .bind(policy.window.as_secs_f64())
    .fetch_one(pool)
    .await?;

    let allowed = u32::try_from(hits).is_ok_and(|hits| hits <= policy.max_hits);

    // Round up so clients never retry slightly too early.
    let retry_after = Duration::from_secs(remaining_seconds.ceil().max(1.0) as u64);

    Ok(RateLimitDecision {
        allowed,
        retry_after,
    })
}

/// Reports whether one more hit would stay within the limit, without
/// recording anything.
///
/// Used for failure-only limits (sign-in, reauthentication): the check
/// happens before the attempt, and only failed attempts call `hit`.
pub async fn peek(
    pool: &PgPool,
    scope: &str,
    key_digest: &[u8; 32],
    policy: RateLimitPolicy,
) -> Result<RateLimitDecision, sqlx::Error> {
    let current = sqlx::query_as::<_, (i32, f64)>(
        r#"
        SELECT
            hits,
            GREATEST(
                EXTRACT(EPOCH FROM (expires_at - clock_timestamp())),
                0
            )::double precision
        FROM iam.rate_limit_buckets
        WHERE scope = $1
            AND key_digest = $2
            AND expires_at > clock_timestamp()
        "#,
    )
    .bind(scope)
    .bind(&key_digest[..])
    .fetch_optional(pool)
    .await?;

    Ok(match current {
        None => RateLimitDecision {
            allowed: true,
            retry_after: Duration::ZERO,
        },

        Some((hits, remaining_seconds)) => RateLimitDecision {
            allowed: u32::try_from(hits).is_ok_and(|hits| hits < policy.max_hits),
            retry_after: Duration::from_secs(remaining_seconds.ceil().max(1.0) as u64),
        },
    })
}
