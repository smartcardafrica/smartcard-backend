//! Purge of expired technical data (run by the worker).
//!
//! Each target is deleted in small batches, each batch in its own
//! statement: no long transaction, no long lock, and an interrupted
//! purge simply resumes at the next run. Dates are compared with the
//! database clock, never with the worker clock.

use std::time::Duration;

use sqlx::PgPool;

/// Longest accepted grace period.
pub const MAX_GRACE_DAYS: u32 = 365;

/// Bounds of one batch (rows deleted by one statement).
pub const BATCH_SIZE_RANGE: std::ops::RangeInclusive<i64> = 100..=10_000;

/// Batches per target and per run: bounds the duration of one run.
const MAX_BATCHES_PER_TARGET: u32 = 100;

/// Data purged by the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeTarget {
    /// Encrypted email payloads, deleted when expired.
    EmailEnvelopes,

    /// Anti-abuse counters, deleted when their window expired.
    RateLimitBuckets,

    /// Stored idempotent responses, deleted when expired.
    IdempotencyRecords,

    /// Verification, reset, enrollment and MFA challenges, deleted
    /// after the grace period following their expiration.
    AuthChallenges,

    /// Sessions, deleted after the grace period following their end.
    Sessions,

    /// Published outbox events, deleted after the grace period.
    /// Dead events (retries exhausted) are kept for diagnosis.
    PublishedOutboxEvents,
}

impl PurgeTarget {
    pub const ALL: [Self; 6] = [
        Self::EmailEnvelopes,
        Self::RateLimitBuckets,
        Self::IdempotencyRecords,
        Self::AuthChallenges,
        Self::Sessions,
        Self::PublishedOutboxEvents,
    ];

    /// Stable, low-cardinality name (metrics label and logs).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailEnvelopes => "email_envelopes",
            Self::RateLimitBuckets => "rate_limit_buckets",
            Self::IdempotencyRecords => "idempotency_records",
            Self::AuthChallenges => "auth_challenges",
            Self::Sessions => "sessions",
            Self::PublishedOutboxEvents => "outbox_published",
        }
    }

    /// Whether the target keeps ended rows for the grace period.
    pub const fn uses_grace(self) -> bool {
        matches!(
            self,
            Self::AuthChallenges | Self::Sessions | Self::PublishedOutboxEvents
        )
    }

    /// Deletes one batch: `$1` = batch size, `$2` = grace in seconds
    /// (only for targets using the grace period).
    const fn statement(self) -> &'static str {
        match self {
            Self::EmailEnvelopes => {
                r#"
                DELETE FROM iam.email_envelopes
                WHERE id IN (
                    SELECT id
                    FROM iam.email_envelopes
                    WHERE expires_at < clock_timestamp()
                    ORDER BY expires_at
                    LIMIT $1
                )
                "#
            }

            Self::RateLimitBuckets => {
                r#"
                DELETE FROM iam.rate_limit_buckets
                WHERE (scope, key_digest) IN (
                    SELECT scope, key_digest
                    FROM iam.rate_limit_buckets
                    WHERE expires_at < clock_timestamp()
                    ORDER BY expires_at
                    LIMIT $1
                )
                "#
            }

            Self::IdempotencyRecords => {
                r#"
                DELETE FROM operations.idempotency_records
                WHERE (scope, key) IN (
                    SELECT scope, key
                    FROM operations.idempotency_records
                    WHERE expires_at < clock_timestamp()
                    ORDER BY expires_at
                    LIMIT $1
                )
                "#
            }

            Self::AuthChallenges => {
                r#"
                DELETE FROM iam.auth_challenges
                WHERE id IN (
                    SELECT id
                    FROM iam.auth_challenges
                    WHERE expires_at
                        < clock_timestamp() - make_interval(secs => $2::double precision)
                    ORDER BY expires_at
                    LIMIT $1
                )
                "#
            }

            Self::Sessions => {
                r#"
                DELETE FROM iam.sessions
                WHERE id IN (
                    SELECT id
                    FROM iam.sessions
                    WHERE LEAST(
                            idle_expires_at,
                            absolute_expires_at,
                            COALESCE(revoked_at, 'infinity'::timestamptz)
                        )
                        < clock_timestamp() - make_interval(secs => $2::double precision)
                    LIMIT $1
                )
                "#
            }

            Self::PublishedOutboxEvents => {
                r#"
                DELETE FROM operations.outbox
                WHERE id IN (
                    SELECT id
                    FROM operations.outbox
                    WHERE status = 'PUBLISHED'
                        AND published_at
                            < clock_timestamp() - make_interval(secs => $2::double precision)
                    ORDER BY published_at
                    LIMIT $1
                )
                "#
            }
        }
    }
}

/// How long ended data is kept, and how it is deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Grace period after the end of challenges, sessions and
    /// published outbox events.
    pub grace: Duration,

    /// Rows deleted per statement.
    pub batch_size: i64,
}

impl RetentionPolicy {
    /// Reference policy: 30 days, batches of 1 000 rows.
    pub fn reference() -> Self {
        Self {
            grace: Duration::from_secs(30 * 24 * 3600),
            batch_size: 1_000,
        }
    }
}

/// Rows deleted for one target during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgedRows {
    pub target: PurgeTarget,
    pub rows: u64,

    /// `true` when the batch limit stopped the run before the end.
    pub truncated: bool,
}

/// Deletes the expired rows of every target.
///
/// Stops at the first database error: what was already deleted stays
/// deleted, the remaining rows are purged at the next run.
pub async fn purge_expired(
    pool: &PgPool,
    policy: &RetentionPolicy,
) -> Result<Vec<PurgedRows>, sqlx::Error> {
    let mut report = Vec::with_capacity(PurgeTarget::ALL.len());

    for target in PurgeTarget::ALL {
        report.push(purge_target(pool, target, policy).await?);
    }

    Ok(report)
}

async fn purge_target(
    pool: &PgPool,
    target: PurgeTarget,
    policy: &RetentionPolicy,
) -> Result<PurgedRows, sqlx::Error> {
    let mut rows = 0;

    for _ in 0..MAX_BATCHES_PER_TARGET {
        let mut query = sqlx::query(target.statement()).bind(policy.batch_size);

        if target.uses_grace() {
            query = query.bind(policy.grace.as_secs_f64());
        }

        let deleted = query.execute(pool).await?.rows_affected();

        rows += deleted;

        if deleted < policy.batch_size.unsigned_abs() {
            return Ok(PurgedRows {
                target,
                rows,
                truncated: false,
            });
        }
    }

    Ok(PurgedRows {
        target,
        rows,
        truncated: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_names_are_stable_and_unique() {
        let names: Vec<&str> = PurgeTarget::ALL
            .iter()
            .map(|target| target.as_str())
            .collect();

        assert_eq!(
            names,
            [
                "email_envelopes",
                "rate_limit_buckets",
                "idempotency_records",
                "auth_challenges",
                "sessions",
                "outbox_published",
            ]
        );
    }

    #[test]
    fn every_statement_is_a_bounded_delete() {
        for target in PurgeTarget::ALL {
            let statement = target.statement();

            assert!(statement.trim_start().starts_with("DELETE FROM"));
            assert!(statement.contains("LIMIT $1"), "{}", target.as_str());
            assert_eq!(
                statement.contains("$2"),
                target.uses_grace(),
                "{}",
                target.as_str()
            );
            assert!(statement.contains("clock_timestamp()"));
        }
    }

    #[test]
    fn dead_outbox_events_are_never_purged() {
        assert!(
            PurgeTarget::PublishedOutboxEvents
                .statement()
                .contains("status = 'PUBLISHED'")
        );
    }

    #[test]
    fn reference_policy_keeps_thirty_days() {
        let policy = RetentionPolicy::reference();

        assert_eq!(policy.grace, Duration::from_secs(2_592_000));
        assert!(BATCH_SIZE_RANGE.contains(&policy.batch_size));
    }
}
