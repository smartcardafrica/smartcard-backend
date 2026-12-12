-- ============================================================
-- LOT-04.4 — DATA RETENTION: WORKER PURGE
-- ============================================================
--
-- The worker deletes expired technical data in small batches.
-- It receives DELETE plus SELECT on the key and date columns only:
-- it can find and remove rows, never read tokens, digests, user
-- agents or stored responses.
--
-- Retention (grace period configured in the worker, 30 days):
-- - email envelopes, rate-limit counters, idempotency records:
--   deleted as soon as they expire (no value afterwards);
-- - challenges and sessions: deleted once ended for the grace period
--   (security investigations);
-- - published outbox events: deleted after the grace period; dead
--   events (retries exhausted) are kept for diagnosis.


-- ============================================================
-- CHALLENGES
-- ============================================================

GRANT SELECT (id, expires_at), DELETE
    ON iam.auth_challenges
    TO smartcard_worker;


-- ============================================================
-- SESSIONS
-- ============================================================

-- End of a session: idle timeout, absolute timeout or revocation,
-- whichever comes first. The purge query uses the same expression.
CREATE INDEX sessions_ended_idx
    ON iam.sessions (
        (LEAST(
            idle_expires_at,
            absolute_expires_at,
            COALESCE(revoked_at, 'infinity'::timestamptz)
        ))
    );

GRANT SELECT (id, idle_expires_at, absolute_expires_at, revoked_at), DELETE
    ON iam.sessions
    TO smartcard_worker;


-- ============================================================
-- ANTI-ABUSE COUNTERS
-- ============================================================

GRANT SELECT (scope, key_digest, expires_at), DELETE
    ON iam.rate_limit_buckets
    TO smartcard_worker;


-- ============================================================
-- IDEMPOTENCY
-- ============================================================

GRANT SELECT (scope, key, expires_at), DELETE
    ON operations.idempotency_records
    TO smartcard_worker;


-- ============================================================
-- OUTBOX
-- ============================================================

CREATE INDEX outbox_published_idx
    ON operations.outbox (published_at)
    WHERE status = 'PUBLISHED';

GRANT DELETE
    ON operations.outbox
    TO smartcard_worker;