-- ============================================================
-- AUDIT
-- ============================================================

CREATE TABLE operations.audit_events (
    id UUID PRIMARY KEY,

    actor_id UUID,

    actor_kind VARCHAR(16) NOT NULL
        CHECK (
            actor_kind IN (
                'USER',
                'STAFF',
                'SYSTEM',
                'SERVICE'
            )
        ),

    action VARCHAR(100) NOT NULL
        CHECK (length(trim(action)) > 0),

    resource_type VARCHAR(100) NOT NULL,

    resource_id UUID,

    outcome VARCHAR(16) NOT NULL
        CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE')),

    reason VARCHAR(500),

    request_id VARCHAR(128) NOT NULL,

    changes_redacted JSONB
        CHECK (
            changes_redacted IS NULL
            OR jsonb_typeof(changes_redacted) = 'object'
        ),

    occurred_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    CHECK (
        actor_kind NOT IN ('USER', 'STAFF')
        OR actor_id IS NOT NULL
    )
);

CREATE INDEX audit_events_resource_idx
    ON operations.audit_events (
        resource_type,
        resource_id,
        occurred_at DESC,
        id DESC
    );

CREATE INDEX audit_events_actor_idx
    ON operations.audit_events (
        actor_id,
        occurred_at DESC,
        id DESC
    )
    WHERE actor_id IS NOT NULL;

GRANT INSERT
    ON operations.audit_events
    TO smartcard_api;


-- ============================================================
-- TRANSACTIONAL OUTBOX
-- ============================================================

CREATE TABLE operations.outbox (
    id UUID PRIMARY KEY,

    event_type VARCHAR(100) NOT NULL
        CHECK (length(trim(event_type)) > 0),

    payload JSONB NOT NULL
        CHECK (jsonb_typeof(payload) = 'object'),

    status VARCHAR(16) NOT NULL DEFAULT 'PENDING'
        CHECK (
            status IN (
                'PENDING',
                'PROCESSING',
                'PUBLISHED',
                'DEAD'
            )
        ),

    attempts INTEGER NOT NULL DEFAULT 0
        CHECK (attempts BETWEEN 0 AND 8),

    dedupe_key VARCHAR(200) UNIQUE,

    available_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    lease_token UUID,

    lease_until TIMESTAMPTZ,

    published_at TIMESTAMPTZ,

    last_error_redacted VARCHAR(100),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    updated_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    CHECK (
        (
            status = 'PROCESSING'
            AND lease_token IS NOT NULL
            AND lease_until IS NOT NULL
        )
        OR
        (
            status <> 'PROCESSING'
            AND lease_token IS NULL
            AND lease_until IS NULL
        )
    ),

    CHECK (
        (status = 'PUBLISHED')
        = (published_at IS NOT NULL)
    ),

    CHECK (
        status <> 'PENDING'
        OR attempts < 8
    )
);

CREATE INDEX outbox_pending_idx
    ON operations.outbox (available_at, id)
    WHERE status = 'PENDING';

CREATE INDEX outbox_expired_lease_idx
    ON operations.outbox (lease_until, id)
    WHERE status = 'PROCESSING';

GRANT INSERT
    ON operations.outbox
    TO smartcard_api;

GRANT SELECT
    ON operations.outbox
    TO smartcard_worker;

GRANT UPDATE (
    status,
    attempts,
    available_at,
    lease_token,
    lease_until,
    published_at,
    last_error_redacted,
    updated_at
)
    ON operations.outbox
    TO smartcard_worker;


-- ============================================================
-- IDEMPOTENCY
-- ============================================================

CREATE TABLE operations.idempotency_records (
    scope VARCHAR(200) NOT NULL,

    key VARCHAR(128) NOT NULL,

    request_hash BYTEA NOT NULL
        CHECK (octet_length(request_hash) = 32),

    state VARCHAR(16) NOT NULL DEFAULT 'IN_PROGRESS'
        CHECK (state IN ('IN_PROGRESS', 'COMPLETED')),

    response_status SMALLINT,

    response_safe JSONB,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    expires_at TIMESTAMPTZ NOT NULL
        DEFAULT (clock_timestamp() + INTERVAL '24 hours'),

    PRIMARY KEY (scope, key),

    CHECK (length(trim(scope)) > 0),

    CHECK (length(trim(key)) > 0),

    CHECK (expires_at > created_at),

    CHECK (
        (
            state = 'IN_PROGRESS'
            AND response_status IS NULL
            AND response_safe IS NULL
        )
        OR
        (
            state = 'COMPLETED'
            AND response_status IS NOT NULL
            AND response_status BETWEEN 200 AND 299
            AND response_safe IS NOT NULL
        )
    )
);

CREATE INDEX idempotency_expiration_idx
    ON operations.idempotency_records (expires_at);

GRANT SELECT, INSERT
    ON operations.idempotency_records
    TO smartcard_api;

GRANT UPDATE (
    state,
    response_status,
    response_safe
)
    ON operations.idempotency_records
    TO smartcard_api;