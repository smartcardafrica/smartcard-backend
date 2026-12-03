-- ============================================================
-- LOT-04.2 — IAM: WEB SESSIONS AND PASSWORD EMAILS
-- ============================================================


-- ============================================================
-- WEB SESSIONS
-- ============================================================

-- Opaque server-side sessions. The cookie carries a 256-bit secret;
-- only its SHA-256 digest is stored.
CREATE TABLE iam.sessions (
    id UUID PRIMARY KEY,

    user_id UUID NOT NULL
        REFERENCES iam.users (id),

    token_digest BYTEA NOT NULL UNIQUE
        CHECK (octet_length(token_digest) = 32),

    -- Customer and staff sessions never share cookies (LOT-04.3).
    audience VARCHAR(32) NOT NULL
        CHECK (audience IN ('CUSTOMER_WEB', 'STAFF_WEB')),

    auth_level VARCHAR(32) NOT NULL
        CHECK (auth_level IN ('PASSWORD', 'MFA')),

    -- Time of the last primary authentication, for freshness checks.
    auth_time TIMESTAMPTZ NOT NULL,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    last_seen_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    idle_expires_at TIMESTAMPTZ NOT NULL,

    absolute_expires_at TIMESTAMPTZ NOT NULL,

    -- Truncated device hint shown in the session list. No IP address.
    user_agent VARCHAR(256),

    revoked_at TIMESTAMPTZ,

    revocation_reason VARCHAR(32)
        CHECK (
            revocation_reason IN (
                'LOGOUT',
                'USER_REVOKED',
                'REVOKE_ALL',
                'ROTATED',
                'PASSWORD_CHANGED',
                'PASSWORD_RESET',
                'ACCOUNT_DISABLED',
                'ADMIN_REVOKED'
            )
        ),

    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),

    CHECK (absolute_expires_at > created_at),

    CHECK (idle_expires_at <= absolute_expires_at),

    CHECK (auth_time <= created_at)
);

CREATE INDEX sessions_user_active_idx
    ON iam.sessions (user_id, created_at DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX sessions_expiration_idx
    ON iam.sessions (absolute_expires_at);

GRANT SELECT, INSERT
    ON iam.sessions
    TO smartcard_api;

GRANT UPDATE (
    last_seen_at,
    idle_expires_at,
    revoked_at,
    revocation_reason
)
    ON iam.sessions
    TO smartcard_api;


-- ============================================================
-- PASSWORD EMAIL TEMPLATES
-- ============================================================

ALTER TABLE iam.email_envelopes
    DROP CONSTRAINT email_envelopes_template_check;

ALTER TABLE iam.email_envelopes
    ADD CONSTRAINT email_envelopes_template_check
        CHECK (
            template IN (
                'EMAIL_VERIFICATION',
                'ACCOUNT_ALREADY_EXISTS',
                'PASSWORD_RESET',
                'PASSWORD_CHANGED'
            )
        );