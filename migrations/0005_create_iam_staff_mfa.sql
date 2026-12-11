-- ============================================================
-- LOT-04.3a — IAM: STAFF ACCOUNTS, TOTP AND RECOVERY CODES
-- ============================================================


-- ============================================================
-- ACCOUNT TYPE
-- ============================================================

-- Customer and staff accounts are separate identities (LOT-04.3
-- decision): a staff account never signs in on the customer side and a
-- customer account never receives a staff role. The type is fixed at
-- creation: the API role cannot update it.
ALTER TABLE iam.users
    ADD COLUMN account_type VARCHAR(16) NOT NULL DEFAULT 'CUSTOMER'
        CHECK (account_type IN ('CUSTOMER', 'STAFF'));


-- ============================================================
-- CHALLENGE PURPOSES
-- ============================================================

ALTER TABLE iam.auth_challenges
    DROP CONSTRAINT auth_challenges_purpose_check;

ALTER TABLE iam.auth_challenges
    ADD CONSTRAINT auth_challenges_purpose_check
        CHECK (
            purpose IN (
                'EMAIL_VERIFICATION',
                'PASSWORD_RESET',
                'STAFF_ENROLLMENT',
                'MFA_LOGIN'
            )
        );


-- ============================================================
-- SESSION REAUTHENTICATION
-- ============================================================

-- A reauthentication moves `auth_time` forward, after `created_at`.
ALTER TABLE iam.sessions
    DROP CONSTRAINT sessions_check3;

ALTER TABLE iam.sessions
    ADD CONSTRAINT sessions_auth_time_check
        CHECK (auth_time >= created_at AND auth_time <= last_seen_at);

GRANT UPDATE (auth_time)
    ON iam.sessions
    TO smartcard_api;


-- ============================================================
-- MFA CREDENTIALS
-- ============================================================

CREATE TABLE iam.mfa_credentials (
    id UUID PRIMARY KEY,

    user_id UUID NOT NULL
        REFERENCES iam.users (id),

    -- WebAuthn is reserved for a later lot.
    kind VARCHAR(16) NOT NULL
        CHECK (kind IN ('TOTP', 'WEBAUTHN')),

    status VARCHAR(16) NOT NULL
        CHECK (status IN ('PENDING', 'ACTIVE', 'REVOKED')),

    -- TOTP secret encrypted with the dedicated MFA keyring
    -- (XChaCha20-Poly1305, bound to the credential identifier).
    secret_key_id VARCHAR(32) NOT NULL,

    secret_nonce BYTEA NOT NULL
        CHECK (octet_length(secret_nonce) = 24),

    secret_ciphertext BYTEA NOT NULL
        CHECK (octet_length(secret_ciphertext) BETWEEN 17 AND 1024),

    -- Last accepted TOTP time step: a code is never accepted twice.
    last_used_step BIGINT
        CHECK (last_used_step IS NULL OR last_used_step >= 0),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    confirmed_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    CHECK ((status = 'ACTIVE') = (confirmed_at IS NOT NULL AND revoked_at IS NULL)),

    CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL))
);

-- One active and one pending factor of each kind per account.
CREATE UNIQUE INDEX mfa_credentials_active_idx
    ON iam.mfa_credentials (user_id, kind)
    WHERE status = 'ACTIVE';

CREATE UNIQUE INDEX mfa_credentials_pending_idx
    ON iam.mfa_credentials (user_id, kind)
    WHERE status = 'PENDING';

GRANT SELECT, INSERT
    ON iam.mfa_credentials
    TO smartcard_api;

GRANT UPDATE (
    status,
    last_used_step,
    confirmed_at,
    revoked_at
)
    ON iam.mfa_credentials
    TO smartcard_api;


-- ============================================================
-- MFA RECOVERY CODES
-- ============================================================

CREATE TABLE iam.mfa_recovery_codes (
    id UUID PRIMARY KEY,

    user_id UUID NOT NULL
        REFERENCES iam.users (id),

    -- HMAC-SHA-256 of the normalized 128-bit code (lookup key).
    code_digest BYTEA NOT NULL UNIQUE
        CHECK (octet_length(code_digest) = 32),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    used_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    CHECK (used_at IS NULL OR revoked_at IS NULL)
);

CREATE INDEX mfa_recovery_codes_user_idx
    ON iam.mfa_recovery_codes (user_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

GRANT SELECT, INSERT
    ON iam.mfa_recovery_codes
    TO smartcard_api;

GRANT UPDATE (used_at, revoked_at)
    ON iam.mfa_recovery_codes
    TO smartcard_api;


-- ============================================================
-- BOOTSTRAP ROLE ASSIGNMENT
-- ============================================================

-- `smartcard-admin create-staff` assigns the first roles. Role changes
-- through the API (and DELETE) come with LOT-04.3b.
GRANT INSERT
    ON iam.user_roles
    TO smartcard_api;