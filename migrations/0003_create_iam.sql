-- ============================================================
-- LOT-04.1 — IAM: ACCOUNTS, CHALLENGES, ANTI-ABUSE, RBAC CATALOG
-- ============================================================

GRANT USAGE ON SCHEMA iam
    TO smartcard_api, smartcard_worker;


-- ============================================================
-- USERS
-- ============================================================

CREATE TABLE iam.users (
    id UUID PRIMARY KEY,

    -- Normalized by the domain (lowercase ASCII, dots and aliases kept).
    -- NULL only after controlled anonymization.
    email_normalized VARCHAR(254) UNIQUE
        CHECK (
            email_normalized IS NULL
            OR (
                email_normalized = lower(email_normalized)
                AND email_normalized = btrim(email_normalized)
                AND length(email_normalized) BETWEEN 3 AND 254
                AND email_normalized LIKE '_%@_%'
            )
        ),

    -- Argon2id PHC string. Never exposed through the API.
    password_hash TEXT
        CHECK (
            password_hash IS NULL
            OR (
                password_hash LIKE '$argon2id$%'
                AND length(password_hash) <= 512
            )
        ),

    display_name VARCHAR(100)
        CHECK (
            display_name IS NULL
            OR length(btrim(display_name)) > 0
        ),

    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_VERIFICATION'
        CHECK (
            status IN (
                'PENDING_VERIFICATION',
                'ACTIVE',
                'SUSPENDED',
                'DELETION_PENDING',
                'DELETED'
            )
        ),

    email_verified_at TIMESTAMPTZ,

    deleted_at TIMESTAMPTZ,

    version BIGINT NOT NULL DEFAULT 1
        CHECK (version >= 1),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    updated_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    -- Active accounts always have valid credentials.
    CHECK (
        status <> 'ACTIVE'
        OR (
            email_normalized IS NOT NULL
            AND password_hash IS NOT NULL
            AND email_verified_at IS NOT NULL
        )
    ),

    CHECK (
        status <> 'PENDING_VERIFICATION'
        OR (
            email_normalized IS NOT NULL
            AND email_verified_at IS NULL
        )
    ),

    CHECK ((status = 'DELETED') = (deleted_at IS NOT NULL)),

    -- Deleted accounts keep no login identifier or credential.
    CHECK (
        status <> 'DELETED'
        OR (
            email_normalized IS NULL
            AND password_hash IS NULL
            AND display_name IS NULL
        )
    ),

    CHECK (updated_at >= created_at)
);

CREATE INDEX users_status_idx
    ON iam.users (status, created_at);

GRANT SELECT, INSERT
    ON iam.users
    TO smartcard_api;

GRANT UPDATE (
    password_hash,
    display_name,
    status,
    email_verified_at,
    version,
    updated_at
)
    ON iam.users
    TO smartcard_api;


-- ============================================================
-- ONE-TIME AUTHENTICATION CHALLENGES
-- ============================================================

CREATE TABLE iam.auth_challenges (
    id UUID PRIMARY KEY,

    user_id UUID NOT NULL
        REFERENCES iam.users (id),

    purpose VARCHAR(32) NOT NULL
        CHECK (
            purpose IN (
                'EMAIL_VERIFICATION',
                'PASSWORD_RESET'
            )
        ),

    -- SHA-256 digest of a 256-bit token. The token itself is never stored.
    token_digest BYTEA NOT NULL UNIQUE
        CHECK (octet_length(token_digest) = 32),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    expires_at TIMESTAMPTZ NOT NULL,

    consumed_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    CHECK (expires_at > created_at),

    CHECK (consumed_at IS NULL OR revoked_at IS NULL)
);

-- At most one open challenge per account and purpose, expired or not.
-- A new challenge requires revoking the previous one first.
CREATE UNIQUE INDEX auth_challenges_open_idx
    ON iam.auth_challenges (user_id, purpose)
    WHERE consumed_at IS NULL
        AND revoked_at IS NULL;

CREATE INDEX auth_challenges_expiration_idx
    ON iam.auth_challenges (expires_at);

GRANT SELECT, INSERT
    ON iam.auth_challenges
    TO smartcard_api;

GRANT UPDATE (
    consumed_at,
    revoked_at
)
    ON iam.auth_challenges
    TO smartcard_api;


-- ============================================================
-- ANTI-ABUSE COUNTERS
-- ============================================================

CREATE TABLE iam.rate_limit_buckets (
    scope VARCHAR(64) NOT NULL
        CHECK (scope ~ '^[a-z][a-z0-9_.]{0,63}$'),

    -- HMAC-SHA-256 pseudonym of the limited identifier.
    key_digest BYTEA NOT NULL
        CHECK (octet_length(key_digest) = 32),

    window_started_at TIMESTAMPTZ NOT NULL,

    hits INTEGER NOT NULL
        CHECK (hits BETWEEN 1 AND 1000001),

    expires_at TIMESTAMPTZ NOT NULL,

    PRIMARY KEY (scope, key_digest),

    CHECK (expires_at > window_started_at)
);

CREATE INDEX rate_limit_buckets_expiration_idx
    ON iam.rate_limit_buckets (expires_at);

GRANT SELECT, INSERT
    ON iam.rate_limit_buckets
    TO smartcard_api;

GRANT UPDATE (
    window_started_at,
    hits,
    expires_at
)
    ON iam.rate_limit_buckets
    TO smartcard_api;


-- ============================================================
-- ENCRYPTED EMAIL ENVELOPES
-- ============================================================

-- Short-lived XChaCha20-Poly1305 envelopes carrying recipients and
-- one-time links to the worker. The outbox only references their id.
CREATE TABLE iam.email_envelopes (
    id UUID PRIMARY KEY,

    template VARCHAR(32) NOT NULL
        CHECK (
            template IN (
                'EMAIL_VERIFICATION',
                'ACCOUNT_ALREADY_EXISTS'
            )
        ),

    key_id VARCHAR(32) NOT NULL
        CHECK (key_id ~ '^[A-Za-z0-9_-]{1,32}$'),

    nonce BYTEA NOT NULL
        CHECK (octet_length(nonce) = 24),

    ciphertext BYTEA NOT NULL
        CHECK (octet_length(ciphertext) BETWEEN 17 AND 16384),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    expires_at TIMESTAMPTZ NOT NULL,

    CHECK (expires_at > created_at)
);

CREATE INDEX email_envelopes_expiration_idx
    ON iam.email_envelopes (expires_at);

GRANT INSERT
    ON iam.email_envelopes
    TO smartcard_api;

GRANT SELECT, DELETE
    ON iam.email_envelopes
    TO smartcard_worker;


-- ============================================================
-- RBAC CATALOG
-- ============================================================

CREATE TABLE iam.roles (
    key VARCHAR(64) PRIMARY KEY
        CHECK (key ~ '^[A-Z][A-Z0-9_]{1,63}$'),

    label VARCHAR(100) NOT NULL
        CHECK (length(btrim(label)) > 0),

    description VARCHAR(500) NOT NULL,

    -- Staff roles require MFA and the admin audience (LOT-04.3).
    is_staff BOOLEAN NOT NULL,

    -- Technical roles cannot be assigned to interactive accounts.
    is_assignable BOOLEAN NOT NULL,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp()
);

CREATE TABLE iam.permissions (
    key VARCHAR(100) PRIMARY KEY
        CHECK (key ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),

    description VARCHAR(500) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp()
);

CREATE TABLE iam.role_permissions (
    role_key VARCHAR(64) NOT NULL
        REFERENCES iam.roles (key),

    permission_key VARCHAR(100) NOT NULL
        REFERENCES iam.permissions (key),

    PRIMARY KEY (role_key, permission_key)
);

CREATE INDEX role_permissions_permission_idx
    ON iam.role_permissions (permission_key);

CREATE TABLE iam.user_roles (
    user_id UUID NOT NULL
        REFERENCES iam.users (id),

    role_key VARCHAR(64) NOT NULL
        REFERENCES iam.roles (key),

    assigned_by UUID
        REFERENCES iam.users (id),

    assigned_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    reason VARCHAR(500),

    PRIMARY KEY (user_id, role_key),

    -- Self-elevation is forbidden (bootstrap assignments have no assigner).
    CHECK (assigned_by IS NULL OR assigned_by <> user_id)
);

CREATE INDEX user_roles_role_idx
    ON iam.user_roles (role_key);

GRANT SELECT
    ON iam.roles,
        iam.permissions,
        iam.role_permissions,
        iam.user_roles
    TO smartcard_api;


-- ============================================================
-- RBAC SEED (Security Architecture §6.2 and §6.3)
-- ============================================================

INSERT INTO iam.roles (key, label, description, is_staff, is_assignable)
VALUES
    ('CUSTOMER', 'Client', 'Ressources propres uniquement', FALSE, TRUE),
    ('SALES', 'Commercial', 'Commandes affectées et saisie commerciale', TRUE, TRUE),
    ('FINANCE', 'Finance', 'Vérification des paiements et remboursements autorisés', TRUE, TRUE),
    ('PRODUCTION_OPERATOR', 'Opérateur de production', 'Jobs assignés, artefacts nécessaires et contrôle qualité', TRUE, TRUE),
    ('INVENTORY_MANAGER', 'Gestionnaire de stock', 'Lots, mouvements, réservations et supervision du stock', TRUE, TRUE),
    ('SUPPORT', 'Support', 'Recherche limitée, signalements et assistance', TRUE, TRUE),
    ('PLATFORM_ADMIN', 'Administrateur plateforme', 'Configuration, disponibilité des services et supervision', TRUE, TRUE),
    ('SECURITY_ADMIN', 'Administrateur sécurité', 'Rôles, sessions internes et révocations sensibles', TRUE, TRUE),
    ('AUDITOR', 'Auditeur', 'Lecture seule des audits filtrés et expurgés', TRUE, TRUE),
    ('SYSTEM_WORKER', 'Worker système', 'Tâches techniques déclarées, sans connexion interactive', FALSE, FALSE);

INSERT INTO iam.permissions (key, description)
VALUES
    ('platform.config.read', 'Lire la configuration de la plateforme'),
    ('platform.config.write', 'Modifier la configuration de la plateforme'),
    ('platform.services.manage', 'Activer, désactiver ou restreindre les services'),
    ('platform.maintenance.manage', 'Planifier et gérer les maintenances'),
    ('catalog.products.write', 'Modifier les produits du catalogue'),
    ('catalog.preorder.manage', 'Gérer les campagnes de précommande'),
    ('orders.create.staff', 'Saisir une commande pour un client'),
    ('orders.read.assigned', 'Lire les commandes affectées'),
    ('orders.confirm', 'Confirmer une commande'),
    ('orders.cancel.staff', 'Annuler une commande côté personnel'),
    ('payments.record', 'Déclarer un paiement reçu'),
    ('payments.verify', 'Vérifier un paiement'),
    ('payments.reconcile', 'Rapprocher les paiements'),
    ('refunds.request', 'Demander un remboursement'),
    ('refunds.approve', 'Approuver un remboursement'),
    ('refunds.complete', 'Confirmer un remboursement effectué'),
    ('inventory.batches.create', 'Créer un lot de cartes'),
    ('inventory.movements.write', 'Enregistrer un mouvement de stock'),
    ('cards.provision', 'Provisionner des cartes'),
    ('production.jobs.claim', 'Prendre en charge un job de production'),
    ('production.artifacts.read', 'Lire les artefacts de production nécessaires'),
    ('production.qc.submit', 'Soumettre un contrôle qualité'),
    ('cards.activation.rotate', 'Réémettre un code d''activation'),
    ('cards.replace', 'Remplacer une carte'),
    ('cards.revoke.staff', 'Révoquer une carte côté personnel'),
    ('support.customers.lookup', 'Rechercher un client avec champs minimaux'),
    ('support.reports.moderate', 'Modérer les signalements'),
    ('iam.roles.assign', 'Attribuer ou retirer des rôles'),
    ('iam.staff.sessions.revoke', 'Révoquer des sessions du personnel'),
    ('audit.read', 'Lire les audits filtrés'),
    ('audit.export', 'Exporter les audits filtrés');

-- Only grants that §6.3 attributes to a role by default. Permissions
-- marked "explicitly endowed" (cards.activation.rotate, cards.replace,
-- catalog writes for PLATFORM_ADMIN) are intentionally left unassigned
-- until LOT-04.3 defines how individual grants are modelled.
INSERT INTO iam.role_permissions (role_key, permission_key)
VALUES
    ('PLATFORM_ADMIN', 'platform.config.read'),
    ('PLATFORM_ADMIN', 'platform.config.write'),
    ('PLATFORM_ADMIN', 'platform.services.manage'),
    ('PLATFORM_ADMIN', 'platform.maintenance.manage'),

    ('SALES', 'catalog.products.write'),
    ('SALES', 'catalog.preorder.manage'),
    ('SALES', 'orders.create.staff'),
    ('SALES', 'orders.read.assigned'),
    ('SALES', 'orders.confirm'),
    ('SALES', 'orders.cancel.staff'),
    ('SALES', 'payments.record'),

    ('FINANCE', 'payments.record'),
    ('FINANCE', 'payments.verify'),
    ('FINANCE', 'payments.reconcile'),
    ('FINANCE', 'refunds.request'),
    ('FINANCE', 'refunds.approve'),
    ('FINANCE', 'refunds.complete'),

    ('INVENTORY_MANAGER', 'inventory.batches.create'),
    ('INVENTORY_MANAGER', 'inventory.movements.write'),
    ('INVENTORY_MANAGER', 'cards.provision'),

    ('PRODUCTION_OPERATOR', 'production.jobs.claim'),
    ('PRODUCTION_OPERATOR', 'production.artifacts.read'),
    ('PRODUCTION_OPERATOR', 'production.qc.submit'),

    ('SUPPORT', 'support.customers.lookup'),
    ('SUPPORT', 'support.reports.moderate'),

    ('SECURITY_ADMIN', 'iam.roles.assign'),
    ('SECURITY_ADMIN', 'iam.staff.sessions.revoke'),
    ('SECURITY_ADMIN', 'cards.revoke.staff'),
    ('SECURITY_ADMIN', 'audit.read'),

    ('AUDITOR', 'audit.read'),
    ('AUDITOR', 'audit.export');