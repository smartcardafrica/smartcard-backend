-- ============================================================
-- LOT-05.0 — CARD BATCHES AND SUPPLIER FILE
-- ============================================================
--
-- A batch groups the cards ordered from a supplier. Issuing its cards
-- generates their public tokens (printed and written once, for ever)
-- and their NFC write passwords (encrypted, API only). The supplier
-- file is the only place where these passwords appear in clear.
--
-- Not in this lot: supplier directory and stock reception (LOT-10),
-- activation codes and the other card transitions (LOT-08).

GRANT USAGE ON SCHEMA inventory, identity
    TO smartcard_api;


-- ============================================================
-- BATCHES
-- ============================================================

CREATE SEQUENCE inventory.batch_number_seq;

CREATE TABLE inventory.batches (
    id UUID PRIMARY KEY,

    -- Human reference shared with the supplier: B-00001, B-00002...
    reference VARCHAR(16) NOT NULL UNIQUE
        DEFAULT ('B-' || lpad(nextval('inventory.batch_number_seq')::text, 5, '0'))
        CHECK (reference ~ '^B-[0-9]{5,}$'),

    -- Free text until the supplier directory (LOT-10).
    supplier_name VARCHAR(100) NOT NULL
        CHECK (length(btrim(supplier_name)) > 0),

    tag_type VARCHAR(16) NOT NULL
        CHECK (tag_type IN ('NTAG216')),

    ordered_quantity INTEGER NOT NULL
        CHECK (ordered_quantity BETWEEN 1 AND 10000),

    -- Origin of the card URLs, frozen at creation: the URLs of produced
    -- cards never change, even if the configuration does.
    public_base_url VARCHAR(200) NOT NULL
        CHECK (public_base_url ~ '^https://[a-z0-9.-]+\.[a-z0-9-]+(:[0-9]{1,5})?$'),

    notes VARCHAR(500)
        CHECK (notes IS NULL OR length(btrim(notes)) > 0),

    status VARCHAR(16) NOT NULL DEFAULT 'ISSUED'
        CHECK (status IN ('ISSUED', 'ORDERED', 'RECEIVED', 'CANCELLED')),

    -- NULL when created by the operator CLI.
    created_by UUID
        REFERENCES iam.users (id),

    ordered_at TIMESTAMPTZ,

    cancelled_at TIMESTAMPTZ,

    version BIGINT NOT NULL DEFAULT 1
        CHECK (version >= 1),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    updated_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    CHECK (status NOT IN ('ORDERED', 'RECEIVED') OR ordered_at IS NOT NULL),
    CHECK ((status = 'CANCELLED') = (cancelled_at IS NOT NULL)),
    CHECK (updated_at >= created_at)
);

-- Newest batches first (UUIDv7 identifiers follow creation order).
CREATE INDEX batches_status_idx
    ON inventory.batches (status, id);

GRANT USAGE
    ON SEQUENCE inventory.batch_number_seq
    TO smartcard_api;

GRANT SELECT, INSERT
    ON inventory.batches
    TO smartcard_api;

GRANT UPDATE (status, ordered_at, cancelled_at, version, updated_at)
    ON inventory.batches
    TO smartcard_api;


-- ============================================================
-- CARDS
-- ============================================================

-- Serial numbers printed for quality control (SC-000001...). Never
-- used to resolve a card: the public token does.
CREATE SEQUENCE identity.card_serial_seq;

CREATE TABLE identity.cards (
    id UUID PRIMARY KEY,

    -- 26 characters of lowercase base32: 130 random bits. Immutable
    -- (no UPDATE privilege), never reused (UNIQUE, rows never deleted).
    public_token CHAR(26) NOT NULL UNIQUE
        CHECK (public_token ~ '^[a-z2-7]{26}$'),

    serial_number BIGINT NOT NULL UNIQUE
        DEFAULT nextval('identity.card_serial_seq')
        CHECK (serial_number > 0),

    batch_id UUID NOT NULL
        REFERENCES inventory.batches (id),

    -- Virtual cards arrive later.
    kind VARCHAR(16) NOT NULL DEFAULT 'PHYSICAL'
        CHECK (kind IN ('PHYSICAL')),

    status VARCHAR(16) NOT NULL DEFAULT 'CREATED'
        CHECK (
            status IN (
                'CREATED',
                'PROVISIONED',
                'READY',
                'ACTIVE',
                'LOST',
                'DISABLED',
                'REVOKED'
            )
        ),

    revoked_at TIMESTAMPTZ,

    version BIGINT NOT NULL DEFAULT 1
        CHECK (version >= 1),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    updated_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),

    CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
    CHECK (updated_at >= created_at)
);

CREATE INDEX cards_batch_idx
    ON identity.cards (batch_id, serial_number);

-- Revocation is irreversible, whatever the code does.
CREATE FUNCTION identity.cards_keep_revocation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
        RAISE EXCEPTION 'a revoked card cannot change state'
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER cards_keep_revocation
    BEFORE UPDATE OF status ON identity.cards
    FOR EACH ROW
    EXECUTE FUNCTION identity.cards_keep_revocation();

GRANT USAGE
    ON SEQUENCE identity.card_serial_seq
    TO smartcard_api;

GRANT SELECT, INSERT
    ON identity.cards
    TO smartcard_api;

GRANT UPDATE (status, revoked_at, version, updated_at)
    ON identity.cards
    TO smartcard_api;


-- ============================================================
-- CARD SECRETS
-- ============================================================

-- NTAG216 write password (PWD, 4 bytes) and its acknowledgement (PACK,
-- 2 bytes), encrypted with the dedicated NFC keyring (XChaCha20-Poly1305,
-- bound to the card identifier). Kept apart from the card row: reading
-- a card never reads its secret.
CREATE TABLE identity.card_secrets (
    card_id UUID PRIMARY KEY
        REFERENCES identity.cards (id),

    key_id VARCHAR(32) NOT NULL,

    nonce BYTEA NOT NULL
        CHECK (octet_length(nonce) = 24),

    -- 6 bytes of plaintext + 16 bytes of authentication tag.
    ciphertext BYTEA NOT NULL
        CHECK (octet_length(ciphertext) = 22),

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp()
);

GRANT SELECT, INSERT
    ON identity.card_secrets
    TO smartcard_api;


-- ============================================================
-- PERMISSIONS
-- ============================================================

INSERT INTO iam.permissions (key, description)
VALUES
    ('inventory.read', 'Lire les lots de cartes'),
    ('cards.read.staff', 'Consulter les cartes, sans leurs secrets'),
    ('cards.supplier_file.export', 'Exporter le fichier fournisseur d''un lot (URL et mots de passe NFC)');

INSERT INTO iam.role_permissions (role_key, permission_key)
VALUES
    ('INVENTORY_MANAGER', 'inventory.read'),
    ('INVENTORY_MANAGER', 'cards.read.staff'),
    ('INVENTORY_MANAGER', 'cards.supplier_file.export'),

    ('PRODUCTION_OPERATOR', 'inventory.read'),
    ('PRODUCTION_OPERATOR', 'cards.read.staff');