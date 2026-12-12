-- ============================================================
-- LOT-04.3b — IAM: AUTHORIZATION AND ROLE MANAGEMENT
-- ============================================================


-- ============================================================
-- ROLE ASSIGNMENTS
-- ============================================================

-- Every assignment states why it exists: the bootstrap CLI records a
-- fixed reason, the administration API requires one from the staff
-- member. No existing row has a NULL reason.
ALTER TABLE iam.user_roles
    ALTER COLUMN reason SET NOT NULL;

ALTER TABLE iam.user_roles
    ADD CONSTRAINT user_roles_reason_check
        CHECK (length(btrim(reason)) > 0);

-- Removing a role deletes its row. The durable history (who, when,
-- why, which role) is the audit log, written in the same transaction.
-- Rows are never updated: no UPDATE privilege is granted.
GRANT DELETE
    ON iam.user_roles
    TO smartcard_api;


-- ============================================================
-- STAFF LIST
-- ============================================================

-- `GET /admin/staff` pages through staff accounts by identifier
-- (UUIDv7, creation order) without scanning customer accounts.
CREATE INDEX users_staff_idx
    ON iam.users (id)
    WHERE account_type = 'STAFF';