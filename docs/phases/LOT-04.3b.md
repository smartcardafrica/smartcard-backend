# LOT-04.3b — Authorization and Staff Role Management

## Objective

Let security administrators manage staff roles and sessions from the
administration application, with permissions checked from the role
catalog at every request and no possible self-elevation or lockout.

## Scope

- Migration `0006_create_iam_role_management.sql`:
  - `iam.user_roles.reason` required (`NOT NULL`, not blank);
  - `DELETE` on `iam.user_roles` for the API role (never `UPDATE`);
  - partial index `users_staff_idx` for the staff list.
- Domain: `Permission` (checked permissions), `SECURITY_ADMIN_ROLE`,
  `is_role_key`, `ActionReason` (10 to 500 characters, no control
  characters).
- Application: `IdempotencyKey` (16 to 128 `[A-Za-z0-9_-]`), audit
  actions `iam.authorization.denied`, `iam.role.assigned`,
  `iam.role.revoked`, `iam.staff.sessions_revoked`.
- Infrastructure:
  - `iam/authorization.rs`: `authorize`, `has_permission`, audited
    refusals;
  - `iam/roles.rs`: `role_catalog`, `staff_members`, `staff_roles`,
    `assign_staff_role`, `revoke_staff_role`, `revoke_staff_sessions`;
  - `IamAccounts::new` refuses an MFA keyring that is not the dedicated
    one (fix shipped just before this lot).
- API: `RequiredIdempotencyKey` extractor, `Idempotent-Replayed`
  response header, error codes `FORBIDDEN`, `SELF_ACTION_FORBIDDEN`,
  `LAST_SECURITY_ADMIN`, `INVALID_STATE`, `IDEMPOTENCY_CONFLICT`,
  `REQUEST_IN_PROGRESS`, `INVALID_CURSOR`.
- Endpoints (administration zone):
  - `GET /admin/roles` (`iam.roles.assign`);
  - `GET /admin/staff?limit=&cursor=` (`iam.roles.assign`);
  - `GET /admin/users/{id}/roles` (`iam.roles.assign`);
  - `POST /admin/users/{id}/roles` (`iam.roles.assign`, R, I);
  - `POST /admin/users/{id}/roles/{key}/revoke` (`iam.roles.assign`, R, I);
  - `POST /admin/users/{id}/sessions/revoke-all`
    (`iam.staff.sessions.revoke`, R, I).

## Decisions (validated on 12 December 2026)

1. Role removal is a `POST .../revoke` action carrying a reason, not a
   `DELETE` with a body.
2. Removal deletes the `iam.user_roles` row; the history is the audit
   log, written in the same transaction.
3. The lot includes the staff list and the revocation of the sessions
   of a staff member.
4. The independent second validation ("D") for privilege elevation is
   deferred and documented as an exception (see ADR).

## Technical choices

- Permission checks read `users` → `user_roles` → `roles` →
  `role_permissions` at every request: a removed role takes effect at
  the next request of every open session. Only active staff accounts in
  MFA staff sessions hold permissions.
- Order of a command: permission (refusal audited), fresh second factor
  (5 minutes), own account refused (audited), then one transaction:
  global advisory lock `pg_advisory_xact_lock`, permission checked again
  under the lock, idempotency reservation, target row lock, change,
  audit event, stored response, commit.
- The global lock serializes role changes: two security administrators
  removing each other at the same time cannot both succeed (tested: the
  test fails without the lock).
- Last security administrator: after the removal, at least one active
  staff account with `SECURITY_ADMIN` and an active factor must remain,
  otherwise `409 LAST_SECURITY_ADMIN` and nothing changes.
- Idempotency: scope = actor + method + canonical route + target,
  request hash = SHA-256 of the validated body; only successful
  responses are stored (a refused command can be retried with the same
  key once the cause is fixed).
- Roles can be assigned to pending and active staff accounts, never to
  customer accounts (`404`) nor to suspended or deleted ones (`409`).

## Deferred

- Second independent validation for privilege elevation.
- Staff suspension and restoration (`iam.users.suspend*`).
- Customer lookup by support (`support.customers.lookup`).
- Audit reading and export routes.
- Purge of expired idempotency records (LOT-04.4).

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

`scripts/test-database.sh` now runs `database_foundation`,
`iam_accounts`, `iam_sessions`, `iam_staff` and `iam_roles`.

## Status

Compiled and tested by the authoring environment: 288 tests passing,
Clippy clean, the five PostgreSQL suites passing on PostgreSQL 16 with
the production roles and grants, manual CLI and curl flow (catalog,
staff list, assignment, replay, self-assignment refused, removal,
session revocation; logs free of reasons, emails and identifiers).
Pending: `test-database.sh` with Docker and manual validation.