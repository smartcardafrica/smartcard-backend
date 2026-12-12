# ADR-022 — Explicit RBAC without Universal Administrator

## Status

Accepted (LOT-04.1, LOT-04.3b). Summary of
`ADR-LOT04.3b-authorization-and-roles.md`.

## Decision

- Catalog in migrations: `iam.roles`, `iam.permissions`,
  `iam.role_permissions`. No `admin:*` permission, no super-administrator.
- Code checks permissions (`Permission::IAM_ROLES_ASSIGN`, ...), never
  role names. Each permission checked by code is verified to exist by
  the PostgreSQL tests.
- Permissions are read from PostgreSQL at every request: a role change
  or a suspension applies at the next request of every open session.
- Staff roles are global and distinct from future organization roles
  (`ORG_*`).
- Role management by `SECURITY_ADMIN`: fresh second factor, reason,
  `Idempotency-Key`, audit in the same transaction; no change on one's
  own account; the last active `SECURITY_ADMIN` keeps the role; role
  changes serialized by an advisory lock with the permission checked
  again under the lock.
- Bootstrap: the first administrator is created by the CLI.
- Ownership and tenant checks are added with each module (profiles,
  cards, orders, organizations).

## Consequences

Separation of duties with independent second validation is deferred
while the team is too small to avoid simulating it with two accounts of
one person; every elevation is audited with its reason.