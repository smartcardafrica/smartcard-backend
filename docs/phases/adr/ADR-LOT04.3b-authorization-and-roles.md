# ADR — Permission-Based Authorization and Staff Role Management

## Status

Proposed (LOT-04.3b).

## Context

The security architecture forbids `if admin` shortcuts, self-elevation
and the removal of the last active security administrator. Role changes
require a fresh second factor, a reason and an idempotency key. The
pilot team is very small.

## Decisions

1. Code checks permissions (`Permission::IAM_ROLES_ASSIGN`, ...), never
   role names. The catalog (`roles`, `permissions`, `role_permissions`)
   stays in migrations; each permission checked by code is verified to
   exist by the PostgreSQL test suite.
2. Permissions are read from PostgreSQL at every request (no cache, no
   copy in the session): a role change applies at once.
3. Role changes are serialized by one transaction-level advisory lock,
   and the actor's permission is checked again under the lock.
4. A staff member never changes their own roles or sessions through the
   API. The last active `SECURITY_ADMIN` cannot lose the role.
5. Removing a role deletes its row; the audit log, written in the same
   transaction, is the history (actor, target, role, reason, request).
6. Removal is `POST /admin/users/{id}/roles/{key}/revoke` with a reason.
7. Role and session commands require `Idempotency-Key`; successful
   responses are stored and replayed (`Idempotent-Replayed: true`).
8. Exception: the independent second validation for privilege elevation
   is not implemented. With one or two operators it would be simulated
   by two accounts of the same person, which the security architecture
   forbids. Every elevation is audited with its reason instead.

## Consequences

- One query per protected request; acceptable at the pilot scale, to
  revisit with measurements before any cache.
- The CLI remains the recovery path: `create-staff` can create a new
  security administrator when none can sign in.
- The second validation must be designed before the team grows or
  before external staff receive `SECURITY_ADMIN`.