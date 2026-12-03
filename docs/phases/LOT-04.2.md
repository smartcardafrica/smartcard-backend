# LOT-04.2 — Sessions, CSRF and Password Recovery

## Objective

Let verified customers sign in with an opaque server-side session,
protect every browser mutation against CSRF, and let users manage
their sessions, change their password and recover a forgotten one.

## Scope

- Migration `0004_create_iam_sessions.sql`: `iam.sessions` (token
  digest only, audience, auth level, idle and absolute expirations,
  revocation reason), partial index of active sessions, column-level
  `UPDATE` grant for `smartcard_api` (no `DELETE`, no re-keying), email
  templates `PASSWORD_RESET` and `PASSWORD_CHANGED`.
- Domain: `SessionId`, `SessionAudience`, `AuthLevel`,
  `RevocationReason`.
- Infrastructure: `CsrfKey` (HMAC-SHA-256 signed double-submit),
  `Argon2idHasher::verify_or_dummy` and `needs_rehash`, rate limiter
  `peek`, use cases `login`, `authenticate`, `logout`, `profile`,
  `list_sessions`, `revoke_session`, `revoke_all_sessions`,
  `change_password`, `request_password_reset`, `confirm_password_reset`.
- Startup diagnostics listing each missing relation and privilege.
- API: cookies `__Host-sc_session` and `__Host-sc_presession`,
  extractors `Meta` and `CurrentActor`, CSRF middleware, trusted proxy
  resolution of the client address (`HTTP_TRUSTED_PROXIES`).
- Endpoints: `GET /auth/csrf`, `POST /auth/login`, `/auth/logout`,
  `/auth/password/reset/request`, `/auth/password/reset/confirm`,
  `GET /me`, `GET /me/sessions`, `DELETE /me/sessions/{id}`,
  `POST /me/sessions/revoke-all`, `POST /me/password/change`.
- Worker: French templates for the reset link and the change notice.

## Key decisions

- Session token: 256 random bits, only its SHA-256 digest is stored.
  Cookie `Path=/; Secure; HttpOnly; SameSite=Lax`, `Max-Age` equal to
  the remaining absolute lifetime. Idle 24 h (sliding, refreshed at most
  every 5 minutes), absolute 7 days.
- Login always rotates: a presented session cookie is revoked
  (`ROTATED`) before the new one is issued.
- CSRF: stateless signed double-submit token bound to the session
  digest or to the pre-session cookie (2 h) before login, sent in
  `X-CSRF-Token`, plus an exact `Origin` check. A missing `Origin` is
  rejected. The middleware covers the `auth` and `me` routers only, so
  routing errors elsewhere (405, 404) keep their LOT-02 behaviour.
- Generic `INVALID_CREDENTIALS` for unknown, wrong-password and
  suspended accounts, with a dummy Argon2id verification for unknown
  addresses. `EMAIL_NOT_VERIFIED` is only returned when the password
  is correct.
- Failure-only limits: 5 per (email, client address) and 20 per email
  per 15 minutes; 3 reset requests per email; 5 reauthentication
  failures per user. No limit on the client address alone (carrier-grade
  NAT is common on Togolese mobile networks). Counter keys are HMAC
  pseudonyms; the IP address is never stored.
- Password reset: 30-minute single-use token in
  `/reset-password#token=`, atomic consumption, all sessions revoked,
  `PASSWORD_CHANGED` notice, no automatic sign-in. A weak new password
  does not consume the token.
- Password change and revoke-all require the current password until
  MFA step-up exists (LOT-04.3). Password change revokes every session
  and issues a new cookie (204); the client fetches a new CSRF token.
- Opportunistic rehash when the stored Argon2id parameters are older
  than the configured ones.
- User agent stored truncated to 256 characters for the session list.

## Deferred

- MFA, staff audience and step-up reauthentication: LOT-04.3.
- Purge of expired sessions, challenges and counters: LOT-04.4.
- Admin revocation (`ACCOUNT_DISABLED`, `ADMIN_REVOKED` reasons are
  reserved in the schema): LOT-04.3 and later.
- `auth.login` service gate: LOT-05 (`platform_config`).

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

`scripts/test-database.sh` now runs `database_foundation`,
`iam_accounts` and `iam_sessions`.

## Status

Compiled and tested by the authoring environment: 233 tests passing,
Clippy clean, the three PostgreSQL suites passing on PostgreSQL 16 with
the production roles and grants (local instance; Docker Hub was not
reachable). Pending: `test-database.sh` with Docker and manual flow.