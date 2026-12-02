# LOT-04.1 — Accounts and Emails

## Objective

Create customer accounts with verified email addresses, without
revealing whether an address is already registered, and deliver
transactional emails reliably through the outbox worker.

## Scope

- Migration `0003_create_iam.sql`: `iam.users`, `iam.auth_challenges`,
  `iam.rate_limit_buckets`, `iam.email_envelopes`, RBAC catalog
  (`roles`, `permissions`, `role_permissions`, `user_roles`) with seed,
  minimal grants for `smartcard_api` and `smartcard_worker`.
- Domain: `UserId`, `EmailAddress`, `Password`, `DisplayName`,
  `UserStatus`, `ChallengePurpose`.
- Infrastructure: Argon2id hasher (blocking pool + semaphore), 256-bit
  tokens stored as SHA-256 digests, XChaCha20-Poly1305 envelopes with
  key identifiers, HMAC-SHA-256 lookup keys, PostgreSQL rate limiter.
- Use cases: registration, email verification, verification resend.
- Worker binary `smartcard-worker`: polling loop, handler registry,
  SMTP delivery (`lettre`), graceful shutdown. Mailpit for local use.
- Endpoints: `POST /api/v1/auth/register`, `/auth/email/verify`,
  `/auth/email/resend`.

## Key decisions

- Generic `202 {"status":"ACCEPTED"}` for registration and resend.
  An Argon2id hash is computed in every branch.
- Existing active account: the owner receives a notice, nothing changes.
- Existing pending account: the latest registration replaces the
  credentials and revokes previous links (prevents pre-registration
  squatting of an address).
- Links: `WEB_PUBLIC_BASE_URL/verify-email#token=...`. The fragment is
  never sent to servers; the page posts the token.
- Outbox payloads contain only an envelope id. Recipients and links are
  encrypted in `iam.email_envelopes`, deleted after delivery.
- Common password list: SecLists xato-net 1M filtered to 15–128
  characters (10,898 entries). The 10k list contained a single entry of
  15 characters or more.
- `EmailConfig` lives in the worker, not in the API `Config`: the API
  never holds SMTP credentials.
- No `chrono` dependency yet: expirations are evaluated in SQL.

## Deferred

- CSRF, `Origin` checks and per-IP limits: LOT-04.2 (trusted proxy).
- `auth.register` service gate: LOT-05 (`platform_config`).
- Purge of expired challenges, counters and envelopes: LOT-04.4.
- Individual permission grants ("explicitly endowed"): LOT-04.3.

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

## Status

Proposed. Not yet compiled: the authoring environment had no access to
crates.io. SQL validated on PostgreSQL 16 with the production grants.