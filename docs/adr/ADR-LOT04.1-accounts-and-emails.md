# ADR — Accounts, Email Verification and Transactional Email

## Status

Validated: automated suites, `test-database.sh` and manual Mailpit
flow (commits `a51ca05`, `1bb25bf`).

## Context

SmartCard needs customer accounts identified by email and password.
Registration must not reveal which addresses have accounts. Emails
must be sent reliably, after commit, without placing secrets or
personal data in logs, telemetry or the generic outbox.

## Decisions

1. Passwords: 15 to 128 characters (at most 1024 bytes), no
   composition rules, local common-password list, Argon2id with the
   OWASP minimum m=19 MiB, t=2, p=1, configurable upwards only.
2. Hashing runs on Tokio's blocking pool behind a semaphore with a
   deadline shorter than the HTTP timeout.
3. Email normalization: trim and ASCII lowercase; dots and `+` aliases
   are preserved; non-ASCII addresses are rejected for now.
4. One-time tokens: 256-bit CSPRNG values, base64url, stored as
   SHA-256 digests; one open challenge per account and purpose,
   enforced by a partial unique index.
5. Verification is a POST consuming the token atomically; unknown,
   expired, revoked and used tokens share the `INVALID_CHALLENGE` code.
6. Email delivery: the API writes an XChaCha20-Poly1305 envelope
   (AAD = envelope id, template, key id) and an outbox event holding
   only the envelope id, in the business transaction. The worker
   decrypts, sends and deletes the envelope.
7. Anti-abuse counters are PostgreSQL fixed windows keyed by an
   HMAC-SHA-256 pseudonym of the identifier.
8. SMTP is generic (`lettre`, rustls). Providers change through
   environment variables only.

## Consequences

- The API and worker share the envelope keyring; only the API holds
  the lookup key; only the worker holds SMTP credentials.
- Delivery is at least once. Deleting the envelope right after a send
  limits duplicates to the narrow window before deletion.
- The registration response is uniform, but database work differs
  slightly between branches; per-address limits bound probing.

## Alternatives rejected

- Raw tokens or emails in outbox payloads: would spread secrets to every
  outbox reader and to dead-lettered events.
- GET verification links: consumed by mail scanners and link previews.
- External breached-password APIs: the password would leave the system.