# ADR — Purge of Expired Data and MFA Key Rotation

## Status

Proposed (LOT-04.4).

## Context

IAM tables accumulate rows that lose their purpose: expired email
envelopes (encrypted personal data), anti-abuse counters, idempotency
records, consumed challenges, ended sessions (with a device hint),
published outbox events. The reference retention policy keeps expired
codes 30 days. TOTP secrets, on the contrary, live as long as the
factor, so an MFA key cannot be removed without re-encryption.

## Decisions

1. The worker purges, in batches, with the database clock:
   - envelopes, counters and idempotency records as soon as expired;
   - challenges, sessions and published outbox events 30 days after
     their end (`WORKER_RETENTION_GRACE_DAYS`, 1 to 365);
   - never dead outbox events, MFA credentials, recovery codes or the
     audit log.
2. The worker role receives `DELETE` and `SELECT` on key and date
   columns only: it can find and delete rows, never read tokens,
   digests, user agents or stored responses. The API role cannot
   delete these rows.
3. Each batch is one statement (`DELETE ... WHERE key IN (SELECT key
   ... LIMIT n)`): no long transaction; a run is bounded to 100 batches
   per target and resumes at the next run.
4. A failed purge is logged and measured; it never stops the delivery
   of outbox events.
5. TOTP secrets are re-encrypted by `smartcard-admin
   reencrypt-mfa-secrets` with the schema owner role, batch by batch
   with row locks. Every TOTP secret is re-encrypted, revoked ones
   included, so the old key can be removed entirely.
6. The worker exposes low-cardinality Prometheus metrics on a private
   listener (default `127.0.0.1:9092`, disabled by default).

## Consequences

- Ended sessions remain visible 30 days for investigations, then
  disappear; the audit log keeps the security events.
- An expired idempotency key can be reused: a late retry is executed
  again and meets the business rules (for example `409 INVALID_STATE`
  for a role already assigned).
- MFA key rotation is a three-step operator procedure
  (`docs/commands.md`, section 16).
- Retention of the audit log (12 months) and legal retention rules
  remain to be decided.