# ADR-025 — Anti-Abuse in PostgreSQL, Bounded Resources

## Status

Accepted (LOT-04.1, LOT-04.2, LOT-04.3a, LOT-04.4). Summary of the lot
ADRs.

## Decision

- Counters in `iam.rate_limit_buckets` (fixed windows, HMAC pseudonyms
  of the limited identifiers, updated atomically in SQL). No Redis at P0.
- Limits count failures or sensitive requests, per account and per
  (account, client address); never per address alone, because many
  Togolese mobile users share addresses behind carrier NAT. Defaults:
  login 5 failures per account and address and 20 per account per
  15 minutes; registration 5 and verification resend 3 per email per
  hour; reset requests limited per email; second factor 5 failures per
  account per 5 minutes; reauthentication 5 failures.
- The client address comes from the TCP peer, or from
  `X-Forwarded-For` only behind a trusted proxy (`HTTP_TRUSTED_PROXIES`,
  Traefik).
- Argon2id runs on the blocking pool under a semaphore
  (`ARGON2_MAX_CONCURRENCY`) with a deadline: a burst of logins waits,
  then fails with 503, instead of exhausting memory.
- Generic responses: login, registration, resend and reset never reveal
  whether an account exists; staff accounts are invisible to customer
  flows.
- Expired counters are deleted by the worker (LOT-04.4).

## Consequences

Distributed attacks over many accounts are slowed per account, not
blocked globally; edge protection (Traefik rate limits, WAF) remains
useful in front of the API. Limits are configuration values to tune
after staging measurements.