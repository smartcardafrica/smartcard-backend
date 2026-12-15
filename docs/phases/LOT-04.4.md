# LOT-04.4 — IAM Hardening

## Objective

Close the IAM lot: purge expired technical data, measure the worker,
make MFA key rotation possible, and trace the security tests SEC-01 to
SEC-06 to the code.

## Scope

- Migration `0007_create_data_retention.sql`: `DELETE` and column-level
  `SELECT` (keys and dates only) for `smartcard_worker` on challenges,
  sessions, rate-limit counters and idempotency records, `DELETE` on the
  outbox; indexes `sessions_ended_idx` and `outbox_published_idx`.
- Infrastructure:
  - `retention`: `PurgeTarget`, `RetentionPolicy`, `purge_expired`
    (batches of `DELETE ... WHERE key IN (SELECT ... LIMIT n)`, database
    clock, at most 100 batches per target and run);
  - `outbox::backlog` (pending and dead events);
  - `iam::mfa_keys`: `mfa_key_usage`, `reencrypt_mfa_secrets`;
  - `database::connect_maintenance` and `MIGRATOR_ROLE`;
  - worker start-up check of the new privileges.
- Worker: periodic purge (at start-up, then every
  `WORKER_PURGE_INTERVAL_SECS`), private Prometheus listener
  (`WORKER_METRICS_*`, port 9092), configuration validation.
- CLI: `smartcard-admin reencrypt-mfa-secrets [--dry-run]`
  (`MIGRATION_DATABASE_URL`, schema owner role).
- Tests: Argon2id saturation (SEC-02), sub-domain `Origin` (SEC-04),
  PostgreSQL suite `iam_hardening` (purge, worker privileges, worker
  loop, MFA re-encryption, suspended staff).
- Documentation: `docs/security/SEC-TRACEABILITY.md`, ADR-020, ADR-021,
  ADR-022, ADR-025 and `ADR-LOT04.4-retention-and-key-rotation.md`.

## Decisions (validated on 12 December 2026)

1. Retention: email envelopes, rate-limit counters and idempotency
   records are deleted when they expire; challenges, sessions and
   published outbox events 30 days after their end; dead outbox events
   and the audit log are not purged.
2. TOTP secrets are re-encrypted by a CLI command running with the
   schema owner role; the API role still cannot rewrite a secret.
3. The worker exposes Prometheus metrics on a private listener, like
   the API.
4. ADR-020, 021, 022 and 025 are written as summaries pointing to the
   lot ADRs, which stay as history.

## Metrics

| Metric | Labels |
|---|---|
| `smartcard_worker_outbox_events_total` | `outcome` = processed, failure_recorded, lease_lost |
| `smartcard_worker_iteration_errors_total` | — |
| `smartcard_worker_outbox_events` | `status` = pending, dead |
| `smartcard_worker_purged_rows_total` | `target` = email_envelopes, rate_limit_buckets, idempotency_records, auth_challenges, sessions, outbox_published |
| `smartcard_worker_purge_runs_total` | `outcome` = success, failure |
| `smartcard_worker_last_purge_success_timestamp_seconds` | — |

Every label value is created at zero at start-up, so `increase()` and
alerts work before the first event of each kind.

## Deferred

- Audit log retention (12 months in the reference policy) and audit
  reading/export routes.
- Purge of revoked MFA credentials and used recovery codes (kept as
  security history).
- Browser tests (Playwright) of cookies and CSRF, once a frontend exists.
- Dependency audit in CI (`cargo audit`/`cargo deny`): LOT-11.

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

`scripts/test-database.sh` now runs `database_foundation`,
`iam_accounts`, `iam_sessions`, `iam_staff`, `iam_roles` and
`iam_hardening`.

## Status

Validated: workspace tests, Clippy, `test-database.sh` with Docker (six
PostgreSQL suites), pushed on `feat/iam-hardening` on 12 December 2026.