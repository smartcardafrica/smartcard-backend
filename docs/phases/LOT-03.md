# LOT-03 — Database Foundation

## Objective

Introduce the persistent and modular backend foundation while
preserving the previously validated HTTP server and telemetry
components.

## Scope

- Rust workspace.
- PostgreSQL local infrastructure.
- Restricted database roles.
- Typed database configuration.
- SQLx connection pool.
- Versioned migrations.
- Database readiness.
- Graceful pool shutdown.
- Transactional audit.
- Transactional outbox.
- Lease-based event processing.
- Transactional idempotency.
- Database integration tests.
- Continuous integration.

## Validation

Run:

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

## Status

Validated locally and in CI. Hardened by LOT-03.1.

## Next lot

LOT-04 — Identity and Access Management.