# LOT-03.1 — Database Foundation Hardening

## Objective

Remove committed credentials and align tooling and documentation
with the LOT-03 implementation before starting LOT-04.

## Changes

- Removed generated credentials from `.env.example`.
- Added `.env.postgres.example` and `scripts/init-postgres-env.sh`.
- Each PostgreSQL role and pgAdmin now receive unique passwords.
- Moved the PostgreSQL Compose stack to `infrastructure/postgres/`.
- Renamed the workflow to `ci.yml` and validated all `feat/**` branches.
- Removed the unused `SQLX_OFFLINE` setting.
- Fixed `README.md` and rewrote `docs/commands.md`.

## Security note

Local credentials previously committed in `.env.example` are
considered compromised. They were rotated and must never be reused
in any environment.

## Rust changes

None.

## Validation

    cargo fmt --all -- --check
    cargo check --workspace --all-targets --all-features --locked
    cargo test --workspace --all-targets --all-features --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    ./scripts/test-database.sh

## Status

Validated.