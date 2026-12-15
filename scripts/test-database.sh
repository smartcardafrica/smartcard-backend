#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

export POSTGRES_DB=smartcard_test
export POSTGRES_PORT=55432

export POSTGRES_ADMIN_PASSWORD="$(openssl rand -hex 32)"
export SMARTCARD_MIGRATOR_PASSWORD="$(openssl rand -hex 32)"
export SMARTCARD_API_PASSWORD="$(openssl rand -hex 32)"
export SMARTCARD_WORKER_PASSWORD="$(openssl rand -hex 32)"

PROJECT="smartcard-lot03-test-$(openssl rand -hex 4)"

COMPOSE=(
    docker compose
    --project-name "$PROJECT"
    --file infrastructure/postgres/compose.yml
)

cleanup() {
    "${COMPOSE[@]}" down --volumes --remove-orphans || true
}

trap cleanup EXIT

export TEST_DATABASE_URL="postgresql://smartcard_api:${SMARTCARD_API_PASSWORD}@127.0.0.1:55432/smartcard_test?sslmode=disable"

export TEST_WORKER_DATABASE_URL="postgresql://smartcard_worker:${SMARTCARD_WORKER_PASSWORD}@127.0.0.1:55432/smartcard_test?sslmode=disable"

export TEST_MIGRATION_DATABASE_URL="postgresql://smartcard_migrator:${SMARTCARD_MIGRATOR_PASSWORD}@127.0.0.1:55432/smartcard_test?sslmode=disable"

echo "Starting isolated PostgreSQL test environment"

"${COMPOSE[@]}" up -d --wait

echo "Applying database migrations"

DATABASE_URL="$TEST_MIGRATION_DATABASE_URL" \
    sqlx migrate run --source migrations

echo "Verifying migration state"

DATABASE_URL="$TEST_MIGRATION_DATABASE_URL" \
    sqlx migrate info --source migrations

echo "Verifying repeated migration execution"

DATABASE_URL="$TEST_MIGRATION_DATABASE_URL" \
    sqlx migrate run --source migrations

echo "Running PostgreSQL integration tests"

# Suites share one database and the outbox: run them sequentially.
for suite in database_foundation iam_accounts iam_sessions iam_staff iam_roles iam_hardening card_batches; do
    cargo test \
        --locked \
        --package smartcard-backend \
        --test "$suite" \
        -- \
        --ignored \
        --test-threads=1
done

echo "Database integration tests completed"
