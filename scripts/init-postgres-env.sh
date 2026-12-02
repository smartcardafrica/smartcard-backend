#!/usr/bin/env bash

# Generates a local, Git-ignored .env.postgres file with unique
# random passwords for every PostgreSQL role and pgAdmin.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

TARGET=".env.postgres"

if [[ -e "$TARGET" ]]; then
    echo "Refusing to overwrite existing $TARGET" >&2
    exit 1
fi

if ! git check-ignore --quiet "$TARGET"; then
    echo "$TARGET is not ignored by Git" >&2
    exit 1
fi

secret() {
    openssl rand -hex 32
}

# Restrict permissions before any secret is written.
umask 077

cat > "$TARGET" <<EOF
POSTGRES_DB=smartcard
POSTGRES_PORT=5432

POSTGRES_ADMIN_PASSWORD=$(secret)
SMARTCARD_MIGRATOR_PASSWORD=$(secret)
SMARTCARD_API_PASSWORD=$(secret)
SMARTCARD_WORKER_PASSWORD=$(secret)

PGADMIN_PORT=5051
PGADMIN_DEFAULT_EMAIL=admin@example.com
PGADMIN_DEFAULT_PASSWORD=$(secret)
EOF

echo "Created $TARGET with unique local credentials"