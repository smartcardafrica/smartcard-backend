# Development commands

All commands run from the repository root.

## 1. Rust validation

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features --locked
cargo test --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

Equivalent Cargo aliases are defined in `.cargo/config.toml`:

```bash
cargo fmt-check
cargo check-all
cargo test-all
cargo lint
```

## 2. Local PostgreSQL secrets

Generate a Git-ignored `.env.postgres` file with unique passwords:

```bash
./scripts/init-postgres-env.sh
```

The script refuses to overwrite an existing file.

Load the values into the current shell when needed:

```bash
set -a
source .env.postgres
set +a
```

## 3. Start PostgreSQL

PostgreSQL only:

```bash
docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    up -d --wait
```

PostgreSQL with pgAdmin:

```bash
docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    --profile tools \
    up -d --wait
```

Check container status:

```bash
docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    ps
```

Role passwords are applied only when the data volume is created.
Changing `.env.postgres` later does not change existing role passwords.

## 4. Rotate local PostgreSQL credentials

Option A — recreate the local database (destroys local data):

```bash
docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    --profile tools \
    down --volumes

rm .env.postgres
./scripts/init-postgres-env.sh
```

Then start PostgreSQL and apply migrations again.

Option B — keep local data and change passwords in place:

```bash
docker compose \
    --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    exec postgres \
    psql -U smartcard_admin -d smartcard
```

```sql
\password smartcard_admin
\password smartcard_migrator
\password smartcard_api
\password smartcard_worker
```

Update `.env.postgres` and `DATABASE_URL` in `.env` afterwards.

## 5. Migrations

Install SQLx CLI once:

```bash
cargo install sqlx-cli \
    --version 0.8.6 \
    --no-default-features \
    --features rustls,postgres \
    --locked

sqlx --version
```

Apply migrations with the dedicated migration role:

```bash
export MIGRATION_DATABASE_URL="postgresql://smartcard_migrator:${SMARTCARD_MIGRATOR_PASSWORD}@127.0.0.1:5432/smartcard?sslmode=disable"

DATABASE_URL="$MIGRATION_DATABASE_URL" \
    sqlx migrate run --source migrations

DATABASE_URL="$MIGRATION_DATABASE_URL" \
    sqlx migrate info --source migrations
```

Never run migrations with the `smartcard_api` or `smartcard_worker` roles.

## 6. Run the API

Set `DATABASE_URL` in `.env` with the `smartcard_api` role, then:

```bash
cargo run -p smartcard-backend --bin smartcard-backend
```

```bash
cargo run -p smartcard-backend --bin smartcard-admin -- reencrypt-mfa-secrets --dry-run
cargo run -p smartcard-backend --bin smartcard-admin -- reencrypt-mfa-secrets
cargo run -p smartcard-backend --bin smartcard-admin -- reencrypt-mfa-secrets
```

## 7. PostgreSQL integration tests

```bash
./scripts/test-database.sh
```

The script starts a disposable PostgreSQL instance on port 55432
with random credentials, applies migrations twice, runs the
ignored database tests, then removes the containers and volumes.

## 8. Observability stack

```bash
docker compose \
    -f infrastructure/observability/compose.yml \
    up -d
```

## 9. Automatic restart during development

```bash
cargo install watchexec-cli --locked

watchexec --restart --exts rs,toml -- cargo run -p smartcard-backend
```

## 10. Application keys

The API refuses to start without `CRYPTO_ENVELOPE_KEYS`,
`CRYPTO_ENVELOPE_ACTIVE_KEY_ID`, `CRYPTO_LOOKUP_KEY`,
`CRYPTO_CSRF_KEY`, `CRYPTO_MFA_KEYS`, `CRYPTO_MFA_ACTIVE_KEY_ID`,
`CRYPTO_NFC_KEYS`, `CRYPTO_NFC_ACTIVE_KEY_ID` and `CARDS_PUBLIC_BASE_URL`.

```bash
./scripts/generate-key.sh   # envelope key
./scripts/generate-key.sh   # lookup key (must differ)
./scripts/generate-key.sh   # CSRF key (must differ from both)
./scripts/generate-key.sh   # MFA key (must differ from all)
./scripts/generate-key.sh   # NFC key (must differ from all)
```

Copy the envelope keyring to both `.env` and `.env.worker`.
The lookup, CSRF, MFA and NFC keys belong to the API only. Keep a
protected copy of the NFC key: without it, the stored write passwords
of the cards cannot be read again.

The MFA keyring encrypts long-lived TOTP secrets: never remove a key
while secrets encrypted with it remain (rotation procedure: section 16).

## 11. Local email (Mailpit) and worker

    docker compose -f infrastructure/mail/compose.yml up -d --wait

Captured emails: http://127.0.0.1:8025

    test -f .env.worker || cp .env.worker.example .env.worker
    cargo run -p smartcard-worker

The worker processes the transactional outbox, decrypts email
envelopes and sends them through SMTP. It stops gracefully on
CTRL+C or SIGTERM after finishing the current event.

Real delivery tests (Gmail application password, Brevo) only change
the `SMTP_*` variables of `.env.worker`.

The worker also purges expired data at startup, then every
`WORKER_PURGE_INTERVAL_SECS` (log line `Expired data purged` with the
number of rows). With `WORKER_METRICS_ENABLED=true`:

    curl -s http://127.0.0.1:9092/metrics | grep smartcard_worker

Useful alerts: `smartcard_worker_outbox_events{status="dead"} > 0`,
`time() - smartcard_worker_last_purge_success_timestamp_seconds > 3600`.

## 12. Manual account flow

Unsafe requests under `/api/v1/auth` and `/api/v1/me` need an `Origin`
equal to the origin of `WEB_PUBLIC_BASE_URL` and a CSRF token bound to
a cookie. The cookies carry `Secure`, so curl does not replay them over
plain HTTP: send the `Cookie` header explicitly.

```bash
API=http://127.0.0.1:8000/api/v1
ORIGIN=http://localhost:3000

# 1. Pre-session cookie and CSRF token
curl -si $API/auth/csrf | tee /tmp/csrf.txt
PRE=$(grep -o '__Host-sc_presession=[^;]*' /tmp/csrf.txt)
CSRF=$(grep -o '"csrf_token":"[^"]*' /tmp/csrf.txt | cut -d'"' -f4)

# 2. Registration
curl -i -X POST $API/auth/register \
    -H "Origin: $ORIGIN" -H "Cookie: $PRE" -H "X-CSRF-Token: $CSRF" \
    -H 'Content-Type: application/json' \
    -d '{"email":"afi@example.test","password":"correct horse battery staple","display_name":"Afi"}'
```

Open the email in Mailpit, copy the value after `#token=`, then:

```bash
curl -i -X POST $API/auth/email/verify \
    -H "Origin: $ORIGIN" -H "Cookie: $PRE" -H "X-CSRF-Token: $CSRF" \
    -H 'Content-Type: application/json' \
    -d '{"token":"<token>"}'
```

## 13. Manual session flow

```bash
# Login: returns a new CSRF token bound to the session cookie
curl -si -X POST $API/auth/login \
    -H "Origin: $ORIGIN" -H "Cookie: $PRE" -H "X-CSRF-Token: $CSRF" \
    -H 'Content-Type: application/json' \
    -d '{"email":"afi@example.test","password":"correct horse battery staple"}' \
    | tee /tmp/login.txt
SESSION=$(grep -o '__Host-sc_session=[^;]*' /tmp/login.txt)
CSRF=$(grep -o '"csrf_token":"[^"]*' /tmp/login.txt | cut -d'"' -f4)

curl -i $API/me -H "Cookie: $SESSION"
curl -i $API/me/sessions -H "Cookie: $SESSION"

curl -i -X POST $API/auth/logout \
    -H "Origin: $ORIGIN" -H "Cookie: $SESSION" -H "X-CSRF-Token: $CSRF"
```

Password reset: `POST $API/auth/password/reset/request` with
`{"email":"..."}`, copy the token after `/reset-password#token=` in
Mailpit, then `POST $API/auth/password/reset/confirm` with
`{"token":"...","new_password":"..."}`. Both need the pre-session
cookie and CSRF token. Every session of the account is revoked and no
session is opened: sign in again.

After `POST /me/password/change` (204, new session cookie), fetch a
new CSRF token with `GET $API/auth/csrf` and the new cookie.

## 14. Staff accounts (smartcard-admin)

Staff accounts are never created through public routes. The CLI runs
with the API environment (`.env`, `smartcard_api` role):

```bash
cargo run -p smartcard-backend --bin smartcard-admin -- \
    create-staff --email admin@smartcard.test --name "Kossi Admin" \
    --role SECURITY_ADMIN

# Lost device or password: revokes factor, recovery codes, sessions
# and password, then prints a new link.
cargo run -p smartcard-backend --bin smartcard-admin -- \
    reissue-enrollment --email admin@smartcard.test
```

The command prints a one-time link `<ADMIN_WEB_PUBLIC_BASE_URL>/enroll#token=...`
(24 h). Staff and customer accounts are separate: an address already
used by a customer is refused.

Manual flow with curl (administration origin and cookies):

```bash
API=http://127.0.0.1:8000/api/v1
ADMIN=http://localhost:3001

curl -si $API/admin/auth/csrf | tee /tmp/admin-csrf.txt
PRE=$(grep -o '__Host-sc_admin_presession=[^;]*' /tmp/admin-csrf.txt)
CSRF=$(grep -o '"csrf_token":"[^"]*' /tmp/admin-csrf.txt | cut -d'"' -f4)
H=(-H "Origin: $ADMIN" -H "Cookie: $PRE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json')

# 1. Secret to add to an authenticator application (or scan the
#    otpauth URI as a QR code)
curl -s -X POST $API/admin/auth/enrollment/start "${H[@]}" -d '{"token":"<token>"}'

# 2. Password + current 6-digit code -> 10 recovery codes (shown once)
curl -s -X POST $API/admin/auth/enrollment/confirm "${H[@]}" \
    -d '{"token":"<token>","password":"<15+ characters>","code":"123456"}'

# 3. Sign in: password, then the next code (a code is accepted once)
curl -s -X POST $API/admin/auth/login "${H[@]}" \
    -d '{"email":"admin@smartcard.test","password":"<password>"}'
curl -si -X POST $API/admin/auth/mfa/verify "${H[@]}" \
    -d '{"challenge_id":"<challenge_id>","code":"654321"}' | tee /tmp/admin-login.txt
SESSION=$(grep -o '__Host-sc_admin_session=[^;]*' /tmp/admin-login.txt)

curl -s $API/admin/me -H "Cookie: $SESSION"
```

A recovery code replaces the TOTP code with
`{"challenge_id":"...","recovery_code":"xxxx-xxxx-..."}`. Rotating the
recovery codes requires a second factor proven within 5 minutes
(`POST /admin/auth/reauthenticate` with `{"code":"..."}`).

## 14. Common password list

`crates/domain/data/common-passwords.txt` is generated, never edited:

    ./scripts/update-common-passwords.sh

The script downloads a pinned SecLists file (MIT), verifies its
checksum and keeps entries of 15 to 128 characters.

## 15. Staff roles and sessions

Requires a staff member holding `SECURITY_ADMIN` (permission
`iam.roles.assign`; `iam.staff.sessions.revoke` for sessions). Every
command needs:

- a second factor proven within 5 minutes (sign-in or
  `POST /admin/auth/reauthenticate`), otherwise `403 REAUTH_REQUIRED`;
- a reason of 10 to 500 characters, recorded in the audit log;
- an `Idempotency-Key` header (one UUID per intention): a retry with
  the same key and body returns the first response with
  `Idempotent-Replayed: true`; another body gives `409 IDEMPOTENCY_CONFLICT`.

A staff member never changes their own roles or sessions
(`403 SELF_ACTION_FORBIDDEN`), and the last active `SECURITY_ADMIN`
keeps the role (`409 LAST_SECURITY_ADMIN`).

After step 3 of the previous section, the CSRF token is bound to the
staff session: take it from the `mfa/verify` response.

```bash
TOKEN=$(grep -o '"csrf_token":"[^"]*' /tmp/admin-login.txt | cut -d'"' -f4)
S=(-H "Origin: $ADMIN" -H "Cookie: $SESSION" -H "X-CSRF-Token: $TOKEN" -H 'Content-Type: application/json')

# Catalog, staff list (keyset pages: ?limit=50&cursor=<next_cursor>)
curl -s $API/admin/roles -H "Cookie: $SESSION"
curl -s "$API/admin/staff?limit=50" -H "Cookie: $SESSION"
curl -s $API/admin/users/<id>/roles -H "Cookie: $SESSION"

# Assign, remove (POST action with a reason, never DELETE)
curl -s -X POST $API/admin/users/<id>/roles "${S[@]}" \
    -H "Idempotency-Key: $(uuidgen)" \
    -d '{"role_key":"FINANCE","reason":"Prise de poste au service financier"}'
curl -s -X POST $API/admin/users/<id>/roles/FINANCE/revoke "${S[@]}" \
    -H "Idempotency-Key: $(uuidgen)" \
    -d '{"reason":"Fin de mission au service financier"}'

# Sign a staff member out everywhere
curl -s -X POST $API/admin/users/<id>/sessions/revoke-all "${S[@]}" \
    -H "Idempotency-Key: $(uuidgen)" \
    -d '{"reason":"Poste de travail perdu, deconnexion"}'
```

Role changes apply to open sessions at their next request:
permissions are read from PostgreSQL at every request.

## 16. MFA key rotation

TOTP secrets live as long as the factor: an MFA key can only be
removed once no secret uses it. The re-encryption command is the only
one using the schema owner role.

1. Generate a key and add it as the active key, keeping the old one,
   then restart the API (new enrollments use the new key):

   ```dotenv
   CRYPTO_MFA_KEYS=mfa-1:<OLD_KEY>,mfa-2:<NEW_KEY>
   CRYPTO_MFA_ACTIVE_KEY_ID=mfa-2
   ```

2. Re-encrypt every secret with the active key:

   ```bash
   set -a; source .env.postgres; set +a
   export MIGRATION_DATABASE_URL="postgresql://smartcard_migrator:${SMARTCARD_MIGRATOR_PASSWORD}@127.0.0.1:5432/smartcard?sslmode=disable"

   cargo run -p smartcard-backend --bin smartcard-admin -- reencrypt-mfa-secrets --dry-run
   cargo run -p smartcard-backend --bin smartcard-admin -- reencrypt-mfa-secrets
   ```

   The command prints the number of secrets per key before and after.

3. When the old key protects 0 secrets, remove it from
   `CRYPTO_MFA_KEYS` and restart the API.

Never remove a key that still protects secrets: the staff members
concerned could no longer sign in (`reissue-enrollment` is then the
only way back).

## 17. Card batches and supplier file

A batch groups the cards ordered from a supplier. Issuing its cards
generates, for each card, a public token (26 characters, written in
the chip and printed in the QR code, never changed) and an NFC write
password (encrypted with `CRYPTO_NFC_KEYS`). The supplier file is the
only place where the passwords appear in clear.

URLs: `<CARDS_PUBLIC_BASE_URL>/c/<token>/n` in the chip (NDEF URI
record) and `/c/<token>/q` in the QR code. Programming instructions
for the supplier: `docs/suppliers/ntag216-programming.md`.

### With the CLI (server, API environment)

```bash
# 1. Create the batch, issue its cards and write the supplier file.
#    --base-url must repeat CARDS_PUBLIC_BASE_URL (permanent URLs).
cargo run -p smartcard-backend --bin smartcard-admin -- issue-card-batch \
    --supplier "Shenzhen NFC Cards Co." --quantity 100 \
    --base-url https://tap.smartcardafrica.online \
    --output ~/smartcard-B-00001.csv \
    --notes "Lot pilote"

# 2. Write the file of an existing batch again (audited).
cargo run -p smartcard-backend --bin smartcard-admin -- export-card-batch \
    --batch B-00001 --reason "Renvoi du fichier au fournisseur" \
    --output ~/smartcard-B-00001-bis.csv
```

The file is created with owner-only permissions and is never
overwritten. It contains the NFC write passwords in clear: send it
through a private channel, keep a protected copy, never commit it.

### With the administration API

Requires a staff member holding `INVENTORY_MANAGER` (permissions
`inventory.batches.create`, `cards.provision`, `inventory.read`,
`cards.read.staff`, `cards.supplier_file.export`). A security
administrator cannot grant a role to their own account: create a
second staff account for stock management:

```bash
cargo run -p smartcard-backend --bin smartcard-admin -- \
    create-staff --email stock@smartcard.test --name "Ama Stock" \
    --role INVENTORY_MANAGER
```

Then, with a staff session (`SESSION` as in section 14). The CSRF
token of a staff session is bound to that session: request a new one
after sign-in.

```bash
CSRF=$(curl -s $API/admin/auth/csrf -H "Cookie: $SESSION" | grep -o '"csrf_token":"[^"]*' | cut -d'"' -f4)
S=(-H "Cookie: $SESSION" -H "Origin: $ADMIN" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json')

# Create, then issue the cards (one Idempotency-Key per intention).
curl -s -X POST $API/admin/batches "${S[@]}" -H "Idempotency-Key: $(uuidgen)" \
    -d '{"supplier_name":"Shenzhen NFC Cards Co.","quantity":100,"notes":"Lot pilote"}'
curl -s -X POST $API/admin/batches/<id>/cards "${S[@]}" -H "Idempotency-Key: $(uuidgen)" \
    -d '{"quantity":100}'

# Supplier file: second factor proven within 5 minutes, reason.
curl -s -X POST $API/admin/auth/reauthenticate "${S[@]}" -d '{"code":"123456"}'
curl -s -X POST $API/admin/batches/<id>/supplier-file "${S[@]}" \
    -d '{"reason":"Envoi du fichier au fournisseur"}' -o smartcard-B-00001.csv

# Once sent to the supplier.
curl -s -X POST $API/admin/batches/<id>/mark-ordered "${S[@]}" -H "Idempotency-Key: $(uuidgen)"

# Public state of a card (no session).
curl -s $API/public/cards/<token>
```

Cancelling a batch (`POST /admin/batches/<id>/cancel`, fresh second
factor, reason) revokes its cards: their tokens are never reused.
