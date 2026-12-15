# smartcard-backend

An Axum application generated with
[Axum Forge](https://github.com/sylvainTIASSOU/axum-forge).

## Requirements

- a stable Rust toolchain with Rust 2024 edition support;
- Docker with the Compose plugin, for PostgreSQL and observability;
- [SQLx CLI](https://crates.io/crates/sqlx-cli) 0.8.6, to apply migrations;
- [watchexec](https://github.com/watchexec/watchexec), only for optional
  automatic restarts;
- Axum Forge is not required to build, test, or run this application.

## Quick start

Create a local configuration file if it does not exist:

```bash
test -f .env || cp .env.example .env
```

```bash
./scripts/generate-key.sh
```

Start the application:

```bash
cargo run
```

```bash
cargo run -p smartcard-worker
```

### HTTP endpoints

| Endpoint                       | Description                                 |
| ------------------------------ | ------------------------------------------- |
| GET /api/v1/hello              | Returns a greeting message                  |
| GET /health/live               | Reports process liveness                    |
| GET /health/ready              | Reports application readiness               |
| GET /docs/                     | Opens Swagger UI in development             |
| GET /api/v1/openapi.json       | Returns the OpenAPI document in development |
| POST /api/v1/auth/register     | Registers a new account                     |
| POST /api/v1/auth/email/verify | Verifies an email address                   |
| POST /api/v1/auth/email/resend | Resends the email verification link         |
| GET /api/v1/auth/csrf          | Issues a CSRF token (and pre-session cookie) |
| POST /api/v1/auth/login        | Opens a session (`__Host-sc_session` cookie) |
| POST /api/v1/auth/logout       | Revokes the current session (204)     |
| POST /api/v1/auth/password/reset/request | Sends a reset link (generic 202) |
| POST /api/v1/auth/password/reset/confirm | Sets a new password, revokes sessions |
| GET /api/v1/me                 | Returns the signed-in account         |
| GET /api/v1/me/sessions        | Lists the account's active sessions   |
| DELETE /api/v1/me/sessions/{id} | Revokes one session                  |
| POST /api/v1/me/sessions/revoke-all | Revokes every session (password required) |
| POST /api/v1/me/password/change | Changes the password (password required) |
| GET /api/v1/admin/auth/csrf    | Issues a CSRF token of the administration application |
| POST /api/v1/admin/auth/login  | Staff password step (returns an MFA challenge) |
| POST /api/v1/admin/auth/mfa/verify | TOTP or recovery code, opens a staff session |
| POST /api/v1/admin/auth/logout | Revokes the staff session (204)       |
| POST /api/v1/admin/auth/enrollment/start | Issues a TOTP secret from an enrollment link |
| POST /api/v1/admin/auth/enrollment/confirm | Sets password and TOTP, returns recovery codes |
| POST /api/v1/admin/auth/reauthenticate | Fresh TOTP proof for sensitive actions |
| GET /api/v1/admin/me           | Returns the signed-in staff member and roles |
| POST /api/v1/admin/me/mfa/recovery-codes/rotate | Replaces the recovery codes (fresh proof) |
| GET /api/v1/admin/roles        | Staff role catalog and permissions          |
| GET /api/v1/admin/staff        | Staff accounts (keyset pagination)          |
| GET /api/v1/admin/users/{id}/roles | Roles of a staff member                 |
| POST /api/v1/admin/users/{id}/roles | Assigns a role (reason, Idempotency-Key) |
| POST /api/v1/admin/users/{id}/roles/{key}/revoke | Removes a role (reason, Idempotency-Key) |
| POST /api/v1/admin/users/{id}/sessions/revoke-all | Signs a staff member out everywhere |
| GET /api/v1/admin/batches      | Card batches, newest first                  |
| POST /api/v1/admin/batches     | Creates a batch (supplier, quantity, Idempotency-Key) |
| GET /api/v1/admin/batches/{id} | One batch                                   |
| POST /api/v1/admin/batches/{id}/cards | Issues cards: public tokens and NFC write passwords |
| GET /api/v1/admin/batches/{id}/cards | Cards of a batch, without secrets      |
| POST /api/v1/admin/batches/{id}/supplier-file | CSV for the supplier (fresh second factor, reason) |
| POST /api/v1/admin/batches/{id}/mark-ordered | Marks a complete batch as ordered |
| POST /api/v1/admin/batches/{id}/cancel | Cancels a batch, revokes its cards (fresh second factor, reason) |
| GET /api/v1/public/cards/{token} | Public state of a card (no session, never cached) |

The default application address is:

http://127.0.0.1:8000

## Configuration

| Variable                   | Default                         | Description                                                |
| -------------------------- | ------------------------------- | ---------------------------------------------------------- |
| APP_NAME                   | smartcard-api                   | Application name                                           |
| APP_ENV                    | development                     | Application environment                                    |
| HOST                       | 127.0.0.1                       | HTTP listener address                                      |
| PORT                       | 8000                            | HTTP listener port                                         |
| RUST_LOG                   | info                            | Tracing filter                                             |
| LOG_FORMAT                 | json                            | Log format (`.env.example` uses `pretty` locally)          |
| HTTP_REQUEST_TIMEOUT_SECS  | 15                              | Handler response deadline                                  |
| HTTP_SHUTDOWN_TIMEOUT_SECS | 20                              | HTTP shutdown drain deadline                               |
| HTTP_MAX_BODY_BYTES        | 262144                          | Request body limit                                         |
| HTTP_DOCS_ENABLED          | true in development and testing | Swagger UI and OpenAPI, rejected in staging and production |
| HTTP_CORS_ALLOWED_ORIGINS  | Empty                           | Comma-separated exact origins                              |
| DATABASE_URL               | Required                        | PostgreSQL URL using the smartcard_api role                |
| DB_MIN_CONNECTIONS         | 1                               | Minimum pool size                                          |
| DB_MAX_CONNECTIONS         | 10                              | Maximum pool size                                          |
| DB_ACQUIRE_TIMEOUT_SECS    | 3                               | Pool acquisition deadline                                  |
| DB_STARTUP_TIMEOUT_SECS    | 10                              | Startup connection deadline                                |
| DB_READINESS_TIMEOUT_MS    | 2000                            | Readiness query deadline                                   |
| DB_IDLE_TIMEOUT_SECS       | 300                             | Idle connection lifetime                                   |
| DB_MAX_LIFETIME_SECS       | 1800                            | Maximum connection lifetime                                |

The application validates its configuration before startup.

Supported environments are development, testing, staging and production.

## API conventions

Business endpoints use the `/api/v1` prefix.


Every unsafe method (POST, PUT, PATCH, DELETE) under `/api/v1/auth` and
`/api/v1/me` requires an `Origin` header equal to the origin of
`WEB_PUBLIC_BASE_URL` and an `X-CSRF-Token` header obtained from
`GET /api/v1/auth/csrf` or from the login response.
Routes under `/api/v1/admin` use another origin
(`ADMIN_WEB_PUBLIC_BASE_URL`), other cookies (`__Host-sc_admin_session`,
`__Host-sc_admin_presession`) and their own CSRF token
(`GET /api/v1/admin/auth/csrf`). Staff accounts are created with the
`smartcard-admin` CLI (see `docs/commands.md`).


Administration routes check a permission (`iam.roles.assign`, ...)
read from the role catalog at every request, never a role name. Role
and session commands also require a second factor proven within
5 minutes, a reason and an `Idempotency-Key` header.

Operational health endpoints remain outside the versioned API.

Successful JSON responses use `application/json`.

Error responses use `application/problem+json`, following RFC 9457.

## Error responses

Example:

```json
{
  "type": "about:blank",
  "title": "Not Found",
  "status": 404,
  "detail": "The requested resource was not found",
  "code": "NOT_FOUND",
  "request_id": "demo-123"
}
```

A valid OpenTelemetry trace ID is included when available.

Internal errors must never expose database errors, credentials,
stack traces or infrastructure details.

## Request correlation

Every application response contains an `x-request-id` header.

Development and testing environments preserve valid incoming
request IDs.

Staging and production generate new request IDs at the public
application boundary.

Untrusted distributed tracing headers are removed in public
environments.

## HTTP security

The application provides:

- Exact-origin CORS configuration.
- Request body size limits.
- Handler response deadlines.
- Standard security headers.
- Non-cacheable application responses.
- Typed request validation.
- Standardized error responses.

Swagger UI and the OpenAPI endpoint are disabled in staging
and production.

Cross-origin credentials are disabled. Authentication and CSRF
protection are separate security concerns.

## Health checks

`GET /health/live` reports whether the HTTP process is responding.

`GET /health/ready` reports whether the application is ready
to receive traffic.

Readiness is disabled during startup and shutdown.

Observability backend availability is not required for readiness.

Readiness also requires a reachable PostgreSQL database with the
required schema and privileges. Liveness does not depend on
PostgreSQL.

## Graceful shutdown

The application supports CTRL+C and SIGTERM.

During shutdown, the application:

1. Marks itself as not ready.
2. Stops accepting new connections.
3. Waits for active HTTP connections within the drain deadline.
4. Shuts down observability exporters.
5. Terminates the process.

A request timeout does not guarantee that a business operation
was rolled back.

HTTP deadlines do not bound every streaming or blocking operation.

## Development with automatic restart

Install watchexec once:

```bash
cargo install watchexec-cli --locked
```

Then run:

```bash
watchexec --restart --exts rs,toml -- cargo run -p smartcard-backend
```

This is an automatic restart, not state-preserving hot reload.

## Tests and checks

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features --locked
cargo test --workspace --all-targets --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

PostgreSQL integration tests run in a disposable container:

```bash
./scripts/test-database.sh
```

See `docs/commands.md` for the complete command reference.

## Observability

The application provides three observability signals:

- HTTP and business logs through safe-http-telemetry and Grafana Loki.
- Prometheus metrics through a dedicated private HTTP server (API on
  port 9091, worker on port 9092: outbox events, backlog and purge).
- Distributed traces through OpenTelemetry, OTLP and Grafana Tempo.

### Local observability stack

Set the Grafana administrator password before starting the stack:

```bash
read -rsp 'Grafana admin password: ' GRAFANA_ADMIN_PASSWORD
echo
export GRAFANA_ADMIN_PASSWORD
```

Start the services:

```bash
docker compose \
    -f infrastructure/observability/compose.yml \
    up -d
```

Enable the required exporters in the local `.env` file.

### Local endpoints

| Service             | URL                           |
| ------------------- | ----------------------------- |
| Application         | http://127.0.0.1:8000         |
| Swagger UI          | http://127.0.0.1:8000/docs/   |
| Application metrics | http://127.0.0.1:9091/metrics |
| Prometheus          | http://127.0.0.1:9090         |
| Grafana             | http://127.0.0.1:3000         |
| Loki                | http://127.0.0.1:3100         |
| Tempo               | http://127.0.0.1:3200         |
| Worker metrics      | http://127.0.0.1:9092/metrics |

The observability stack is intended for local Linux development.

Do not expose unauthenticated observability endpoints publicly.

Never include credentials, session tokens, activation codes or
private customer data in application logs or trace attributes.

## PostgreSQL

The API requires PostgreSQL and the database foundation migrations
before startup.
The worker purges expired technical data every 10 minutes: email
envelopes, rate-limit counters and idempotency records as soon as they
expire, challenges, sessions and published outbox events 30 days after
their end (`WORKER_RETENTION_GRACE_DAYS`). It only holds `DELETE` and
`SELECT` on key and date columns: it never reads tokens or personal
data. The audit log is not purged.

Generate local credentials once:

```bash
./scripts/init-postgres-env.sh
```

Start the local database:

```bash
docker compose --env-file .env.postgres \
    -f infrastructure/postgres/compose.yml \
    up -d --wait
```

Apply migrations using the dedicated migration role, then set
`DATABASE_URL` in `.env` with the restricted `smartcard_api` role.
See `docs/commands.md` for the exact commands.

Run the API:

```bash
cargo run -p smartcard-backend
```

Database failures affect application readiness but do not
directly affect process liveness.

Never use the PostgreSQL administrator or migration role
for normal API traffic.

Never commit `.env` or `.env.postgres`.
