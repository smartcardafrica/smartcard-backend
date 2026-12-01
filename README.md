# smartcard-backend

An Axum application generated with
[Axum Forge](https://github.com/sylvainTIASSOU/axum-forge).

## Requirements

- a stable Rust toolchain with Rust 2024 edition support;
- [watchexec](https://github.com/watchexec/watchexec), only if you want to
  use the optional `cargo dev` command.

Axum Forge is not required to build, test, or run this application.

## Quick start

Create a local configuration file if it does not exist:

```bash
test -f .env || cp .env.example .env
```

Start the application:

```bash
cargo run
```

### HTTP endpoints

| Endpoint | Description |
|---|---|
| GET /api/v1/hello | Returns a greeting message |
| GET /health/live | Reports process liveness |
| GET /health/ready | Reports application readiness |
| GET /docs/ | Opens Swagger UI in development |
| GET /api/v1/openapi.json | Returns the OpenAPI document in development |

The default application address is:

http://127.0.0.1:8000

## Configuration

| Variable | Default | Description |
|---|---|---|
| APP_NAME | smartcard-api | Application name |
| APP_ENV | development | Application environment |
| HOST | 127.0.0.1 | HTTP listener address |
| PORT | 8000 | HTTP listener port |
| RUST_LOG | info | Tracing filter |
| LOG_FORMAT | json | Local logging format |
| HTTP_REQUEST_TIMEOUT_SECS | 15 | Handler response deadline |
| HTTP_SHUTDOWN_TIMEOUT_SECS | 20 | HTTP shutdown drain deadline |
| HTTP_MAX_BODY_BYTES | 262144 | Request body limit |
| HTTP_CORS_ALLOWED_ORIGINS | Empty | Comma-separated allowed origins |

The application validates its configuration before startup.

Supported environments are development, testing, staging and production.

## API conventions

Business endpoints use the `/api/v1` prefix.

Operational health endpoints remain outside the versioned API.

Successful JSON responses use `application/json`.

Error responses use `application/problem+json`, following RFC 9457.

## Error responses

Example:

```json
{
  "type": about:blank,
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

Database readiness checks will be introduced with PostgreSQL.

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
cargo dev
```

When a Rust source file or `Cargo.toml` changes, the application is rebuilt
and restarted automatically.

This is an automatic restart, not state-preserving hot reload.

## Tests and checks

Run all tests:

```bash
cargo test --workspace
```

Run the formatting, compilation, and Clippy checks:

```bash
cargo fmt --all -- --check
cargo check --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
```

## Observability

The application provides three observability signals:

- HTTP and business logs through safe-http-telemetry and Grafana Loki.
- Prometheus metrics through a dedicated private HTTP server.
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

| Service | URL |
|---|---|
| Application | http://127.0.0.1:8000 |
| Swagger UI | http://127.0.0.1:8000/swagger-ui/ |
| Application metrics | http://127.0.0.1:9091/metrics |
| Prometheus | http://127.0.0.1:9090 |
| Grafana | http://127.0.0.1:3000 |
| Loki | http://127.0.0.1:3100 |
| Tempo | http://127.0.0.1:3200 |

The observability stack is intended for local Linux development.

Do not expose unauthenticated observability endpoints publicly.

Never include credentials, session tokens, activation codes or
private customer data in application logs or trace attributes.

## PostgreSQL

The API requires PostgreSQL and the database foundation migrations
before startup.

Start the local database:

    docker compose --env-file .env.postgres \
        -f infrastructure/postgres/compose.yml \
        up -d --wait

Apply migrations using the dedicated migration role:

    DATABASE_URL="$MIGRATION_DATABASE_URL" \
        sqlx migrate run --source migrations

Configure DATABASE_URL with the restricted smartcard_api role.

Run the API:

    cargo run -p smartcard-backend

Run isolated PostgreSQL integration tests:

    ./scripts/test-database.sh

Database failures affect application readiness but do not
directly affect process liveness.

Never use the PostgreSQL administrator or migration role
for normal API traffic.