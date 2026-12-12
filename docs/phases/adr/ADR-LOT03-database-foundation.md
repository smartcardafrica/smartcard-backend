# ADR — Database Foundation and Modular Architecture

## Status

Accepted.

## Context

SmartCard requires persistent business data, transactional
consistency, durable audit events, and reliable asynchronous
processing.

The existing Axum server foundation must be preserved.

## Decisions

- Adopt a Cargo workspace with separate domain, application,
  infrastructure, API, and worker crates.
- Preserve the existing smartcard-backend package name.
- Use PostgreSQL 18.7 as the initial database baseline.
- Use SQLx 0.8.6 with Tokio and PostgreSQL support.
- Generate event identifiers using UUID version 7.
- Store timestamps using TIMESTAMPTZ.
- Separate migration, API, and worker database roles.
- Apply migrations outside the API startup process.
- Keep business schemas inside one PostgreSQL database.
- Introduce transaction-scoped audit and outbox operations.
- Use lease-based outbox processing with bounded retries.
- Support transaction-scoped idempotency records.
- Require PostgreSQL for application readiness.
- Keep liveness independent of PostgreSQL and telemetry.

## Consequences

The API cannot start without the required database foundation.

Database integration tests require a dedicated PostgreSQL
instance.

Outbox delivery is not exactly once. Consumers must provide
appropriate idempotency.

The database schema will grow incrementally with business
modules.

No OLP wire format is introduced by this decision.

## Deferred work

- IAM and business schemas.
- Standalone worker runtime and event dispatch registry.
- Dedicated worker metrics.
- Idempotency retention jobs.
- Production PostgreSQL TLS and secret provisioning.
- SQLx compile-time query metadata.
- Safe SQLSTATE classification in database error logs.