use std::env;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};

use serde_json::json;

use smartcard_application::{
    audit::{ActorKind, AuditEvent, AuditOutcome},
    idempotency::IdempotencyDecision,
    outbox::OutboxEvent,
};

use smartcard_backend::{
    config::settings::Config, context::AppContext, router::build_with_context,
};

use smartcard_domain::identifiers::EventId;

use smartcard_infrastructure::{
    audit,
    database::{self, DatabaseConfig},
    idempotency, outbox,
};

use smartcard_worker::processor::{HandlerOutcome, RunOutcome, run_once};

use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use tower::ServiceExt;
use uuid::Uuid;

/// Rejects any database URL outside the dedicated local test instance.
fn test_options(variable: &str, role: &str) -> PgConnectOptions {
    let url = env::var(variable).expect("Dedicated test database URL is required");

    let options = url
        .parse::<PgConnectOptions>()
        .expect("Invalid test database URL")
        .disable_statement_logging();

    assert_eq!(options.get_database(), Some("smartcard_test"));
    assert_eq!(options.get_username(), role);
    assert_eq!(options.get_port(), 55432);

    assert!(matches!(options.get_host(), "localhost" | "127.0.0.1"));

    assert!(options.get_socket().is_none());

    options
}

/// Opens a connection using a restricted test role.
async fn test_pool(variable: &str, role: &str) -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(test_options(variable, role))
        .await
        .expect("Failed to connect to dedicated test database");

    let identity = sqlx::query_as::<_, (String, String)>(
        "SELECT current_database()::text, current_user::text",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(identity.0, "smartcard_test");
    assert_eq!(identity.1, role);

    pool
}

fn sample_audit_event() -> AuditEvent {
    AuditEvent {
        id: EventId::generate(),
        actor_id: None,
        actor_kind: ActorKind::System,
        action: "test.operation".to_owned(),
        resource_type: "test_resource".to_owned(),
        resource_id: Some(Uuid::now_v7()),
        outcome: AuditOutcome::Success,
        reason: None,
        request_id: Uuid::now_v7().to_string(),
        changes_redacted: Some(json!({"version": 1})),
    }
}

async fn enqueue(api: &PgPool) -> OutboxEvent {
    let event = OutboxEvent::new("test.event.v1", json!({"synthetic": true}));

    let mut transaction = api.begin().await.unwrap();

    outbox::append(&mut transaction, &event).await.unwrap();

    transaction.commit().await.unwrap();

    event
}

async fn event_status(pool: &PgPool, id: EventId) -> String {
    sqlx::query_scalar::<_, String>("SELECT status FROM operations.outbox WHERE id = $1")
        .bind(id.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn assert_atomic_rollback(api: &PgPool, migrator: &PgPool) {
    let audit_event = sample_audit_event();

    let outbox_event = OutboxEvent::new("test.rollback.v1", json!({"synthetic": true}));

    let scope = Uuid::now_v7().to_string();

    let mut transaction = api.begin().await.unwrap();

    assert_eq!(
        idempotency::reserve(&mut transaction, &scope, "rollback", &[1; 32],)
            .await
            .unwrap(),
        IdempotencyDecision::New
    );

    audit::append(&mut transaction, &audit_event).await.unwrap();

    outbox::append(&mut transaction, &outbox_event)
        .await
        .unwrap();

    transaction.rollback().await.unwrap();

    let audit_exists = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM operations.audit_events
            WHERE id = $1
        )
        "#,
    )
    .bind(audit_event.id.as_uuid())
    .fetch_one(migrator)
    .await
    .unwrap();

    let outbox_exists = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM operations.outbox
            WHERE id = $1
        )
        "#,
    )
    .bind(outbox_event.id.as_uuid())
    .fetch_one(migrator)
    .await
    .unwrap();

    let idempotency_exists = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM operations.idempotency_records
            WHERE scope = $1 AND key = 'rollback'
        )
        "#,
    )
    .bind(&scope)
    .fetch_one(migrator)
    .await
    .unwrap();

    assert!(!audit_exists);
    assert!(!outbox_exists);
    assert!(!idempotency_exists);
}

async fn assert_database_constraints(api: &PgPool) {
    let invalid_event = OutboxEvent::new("test.invalid.v1", json!("not an object"));

    let mut transaction = api.begin().await.unwrap();

    let error = outbox::append(&mut transaction, &invalid_event)
        .await
        .unwrap_err();

    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );

    transaction.rollback().await.unwrap();
}

async fn assert_audit_permissions(api: &PgPool, migrator: &PgPool) {
    let event = sample_audit_event();

    let mut transaction = api.begin().await.unwrap();

    audit::append(&mut transaction, &event).await.unwrap();

    transaction.commit().await.unwrap();

    let action =
        sqlx::query_scalar::<_, String>("SELECT action FROM operations.audit_events WHERE id = $1")
            .bind(event.id.as_uuid())
            .fetch_one(migrator)
            .await
            .unwrap();

    assert_eq!(action, "test.operation");

    let forbidden_update =
        sqlx::query("UPDATE operations.audit_events SET action = 'modified' WHERE id = $1")
            .bind(event.id.as_uuid())
            .execute(api)
            .await;

    assert!(forbidden_update.is_err());

    let forbidden_delete = sqlx::query("DELETE FROM operations.audit_events WHERE id = $1")
        .bind(event.id.as_uuid())
        .execute(api)
        .await;

    assert!(forbidden_delete.is_err());

    let can_truncate = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT has_table_privilege(
            current_user,
            'operations.audit_events',
            'TRUNCATE'
        )
        "#,
    )
    .fetch_one(api)
    .await
    .unwrap();

    assert!(!can_truncate);
}

async fn assert_concurrent_outbox_claims(api: &PgPool, worker: &PgPool) {
    let event = enqueue(api).await;

    let (first, second) = tokio::join!(outbox::claim(worker), outbox::claim(worker),);

    let claimed: Vec<_> = [first.unwrap(), second.unwrap()]
        .into_iter()
        .flatten()
        .collect();

    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, event.id);

    assert!(outbox::complete(worker, &claimed[0]).await.unwrap());

    assert_eq!(event_status(worker, event.id).await, "PUBLISHED");
}

async fn assert_expired_lease_recovery(api: &PgPool, worker: &PgPool) {
    let event = enqueue(api).await;

    let old_claim = outbox::claim(worker).await.unwrap().unwrap();

    assert_eq!(old_claim.id, event.id);

    sqlx::query(
        r#"
        UPDATE operations.outbox
        SET lease_until = clock_timestamp() - INTERVAL '1 second'
        WHERE id = $1
        "#,
    )
    .bind(event.id.as_uuid())
    .execute(worker)
    .await
    .unwrap();

    let new_claim = outbox::claim(worker).await.unwrap().unwrap();

    assert_eq!(new_claim.id, event.id);
    assert_eq!(new_claim.attempts, 2);

    assert_ne!(old_claim.lease_token, new_claim.lease_token);

    assert!(!outbox::complete(worker, &old_claim).await.unwrap());

    assert!(outbox::complete(worker, &new_claim).await.unwrap());
}

async fn assert_bounded_retries(api: &PgPool, worker: &PgPool) {
    let event = enqueue(api).await;

    for attempt in 1..=outbox::MAX_ATTEMPTS {
        let outcome = run_once(worker, |_| async { HandlerOutcome::RetryableFailure })
            .await
            .unwrap();

        assert_eq!(outcome, RunOutcome::FailureRecorded);

        let expected = if attempt == outbox::MAX_ATTEMPTS {
            "DEAD"
        } else {
            "PENDING"
        };

        assert_eq!(event_status(worker, event.id).await, expected);

        if attempt < outbox::MAX_ATTEMPTS {
            sqlx::query(
                r#"
                UPDATE operations.outbox
                SET available_at =
                    clock_timestamp() - INTERVAL '1 second'
                WHERE id = $1
                "#,
            )
            .bind(event.id.as_uuid())
            .execute(worker)
            .await
            .unwrap();
        }
    }

    assert!(outbox::claim(worker).await.unwrap().is_none());
}

async fn assert_exhausted_lease_recovery(api: &PgPool, worker: &PgPool) {
    let event = enqueue(api).await;

    for attempt in 1..=outbox::MAX_ATTEMPTS {
        let claim = outbox::claim(worker).await.unwrap().unwrap();

        assert_eq!(claim.id, event.id);
        assert_eq!(claim.attempts, attempt);

        sqlx::query(
            r#"
            UPDATE operations.outbox
            SET lease_until =
                clock_timestamp() - INTERVAL '1 second'
            WHERE id = $1
            "#,
        )
        .bind(event.id.as_uuid())
        .execute(worker)
        .await
        .unwrap();
    }

    assert!(outbox::claim(worker).await.unwrap().is_none());

    assert_eq!(event_status(worker, event.id).await, "DEAD");
}

async fn reserve_and_complete(api: &PgPool, scope: &str) -> IdempotencyDecision {
    let mut transaction = api.begin().await.unwrap();

    let decision = idempotency::reserve(&mut transaction, scope, "same-request", &[7; 32])
        .await
        .unwrap();

    if decision == IdempotencyDecision::New {
        assert!(
            idempotency::complete(
                &mut transaction,
                scope,
                "same-request",
                201,
                &json!({"result": "created"}),
            )
            .await
            .unwrap()
        );
    }

    transaction.commit().await.unwrap();

    decision
}

async fn assert_concurrent_idempotency(api: &PgPool) {
    let scope = Uuid::now_v7().to_string();

    let (first, second) = tokio::join!(
        reserve_and_complete(api, &scope),
        reserve_and_complete(api, &scope),
    );

    let decisions = [first, second];

    assert_eq!(
        decisions
            .iter()
            .filter(|decision| { **decision == IdempotencyDecision::New })
            .count(),
        1
    );

    assert!(decisions.contains(&IdempotencyDecision::Replay {
        status: 201,
        body: json!({"result": "created"}),
    }));

    let mut transaction = api.begin().await.unwrap();

    let decision = idempotency::reserve(&mut transaction, &scope, "same-request", &[8; 32])
        .await
        .unwrap();

    assert_eq!(decision, IdempotencyDecision::Conflict);

    transaction.rollback().await.unwrap();
}

async fn health_status(context: &AppContext, path: &str) -> StatusCode {
    build_with_context(context)
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

async fn assert_database_readiness(api: &PgPool) {
    let context = AppContext::with_database(Config::for_testing(), api.clone()).unwrap();

    assert_eq!(
        health_status(&context, "/health/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    context.set_ready(true);

    assert_eq!(
        health_status(&context, "/health/ready").await,
        StatusCode::OK
    );

    api.close().await;

    assert_eq!(
        health_status(&context, "/health/ready").await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    assert_eq!(
        health_status(&context, "/health/live").await,
        StatusCode::OK
    );
}

/// Exercises the database foundation using the dedicated Docker database.
#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn database_foundation_contracts() {
    test_options("TEST_DATABASE_URL", "smartcard_api");

    let api_config = DatabaseConfig::from_url(&env::var("TEST_DATABASE_URL").unwrap()).unwrap();

    api_config.validate(false).unwrap();

    let api = database::connect(&api_config).await.unwrap();

    let worker = test_pool("TEST_WORKER_DATABASE_URL", "smartcard_worker").await;

    let migrator = test_pool("TEST_MIGRATION_DATABASE_URL", "smartcard_migrator").await;

    assert_atomic_rollback(&api, &migrator).await;

    assert_database_constraints(&api).await;

    assert_audit_permissions(&api, &migrator).await;

    assert_concurrent_outbox_claims(&api, &worker).await;

    assert_expired_lease_recovery(&api, &worker).await;

    assert_bounded_retries(&api, &worker).await;

    assert_exhausted_lease_recovery(&api, &worker).await;

    assert_concurrent_idempotency(&api).await;

    // Readiness testing closes the API pool and must run last.
    assert_database_readiness(&api).await;

    worker.close().await;
    migrator.close().await;
}
