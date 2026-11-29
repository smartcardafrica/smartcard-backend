use std::time::Duration;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
    routing::get,
};

use safe_http_telemetry::{
    core::{event::TelemetryEvent, telemetry::InternalTelemetry},
    runtime::queue::{BoundedEventQueue, QueueConfig},
};

use smartcard_backend::{
    config::{
        environment::Environment,
        telemetry::{instrument_router, metrics::HttpMetrics},
    },
    middlewares::request_id::with_request_ids,
};

use tower::ServiceExt;

#[tokio::test]
async fn correlates_response_id_and_omits_sensitive_request_data() {
    let internal = InternalTelemetry::new();

    let queue = BoundedEventQueue::new(QueueConfig::new(8), internal.clone()).unwrap();

    let metrics = HttpMetrics::new(internal).unwrap();

    let router = Router::new().route("/cards/{token}", get(|| async { "ok" }));

    let router = instrument_router(router, Some(&queue), Some(&metrics)).unwrap();

    let app = with_request_ids(router, Environment::Testing);

    let request = Request::builder()
        .uri("/cards/fictitious-secret?email=fake@example.invalid")
        .header("x-request-id", "demo-123")
        .header("authorization", "Bearer fake-secret")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK,);

    assert_eq!(response.headers()["x-request-id"], "demo-123",);

    // The terminal HTTP event may require full body consumption.
    let _ = to_bytes(response.into_body(), 1024).await.unwrap();

    let receiver = queue.receiver();

    let event = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
        .await
        .unwrap()
        .unwrap();

    let TelemetryEvent::Http(event) = event else {
        panic!("Expected an HTTP telemetry event");
    };

    assert_eq!(event.request_id, "demo-123",);

    assert_eq!(event.request.route, "/cards/{token}",);

    let json = serde_json::to_string(&*event).unwrap();

    // Raw paths, query parameters and credentials must not leak.
    for secret in ["fictitious-secret", "fake@example.invalid", "fake-secret"] {
        assert!(!json.contains(secret));
    }

    let rendered = metrics.render().unwrap();

    assert!(rendered.contains("/cards/{token}"));

    assert!(!rendered.contains("fictitious-secret"));
}

#[tokio::test]
async fn health_is_excluded_from_http_events() {
    let internal = InternalTelemetry::new();

    let queue = BoundedEventQueue::new(QueueConfig::new(8), internal.clone()).unwrap();

    let router = Router::new().route("/health", get(|| async { "ok" }));

    let app = instrument_router(router, Some(&queue), None).unwrap();

    let request = Request::builder()
        .uri("/health")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    let _ = to_bytes(response.into_body(), 1024).await.unwrap();

    assert!(queue.receiver().try_recv().is_none());

    assert_eq!(internal.snapshot().excluded_requests, 1,);
}

#[tokio::test]
async fn production_replaces_public_request_ids() {
    let router = Router::new().route("/hello", get(|| async { "ok" }));

    let app = with_request_ids(router, Environment::Production);

    let request = Request::builder()
        .uri("/hello")
        .header("x-request-id", "caller-controlled")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_ne!(response.headers()["x-request-id"], "caller-controlled",);
}

#[tokio::test]
async fn invalid_request_ids_are_replaced() {
    let router = Router::new().route("/hello", get(|| async { "ok" }));

    let app = with_request_ids(router, Environment::Testing);

    let request = Request::builder()
        .uri("/hello")
        .header("x-request-id", "invalid request id")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_ne!(response.headers()["x-request-id"], "invalid request id",);
}

#[tokio::test]
async fn production_removes_untrusted_trace_context() {
    let router = Router::new().route(
        "/hello",
        get(|headers: HeaderMap| async move {
            assert!(headers.get("traceparent").is_none());

            assert!(headers.get("tracestate").is_none());

            assert!(headers.get("baggage").is_none());

            "ok"
        }),
    );

    let app = with_request_ids(router, Environment::Production);

    let request = Request::builder()
        .uri("/hello")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .header("tracestate", "vendor=value")
        .header("baggage", "test=value")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK,);
}

#[tokio::test]
async fn metrics_are_not_added_to_public_router() {
    let metrics = HttpMetrics::new(InternalTelemetry::new()).unwrap();

    let router = Router::new().route("/hello", get(|| async { "ok" }));

    let app = instrument_router(router, None, Some(&metrics)).unwrap();

    let request = Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND,);

    // Metrics remain available through their dedicated router.
    let request = Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();

    let response = metrics.router().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK,);
}

#[tokio::test]
async fn full_queue_does_not_block_http_responses() {
    let internal = InternalTelemetry::new();

    let queue = BoundedEventQueue::new(QueueConfig::new(1), internal.clone()).unwrap();

    let router = Router::new().route("/hello", get(|| async { "ok" }));

    let app = instrument_router(router, Some(&queue), None).unwrap();

    // No consumer drains the queue during this test.
    for _ in 0..2 {
        let request = Request::builder()
            .uri("/hello")
            .body(Body::empty())
            .unwrap();

        let response = tokio::time::timeout(Duration::from_secs(1), app.clone().oneshot(request))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK,);

        let _ = to_bytes(response.into_body(), 1024).await.unwrap();
    }

    let snapshot = internal.snapshot();

    assert_eq!(snapshot.accepted_events, 1,);

    assert_eq!(snapshot.dropped_events, 1,);
}
