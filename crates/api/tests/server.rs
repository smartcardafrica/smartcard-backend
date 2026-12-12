use std::time::Duration;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{
        HeaderValue, Request, StatusCode,
        header::{
            ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_METHOD, CACHE_CONTROL,
            CONTENT_TYPE, ORIGIN,
        },
    },
    routing::{get, post},
};

use serde::Deserialize;
use serde_json::Value;

use tower::ServiceExt;

use smartcard_backend::{
    config::{environment::Environment, http::HttpConfig, settings::Config},
    context::AppContext,
    error::AppError,
    extractors::{ApiJson, Validate},
    middlewares::{request_id::with_request_ids, with_http_middleware},
    router::build_base,
};

/// Builds an isolated router with all application HTTP policies.
fn application(context: AppContext) -> Router {
    let environment = context.config().app.environment;

    with_request_ids(build_base(&context), environment)
}

/// Builds a context with a deterministic environment.
fn context_for(environment: Environment) -> AppContext {
    let mut config = Config::for_testing();

    config.app.environment = environment;

    AppContext::new(config)
}

/// Decodes a JSON response body.
async fn decode_json(response: axum::response::Response) -> Value {
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();

    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn liveness_is_independent_of_readiness() {
    let context = context_for(Environment::Testing);

    let request = Request::builder()
        .uri("/health/live")
        .body(Body::empty())
        .unwrap();

    let response = application(context).oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK,);
}

#[tokio::test]
async fn readiness_reflects_application_lifecycle() {
    let context = context_for(Environment::Testing);
    let app = application(context.clone());

    for (ready, expected_status) in [
        (false, StatusCode::SERVICE_UNAVAILABLE),
        (true, StatusCode::OK),
        (false, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        context.set_ready(ready);

        let request = Request::builder()
            .uri("/health/ready")
            .header("x-request-id", "readiness-check")
            .body(Body::empty())
            .unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        assert_eq!(response.status(), expected_status);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");

        if ready {
            assert_eq!(response.headers()[CONTENT_TYPE], "application/json",);

            let body = decode_json(response).await;

            assert_eq!(body["is_healthy"], true);
            assert_eq!(body["status"], 200);
            assert_eq!(body["message"], "The application is ready");
        } else {
            assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

            let body = decode_json(response).await;

            assert_eq!(body["type"], "about:blank");
            assert_eq!(body["status"], 503);
            assert_eq!(body["code"], "SERVICE_UNAVAILABLE");
            assert_eq!(body["detail"], "The service is temporarily unavailable",);
            assert_eq!(body["request_id"], "readiness-check");
        }
    }
}

#[tokio::test]
async fn documentation_is_disabled_in_public_environments() {
    for environment in [Environment::Staging, Environment::Production] {
        let mut config = Config::for_testing();

        config.app.environment = environment;
        config.http = HttpConfig::for_environment(environment);

        let app = application(AppContext::new(config));

        for path in ["/docs", "/docs/", "/api/v1/openapi.json"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();

            let response = app.clone().oneshot(request).await.unwrap();

            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "Documentation must not be exposed at {path}",
            );
        }
    }
}

#[tokio::test]
async fn documentation_can_be_disabled_in_development() {
    let mut config = Config::for_testing();

    config.app.environment = Environment::Development;

    config.http = HttpConfig {
        docs_enabled: false,
        ..HttpConfig::for_environment(Environment::Development)
    };

    let app = application(AppContext::new(config));

    for path in ["/docs", "/docs/", "/api/v1/openapi.json"] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "Documentation must be disabled at {path}",
        );
    }
}

#[tokio::test]
async fn public_environments_never_expose_documentation() {
    for environment in [Environment::Staging, Environment::Production] {
        let mut config = Config::for_testing();

        config.app.environment = environment;

        // Intentionally bypass startup configuration validation.
        config.http = HttpConfig {
            docs_enabled: true,
            ..HttpConfig::for_environment(environment)
        };

        let app = application(AppContext::new(config));

        for path in ["/docs", "/docs/", "/api/v1/openapi.json"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();

            let response = app.clone().oneshot(request).await.unwrap();

            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "Public documentation must remain disabled at {path}",
            );
        }
    }
}

#[tokio::test]
async fn old_unversioned_routes_are_not_exposed() {
    let app = application(context_for(Environment::Testing));

    for path in ["/hello", "/health"] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND,);
    }
}

#[tokio::test]
async fn security_headers_are_present_on_success_and_error() {
    let app = application(context_for(Environment::Testing));

    for (path, expected_status) in [
        ("/api/v1/hello", StatusCode::OK),
        ("/unknown-route", StatusCode::NOT_FOUND),
    ] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        assert_eq!(response.status(), expected_status);

        let headers = response.headers();

        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["x-frame-options"], "DENY");
        assert_eq!(headers["referrer-policy"], "no-referrer");

        assert_eq!(
            headers["permissions-policy"],
            "camera=(), microphone=(), geolocation=()",
        );

        assert_eq!(headers[CACHE_CONTROL], "no-store");

        let csp = headers["content-security-policy"].to_str().unwrap();

        // Validate the complete restrictive CSP policy.
        let mut directives: Vec<&str> = csp
            .split(';')
            .map(str::trim)
            .filter(|directive| !directive.is_empty())
            .collect();

        directives.sort_unstable();

        assert_eq!(
            directives,
            vec![
                "base-uri 'none'",
                "default-src 'none'",
                "form-action 'none'",
                "frame-ancestors 'none'",
            ],
        );
    }
}

#[tokio::test]
async fn cors_is_disabled_by_default() {
    let app = application(context_for(Environment::Testing));

    let request = Request::builder()
        .uri("/api/v1/hello")
        .header(ORIGIN, "https://untrusted.example")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert!(
        response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}

#[tokio::test]
async fn cors_only_allows_explicit_origins() {
    let mut config = Config::for_testing();

    config.http.cors_allowed_origins = vec![HeaderValue::from_static("http://localhost:3000")];

    let app = application(AppContext::new(config));

    for (origin, allowed) in [
        ("http://localhost:3000", true),
        ("http://localhost:3001", false),
        ("https://untrusted.example", false),
    ] {
        let request = Request::builder()
            .uri("/api/v1/hello")
            .header(ORIGIN, origin)
            .body(Body::empty())
            .unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        let actual = response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok());

        if allowed {
            assert_eq!(actual, Some(origin));

            // Clients read the replay flag of idempotent commands.
            let exposed = response
                .headers()
                .get("access-control-expose-headers")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();

            assert!(exposed.contains("idempotent-replayed"), "{exposed}");
        } else {
            assert!(actual.is_none());
        }

        assert!(
            response
                .headers()
                .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none()
        );
    }
}

#[tokio::test]
async fn cors_supports_allowed_preflight_requests() {
    let mut config = Config::for_testing();

    config.http.cors_allowed_origins = vec![HeaderValue::from_static("http://localhost:3000")];

    let app = application(AppContext::new(config));

    let request = Request::builder()
        .method("OPTIONS")
        .uri("/api/v1/hello")
        .header(ORIGIN, "http://localhost:3000")
        .header(ACCESS_CONTROL_REQUEST_METHOD, "GET")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert!(response.status().is_success());

    assert_eq!(
        response.headers()[ACCESS_CONTROL_ALLOW_ORIGIN],
        "http://localhost:3000",
    );

    let methods = response
        .headers()
        .get(ACCESS_CONTROL_ALLOW_METHODS)
        .unwrap()
        .to_str()
        .unwrap();

    assert!(methods.split(',').any(|method| method.trim() == "GET"));
}

#[tokio::test]
async fn request_timeout_returns_problem_details() {
    let config = HttpConfig {
        request_timeout: Duration::from_millis(20),
        ..HttpConfig::for_environment(Environment::Testing)
    };

    let router = Router::new().route(
        "/slow",
        get(|| async {
            std::future::pending::<()>().await;
        }),
    );

    let app = with_request_ids(with_http_middleware(router, &config), Environment::Testing);

    let request = Request::builder()
        .uri("/slow")
        .header("x-request-id", "timeout-check")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE,);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    assert_eq!(response.headers()["x-request-id"], "timeout-check",);

    assert_eq!(response.headers()[CACHE_CONTROL], "no-store",);

    let body = decode_json(response).await;

    assert_eq!(body["status"], 503);
    assert_eq!(body["code"], "REQUEST_TIMEOUT");
    assert_eq!(body["request_id"], "timeout-check");
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestPayload {
    name: String,
}

impl Validate for TestPayload {
    fn validate(&self) -> Result<(), AppError> {
        let length = self.name.trim().chars().count();

        if !(2..=100).contains(&length) {
            return Err(AppError::validation(
                "Name must contain between 2 and 100 characters",
            ));
        }

        Ok(())
    }
}

/// Returns the validated payload for integration testing.
async fn validated_payload_handler(ApiJson(payload): ApiJson<TestPayload>) -> axum::Json<Value> {
    axum::Json(serde_json::json!({
        "name": payload.name
    }))
}

/// Builds a test router with JSON validation enabled.
fn validation_router(config: &HttpConfig) -> Router {
    let router = Router::new().route("/validate", post(validated_payload_handler));

    with_request_ids(with_http_middleware(router, config), Environment::Testing)
}

#[tokio::test]
async fn accepts_valid_json_payload() {
    let app = validation_router(&HttpConfig::for_environment(Environment::Testing));

    let request = Request::builder()
        .method("POST")
        .uri("/validate")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"SmartCard"}"#))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK,);

    let body = decode_json(response).await;

    assert_eq!(body["name"], "SmartCard");
}

#[tokio::test]
async fn rejects_invalid_json_payloads() {
    let app = validation_router(&HttpConfig::for_environment(Environment::Testing));

    let cases = [
        (r#"{"name":"#, StatusCode::BAD_REQUEST, "INVALID_REQUEST"),
        (
            r#"{}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            r#"{"name":123}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            r#"{"name":"A"}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            r#"{"name":"   "}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            r#"{"name":"SmartCard","unexpected":true}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
    ];

    for (payload, expected_status, expected_code) in cases {
        let request = Request::builder()
            .method("POST")
            .uri("/validate")
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", "validation-check")
            .body(Body::from(payload))
            .unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        assert_eq!(
            response.status(),
            expected_status,
            "Unexpected status for payload: {payload}",
        );

        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

        let body = decode_json(response).await;

        assert_eq!(
            body["code"], expected_code,
            "Unexpected error code for payload: {payload}",
        );

        assert_eq!(body["type"], "about:blank");
        assert_eq!(body["status"], expected_status.as_u16());
        assert_eq!(body["request_id"], "validation-check");
    }
}

#[tokio::test]
async fn rejects_unsupported_content_type() {
    let app = validation_router(&HttpConfig::for_environment(Environment::Testing));

    let request = Request::builder()
        .method("POST")
        .uri("/validate")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from(r#"{"name":"SmartCard"}"#))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE,);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    let body = decode_json(response).await;

    assert_eq!(body["code"], "UNSUPPORTED_MEDIA_TYPE",);

    assert_eq!(body["status"], 415);
}

#[tokio::test]
async fn rejects_oversized_declared_request_body() {
    let config = HttpConfig {
        max_body_bytes: 1024,
        ..HttpConfig::for_environment(Environment::Testing)
    };

    let app = validation_router(&config);

    let payload = serde_json::json!({
        "name": "a".repeat(2048)
    })
    .to_string();

    let request = Request::builder()
        .method("POST")
        .uri("/validate")
        .header(CONTENT_TYPE, "application/json")
        .header("content-length", payload.len().to_string())
        .header("x-request-id", "body-limit-check")
        .body(Body::from(payload))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE,);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    let body = decode_json(response).await;

    assert_eq!(body["status"], 413);
    assert_eq!(body["code"], "PAYLOAD_TOO_LARGE");
    assert_eq!(body["request_id"], "body-limit-check");
}

#[tokio::test]
async fn rejects_oversized_body_without_content_length() {
    let config = HttpConfig {
        max_body_bytes: 1024,
        ..HttpConfig::for_environment(Environment::Testing)
    };

    let app = validation_router(&config);

    let payload = serde_json::json!({
        "name": "a".repeat(2048)
    })
    .to_string();

    let request = Request::builder()
        .method("POST")
        .uri("/validate")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE,);

    let body = decode_json(response).await;

    assert_eq!(body["code"], "PAYLOAD_TOO_LARGE");
    assert_eq!(body["status"], 413);
}

#[tokio::test]
async fn accepts_request_body_within_size_limit() {
    let config = HttpConfig {
        max_body_bytes: 1024,
        ..HttpConfig::for_environment(Environment::Testing)
    };

    let app = validation_router(&config);

    let payload = serde_json::json!({
        "name": "SmartCard Africa"
    })
    .to_string();

    let request = Request::builder()
        .method("POST")
        .uri("/validate")
        .header(CONTENT_TYPE, "application/json")
        .header("content-length", payload.len().to_string())
        .body(Body::from(payload))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK,);

    let body = decode_json(response).await;

    assert_eq!(body["name"], "SmartCard Africa");
}

#[tokio::test]
async fn http_policy_errors_are_observed_by_telemetry() {
    use safe_http_telemetry::{
        core::{event::TelemetryEvent, telemetry::InternalTelemetry},
        runtime::queue::{BoundedEventQueue, QueueConfig},
    };

    use smartcard_backend::config::telemetry::{instrument_router, metrics::HttpMetrics};

    let internal = InternalTelemetry::new();

    let queue = BoundedEventQueue::new(QueueConfig::new(8), internal.clone()).unwrap();

    let metrics = HttpMetrics::new(internal).unwrap();

    let config = HttpConfig {
        request_timeout: Duration::from_millis(20),
        ..HttpConfig::for_environment(Environment::Testing)
    };

    let router = Router::new().route(
        "/slow",
        get(|| async {
            std::future::pending::<()>().await;
        }),
    );

    let router = with_http_middleware(router, &config);

    let router = instrument_router(router, Some(&queue), Some(&metrics)).unwrap();

    let app = with_request_ids(router, Environment::Testing);

    let request = Request::builder()
        .uri("/slow")
        .header("x-request-id", "telemetry-timeout-check")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE,);

    let body = decode_json(response).await;

    assert_eq!(body["code"], "REQUEST_TIMEOUT");

    let receiver = queue.receiver();

    let event = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
        .await
        .unwrap()
        .unwrap();

    let TelemetryEvent::Http(event) = event else {
        panic!("Expected an HTTP telemetry event");
    };

    assert_eq!(event.request_id, "telemetry-timeout-check",);

    assert_eq!(event.response.status_code, Some(503),);

    assert_eq!(event.request.route, "/slow");

    let rendered = metrics.render().unwrap();

    assert!(rendered.contains("smartcard_http_requests_total"));

    assert!(rendered.contains("status=\"503\""));
}
