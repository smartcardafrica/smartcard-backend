use axum::{
    body::Body,
    http::{
        Method, Request, StatusCode,
        header::{ALLOW, CONTENT_TYPE},
    },
    response::Response,
};

use http_body_util::BodyExt;
use serde_json::Value;
use smartcard_backend::app::build_router;
use tower::ServiceExt;

/// Sends an HTTP request to an isolated application router.
async fn send_request(method: Method, uri: &str, request_id: Option<&str>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);

    if let Some(request_id) = request_id {
        builder = builder.header("x-request-id", request_id);
    }

    let request = builder.body(Body::empty()).unwrap();

    build_router().oneshot(request).await.unwrap()
}

/// Deserializes an HTTP response into JSON.
async fn json_body(response: Response) -> Value {
    let body = response.into_body().collect().await.unwrap().to_bytes();

    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn hello_returns_a_json_message() {
    let response = send_request(Method::GET, "/api/v1/hello", None).await;

    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/json",);

    let body = json_body(response).await;

    assert_eq!(body["message"], "Hello World!");
}

#[tokio::test]
async fn liveness_returns_a_healthy_response() {
    let response = send_request(Method::GET, "/health/live", None).await;

    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/json",);

    let body = json_body(response).await;

    assert_eq!(body["is_healthy"], true);
    assert_eq!(body["status"], 200);
}

#[tokio::test]
async fn readiness_returns_a_ready_response() {
    let response = send_request(Method::GET, "/health/ready", None).await;

    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/json",);

    let body = json_body(response).await;

    assert_eq!(body["is_healthy"], true);
    assert_eq!(body["status"], 200);
}

#[tokio::test]
async fn legacy_unversioned_routes_are_removed() {
    for path in [
        "/hello",
        "/health",
        "/swagger-ui/",
        "/api-docs/openapi.json",
    ] {
        let response = send_request(Method::GET, path, None).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND,);
    }
}

#[tokio::test]
async fn openapi_document_contains_current_endpoints() {
    let response = send_request(Method::GET, "/api/v1/openapi.json", None).await;

    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/json",);

    let body = json_body(response).await;

    for path in ["/api/v1/hello", "/health/live", "/health/ready"] {
        assert!(body["paths"][path]["get"].is_object());
    }

    let schemas = &body["components"]["schemas"];

    assert!(schemas["MessageResponse"].is_object());
    assert!(schemas["HealthResponse"].is_object());
    assert!(schemas["ProblemDetails"].is_object());

    assert!(schemas["ProblemDetails"]["properties"]["type"].is_object());

    assert!(schemas["ProblemDetails"]["properties"]["trace_id"].is_object());

    assert!(schemas["ErrorResponse"].is_null());
}

#[tokio::test]
async fn swagger_ui_is_available_in_testing() {
    let response = send_request(Method::GET, "/docs/", None).await;

    assert_eq!(response.status(), StatusCode::OK);

    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();

    assert!(content_type.starts_with("text/html"));
}

#[tokio::test]
async fn existing_request_id_is_propagated() {
    let response = send_request(Method::GET, "/api/v1/hello", Some("test-request-123")).await;

    assert_eq!(response.status(), StatusCode::OK);

    assert_eq!(response.headers()["x-request-id"], "test-request-123",);
}

#[tokio::test]
async fn missing_request_id_is_generated() {
    let response = send_request(Method::GET, "/api/v1/hello", None).await;

    let request_id = &response.headers()["x-request-id"];

    assert!(!request_id.is_empty());
    assert!(request_id.to_str().is_ok());
}

#[tokio::test]
async fn different_requests_receive_different_ids() {
    let first = send_request(Method::GET, "/api/v1/hello", None).await;

    let second = send_request(Method::GET, "/api/v1/hello", None).await;

    assert_ne!(
        first.headers()["x-request-id"],
        second.headers()["x-request-id"],
    );
}

#[tokio::test]
async fn unknown_routes_receive_problem_details() {
    let response = send_request(Method::GET, "/api/v1/unknown", Some("error-request-123")).await;

    assert_eq!(response.status(), StatusCode::NOT_FOUND,);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    assert_eq!(response.headers()["x-request-id"], "error-request-123",);

    let body = json_body(response).await;

    assert_eq!(body["type"], "about:blank");
    assert_eq!(body["title"], "Not Found");
    assert_eq!(body["status"], 404);
    assert_eq!(body["code"], "NOT_FOUND");

    assert_eq!(body["detail"], "The requested resource was not found",);

    assert_eq!(body["request_id"], "error-request-123",);

    // No OpenTelemetry subscriber is installed in this test.
    assert_eq!(body["trace_id"], "error-request-123",);
}

#[tokio::test]
async fn generated_id_matches_problem_details() {
    let response = send_request(Method::GET, "/api/v1/unknown", None).await;

    let request_id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();

    let body = json_body(response).await;

    assert_eq!(body["request_id"], request_id);
}

#[tokio::test]
async fn wrong_method_preserves_allow_header() {
    let response = send_request(Method::POST, "/api/v1/hello", Some("method-request-123")).await;

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED,);

    assert!(response.headers().contains_key(ALLOW));

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    let body = json_body(response).await;

    assert_eq!(body["status"], 405);

    assert_eq!(body["code"], "METHOD_NOT_ALLOWED",);

    assert_eq!(body["request_id"], "method-request-123",);
}

#[tokio::test]
async fn metrics_remain_absent_from_public_api() {
    let response = send_request(Method::GET, "/metrics", None).await;

    assert_eq!(response.status(), StatusCode::NOT_FOUND,);
}

#[tokio::test]
async fn openapi_describes_csrf_token_as_security_scheme() {
    let response = send_request(Method::GET, "/api/v1/openapi.json", None).await;

    assert_eq!(response.status(), StatusCode::OK);

    let body = json_body(response).await;

    let scheme = &body["components"]["securitySchemes"]["csrf_token"];

    assert_eq!(scheme["type"], "apiKey");
    assert_eq!(scheme["in"], "header");
    assert_eq!(scheme["name"], "X-CSRF-Token");

    let mut secured = Vec::new();

    for (path, item) in body["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();

            assert!(
                !parameters.iter().any(|parameter| parameter["name"]
                    .as_str()
                    .is_some_and(|name| { name.eq_ignore_ascii_case("x-csrf-token") })),
                "{method} {path} lists X-CSRF-Token as a parameter"
            );

            let requires_csrf = operation["security"]
                .as_array()
                .is_some_and(|requirements| {
                    requirements
                        .iter()
                        .any(|requirement| requirement.get("csrf_token").is_some())
                });

            if requires_csrf {
                secured.push(format!("{method} {path}"));
            }

            if ["post", "put", "patch", "delete"].contains(&method.as_str()) {
                assert!(requires_csrf, "{method} {path} does not require csrf_token");
            }
        }
    }

    assert_eq!(secured.len(), 25, "{secured:#?}");
}
