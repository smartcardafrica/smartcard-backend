use axum::{
    Router,
    body::Body,
    http::{
        Request, StatusCode,
        header::{CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER},
    },
    middleware::from_fn,
    response::Response,
    routing::get,
};

use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use smartcard_backend::{
    config::environment::Environment,
    error::{AppError, normalize_errors},
    middlewares::request_id::with_request_ids,
};

async fn bad_request_handler() -> Result<(), AppError> {
    Err(AppError::bad_request("The name field is required"))
}

async fn internal_error_handler() -> Result<(), AppError> {
    Err(AppError::internal())
}

async fn raw_error_handler() -> (StatusCode, &'static str) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Fictitious internal database error",
    )
}

fn error_test_router() -> Router {
    let router = Router::new()
        .route("/bad-request", get(bad_request_handler))
        .route("/internal-error", get(internal_error_handler))
        .route("/raw-error", get(raw_error_handler))
        .route(
            "/retry",
            get(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(RETRY_AFTER, "60")],
                    "Internal rate limit information",
                )
            }),
        )
        .route(
            "/encoded-error",
            get(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    [(CONTENT_ENCODING, "gzip")],
                    "Original representation",
                )
            }),
        )
        .layer(from_fn(normalize_errors));

    with_request_ids(router, Environment::Testing)
}

async fn send(uri: &str) -> Response {
    let request = Request::builder()
        .uri(uri)
        .header("x-request-id", "error-test-123")
        .body(Body::empty())
        .unwrap();

    error_test_router().oneshot(request).await.unwrap()
}

async fn json_body(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();

    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn bad_request_returns_public_problem_details() {
    let response = send("/bad-request").await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST,);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    assert_eq!(response.headers()["x-request-id"], "error-test-123",);

    let body = json_body(response).await;

    assert_eq!(body["status"], 400);

    assert_eq!(body["code"], "INVALID_REQUEST",);

    assert_eq!(body["detail"], "The name field is required",);

    assert_eq!(body["request_id"], "error-test-123",);
}

#[tokio::test]
async fn internal_errors_use_generic_details() {
    let response = send("/internal-error").await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR,);

    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json",);

    let body = json_body(response).await;

    assert_eq!(body["status"], 500);

    assert_eq!(body["code"], "INTERNAL_ERROR",);

    assert_eq!(body["detail"], "An unexpected error occurred",);
}

#[tokio::test]
async fn raw_framework_error_details_are_not_exposed() {
    let response = send("/raw-error").await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR,);

    let body = json_body(response).await;

    assert_eq!(body["code"], "INTERNAL_ERROR",);

    assert_eq!(body["detail"], "An unexpected error occurred",);

    assert!(
        !body
            .to_string()
            .contains("Fictitious internal database error")
    );
}

#[tokio::test]
async fn retry_after_header_is_preserved() {
    let response = send("/retry").await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS,);

    assert_eq!(response.headers()[RETRY_AFTER], "60",);

    let body = json_body(response).await;

    assert_eq!(body["status"], 429);

    assert_eq!(body["code"], "RATE_LIMITED",);
}

#[tokio::test]
async fn obsolete_content_encoding_is_removed() {
    let response = send("/encoded-error").await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST,);

    assert!(!response.headers().contains_key(CONTENT_ENCODING));

    let body = json_body(response).await;

    assert_eq!(body["code"], "INVALID_REQUEST",);
}

#[tokio::test]
async fn head_error_does_not_contain_a_body() {
    let request = Request::builder()
        .method("HEAD")
        .uri("/unknown")
        .body(Body::empty())
        .unwrap();

    let response = error_test_router().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND,);

    let body = response.into_body().collect().await.unwrap().to_bytes();

    assert!(body.is_empty());
}
