//! HTTP contract tests of the account endpoints without PostgreSQL.
//!
//! Pure validation happens before any database access, so these tests
//! cover the error contract. Database behavior is covered by the ignored
//! `iam_accounts` suite run by `scripts/test-database.sh`.

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header::CONTENT_TYPE},
    response::Response,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use smartcard_backend::app::build_router;
use tower::ServiceExt;

async fn post_json(uri: &str, body: Value) -> Response {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();

    build_router().oneshot(request).await.unwrap()
}

async fn problem(response: Response) -> Value {
    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");

    let body = response.into_body().collect().await.unwrap().to_bytes();

    serde_json::from_slice(&body).unwrap()
}

fn registration(email: &str, password: &str) -> Value {
    json!({
        "email": email,
        "password": password,
        "display_name": "Afi Dossou"
    })
}

#[tokio::test]
async fn register_rejects_short_passwords() {
    let response = post_json(
        "/api/v1/auth/register",
        registration("afi@example.tg", "too short"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let body = problem(response).await;

    assert_eq!(body["code"], "VALIDATION_FAILED");
    assert_eq!(
        body["detail"],
        "The password must contain at least 15 characters"
    );
}

#[tokio::test]
async fn register_rejects_common_passwords() {
    let response = post_json(
        "/api/v1/auth/register",
        registration("afi@example.tg", "passwordpassword"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problem(response).await["detail"],
        "The password is too common"
    );
}

#[tokio::test]
async fn register_rejects_invalid_emails() {
    let response = post_json(
        "/api/v1/auth/register",
        registration("not-an-email", "correct horse battery staple"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problem(response).await["detail"],
        "The email address is invalid"
    );
}

#[tokio::test]
async fn register_rejects_unknown_fields() {
    let mut body = registration("afi@example.tg", "correct horse battery staple");

    body["role"] = json!("SECURITY_ADMIN");

    let response = post_json("/api/v1/auth/register", body).await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(problem(response).await["code"], "VALIDATION_FAILED");
}

#[tokio::test]
async fn register_without_database_is_unavailable() {
    let response = post_json(
        "/api/v1/auth/register",
        registration("afi@example.tg", "correct horse battery staple"),
    )
    .await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem(response).await["code"], "SERVICE_UNAVAILABLE");
}

#[tokio::test]
async fn verify_rejects_malformed_tokens_with_a_generic_error() {
    let oversized = "A".repeat(200);

    for token in ["", "short", oversized.as_str()] {
        let response = post_json("/api/v1/auth/email/verify", json!({ "token": token })).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = problem(response).await;

        assert_eq!(body["code"], "INVALID_CHALLENGE");
        assert_eq!(body["detail"], "The link is invalid or has expired");
    }
}

#[tokio::test]
async fn resend_rejects_invalid_emails() {
    let response = post_json("/api/v1/auth/email/resend", json!({ "email": "invalid" })).await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn auth_routes_only_accept_post() {
    for uri in [
        "/api/v1/auth/register",
        "/api/v1/auth/email/verify",
        "/api/v1/auth/email/resend",
    ] {
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();

        let response = build_router().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{uri}");
    }
}

#[tokio::test]
async fn openapi_documents_auth_routes() {
    let request = Request::builder()
        .uri("/api/v1/openapi.json")
        .body(Body::empty())
        .unwrap();

    let response = build_router().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = response.into_body().collect().await.unwrap().to_bytes();
    let document: Value = serde_json::from_slice(&body).unwrap();

    for path in [
        "/api/v1/auth/register",
        "/api/v1/auth/email/verify",
        "/api/v1/auth/email/resend",
    ] {
        assert!(document["paths"][path]["post"].is_object(), "{path}");
    }
}
