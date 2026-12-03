//! HTTP contract tests of the IAM endpoints without PostgreSQL.
//!
//! CSRF, Origin and pure validation happen before any database access,
//! so these tests cover the error contract. Database behavior is covered
//! by the ignored `iam_accounts` and `iam_sessions` suites run by
//! `scripts/test-database.sh`.

use axum::{
    body::Body,
    http::{
        HeaderMap, Method, Request, StatusCode,
        header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE},
    },
    response::Response,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use smartcard_backend::app::build_router;
use tower::ServiceExt;

const WEB_ORIGIN: &str = "http://localhost:3000";

/// A browser-like client: pre-session cookie and CSRF token.
struct Browser {
    cookie: String,
    csrf_token: String,
}

impl Browser {
    async fn new() -> Self {
        let response = send(Request::builder().uri("/api/v1/auth/csrf"), Body::empty()).await;

        assert_eq!(response.status(), StatusCode::OK);

        let cookie = first_cookie(response.headers());
        let body = json_body(response).await;

        Self {
            cookie,
            csrf_token: body["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn post(&self, uri: &str, body: Value) -> Response {
        send(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, WEB_ORIGIN)
                .header(COOKIE, &self.cookie)
                .header("x-csrf-token", &self.csrf_token),
            Body::from(body.to_string()),
        )
        .await
    }
}

async fn send(builder: axum::http::request::Builder, body: Body) -> Response {
    build_router()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
}

/// Returns `name=value` of the first `Set-Cookie` header.
fn first_cookie(headers: &HeaderMap) -> String {
    headers[SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn json_body(response: Response) -> Value {
    let body = response.into_body().collect().await.unwrap().to_bytes();

    serde_json::from_slice(&body).unwrap()
}

async fn problem(response: Response) -> Value {
    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");

    json_body(response).await
}

fn registration(email: &str, password: &str) -> Value {
    json!({
        "email": email,
        "password": password,
        "display_name": "Afi Dossou"
    })
}

// ---------------------------------------------------------------------
// CSRF and Origin
// ---------------------------------------------------------------------

#[tokio::test]
async fn csrf_endpoint_sets_a_host_only_pre_session_cookie() {
    let response = send(Request::builder().uri("/api/v1/auth/csrf"), Body::empty()).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");

    let cookie = response.headers()[SET_COOKIE].to_str().unwrap().to_owned();

    assert!(cookie.starts_with("__Host-sc_presession="));

    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(cookie.contains(attribute), "{attribute}");
    }

    let body = json_body(response).await;

    assert!(body["csrf_token"].as_str().unwrap().len() >= 64);
}

#[tokio::test]
async fn csrf_endpoint_reuses_an_existing_pre_session() {
    let browser = Browser::new().await;

    let response = send(
        Request::builder()
            .uri("/api/v1/auth/csrf")
            .header(COOKIE, &browser.cookie),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(SET_COOKIE));
}

#[tokio::test]
async fn unsafe_requests_without_csrf_token_are_rejected() {
    let browser = Browser::new().await;

    let response = send(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/register")
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, WEB_ORIGIN)
            .header(COOKIE, &browser.cookie),
        Body::from(registration("afi@example.tg", "correct horse battery staple").to_string()),
    )
    .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(problem(response).await["code"], "CSRF_INVALID");
}

#[tokio::test]
async fn unsafe_requests_from_other_origins_are_rejected() {
    let browser = Browser::new().await;

    for origin in [Some("https://evil.example"), Some("null"), None] {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .header(COOKIE, &browser.cookie)
            .header("x-csrf-token", &browser.csrf_token);

        if let Some(origin) = origin {
            builder = builder.header(ORIGIN, origin);
        }

        let response = send(
            builder,
            Body::from(json!({"email": "a@example.tg", "password": "x"}).to_string()),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin:?}");
    }
}

#[tokio::test]
async fn csrf_tokens_are_bound_to_their_cookie() {
    let first = Browser::new().await;
    let second = Browser::new().await;

    let crossed = Browser {
        cookie: first.cookie,
        csrf_token: second.csrf_token,
    };

    let response = crossed
        .post(
            "/api/v1/auth/password/reset/request",
            json!({"email": "afi@example.tg"}),
        )
        .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn safe_methods_skip_csrf_checks() {
    let response = send(Request::builder().uri("/api/v1/me"), Body::empty()).await;

    // Reaches the session check, not the CSRF check.
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------
// Registration and verification (LOT-04.1 contract)
// ---------------------------------------------------------------------

#[tokio::test]
async fn register_rejects_short_passwords() {
    let response = Browser::new()
        .await
        .post(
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
    let response = Browser::new()
        .await
        .post(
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
    let response = Browser::new()
        .await
        .post(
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

    let response = Browser::new()
        .await
        .post("/api/v1/auth/register", body)
        .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(problem(response).await["code"], "VALIDATION_FAILED");
}

#[tokio::test]
async fn register_without_database_is_unavailable() {
    let response = Browser::new()
        .await
        .post(
            "/api/v1/auth/register",
            registration("afi@example.tg", "correct horse battery staple"),
        )
        .await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem(response).await["code"], "SERVICE_UNAVAILABLE");
}

#[tokio::test]
async fn verify_rejects_malformed_tokens_with_a_generic_error() {
    let browser = Browser::new().await;
    let oversized = "A".repeat(200);

    for token in ["", "short", oversized.as_str()] {
        let response = browser
            .post("/api/v1/auth/email/verify", json!({ "token": token }))
            .await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let body = problem(response).await;

        assert_eq!(body["code"], "INVALID_CHALLENGE");
        assert_eq!(body["detail"], "The link is invalid or has expired");
    }
}

#[tokio::test]
async fn resend_rejects_invalid_emails() {
    let response = Browser::new()
        .await
        .post("/api/v1/auth/email/resend", json!({ "email": "invalid" }))
        .await;

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

// ---------------------------------------------------------------------
// Sessions (LOT-04.2)
// ---------------------------------------------------------------------

#[tokio::test]
async fn login_hides_malformed_input_behind_invalid_credentials() {
    let browser = Browser::new().await;

    for body in [
        json!({"email": "not-an-email", "password": "whatever"}),
        json!({"email": "afi@example.tg", "password": ""}),
    ] {
        let response = browser.post("/api/v1/auth/login", body).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(problem(response).await["code"], "INVALID_CREDENTIALS");
    }
}

#[tokio::test]
async fn login_without_database_is_unavailable() {
    let response = Browser::new()
        .await
        .post(
            "/api/v1/auth/login",
            json!({"email": "afi@example.tg", "password": "correct horse battery staple"}),
        )
        .await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn logout_without_session_clears_the_cookie() {
    let response = Browser::new()
        .await
        .post("/api/v1/auth/logout", json!({}))
        .await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let cookie = response.headers()[SET_COOKIE].to_str().unwrap();

    assert!(cookie.starts_with("__Host-sc_session=;"));
    assert!(cookie.contains("Max-Age=0"));
}

#[tokio::test]
async fn me_requires_a_session() {
    let response = send(Request::builder().uri("/api/v1/me"), Body::empty()).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(problem(response).await["code"], "AUTH_REQUIRED");
}

#[tokio::test]
async fn malformed_session_cookies_are_expired_and_cleared() {
    let response = send(
        Request::builder()
            .uri("/api/v1/me/sessions")
            .header(COOKIE, "__Host-sc_session=not-a-token"),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(problem(response).await["code"], "SESSION_EXPIRED");
}

#[tokio::test]
async fn password_reset_confirm_rejects_malformed_tokens() {
    let response = Browser::new()
        .await
        .post(
            "/api/v1/auth/password/reset/confirm",
            json!({"token": "short", "new_password": "correct horse battery staple"}),
        )
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(problem(response).await["code"], "INVALID_CHALLENGE");
}

// ---------------------------------------------------------------------
// Routing and documentation
// ---------------------------------------------------------------------

#[tokio::test]
async fn auth_routes_only_accept_post() {
    for uri in [
        "/api/v1/auth/register",
        "/api/v1/auth/email/verify",
        "/api/v1/auth/email/resend",
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/password/reset/request",
        "/api/v1/auth/password/reset/confirm",
    ] {
        let response = send(
            Request::builder().method(Method::GET).uri(uri),
            Body::empty(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{uri}");
    }
}

#[tokio::test]
async fn openapi_documents_iam_routes() {
    let response = send(
        Request::builder().uri("/api/v1/openapi.json"),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);

    let document = json_body(response).await;

    for (path, method) in [
        ("/api/v1/auth/csrf", "get"),
        ("/api/v1/auth/register", "post"),
        ("/api/v1/auth/email/verify", "post"),
        ("/api/v1/auth/email/resend", "post"),
        ("/api/v1/auth/login", "post"),
        ("/api/v1/auth/logout", "post"),
        ("/api/v1/auth/password/reset/request", "post"),
        ("/api/v1/auth/password/reset/confirm", "post"),
        ("/api/v1/me", "get"),
        ("/api/v1/me/sessions", "get"),
        ("/api/v1/me/sessions/{id}", "delete"),
        ("/api/v1/me/sessions/revoke-all", "post"),
        ("/api/v1/me/password/change", "post"),
    ] {
        assert!(
            document["paths"][path][method].is_object(),
            "{method} {path}"
        );
    }
}
