//! HTTP contract tests of the administration routes without PostgreSQL.
//!
//! The administration zone has its own origin, cookies and CSRF
//! bindings. These tests check that the two zones never accept each
//! other's pages, tokens or cookies. Database behavior is covered by
//! the ignored `iam_staff` suite run by `scripts/test-database.sh`.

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
const ADMIN_ORIGIN: &str = "http://localhost:3001";

/// A browser page of one zone: pre-session cookie and CSRF token.
struct Page {
    origin: &'static str,
    cookie: String,
    csrf_token: String,
}

impl Page {
    async fn open(csrf_uri: &str, origin: &'static str) -> Self {
        let response = send(Request::builder().uri(csrf_uri), Body::empty()).await;

        assert_eq!(response.status(), StatusCode::OK);

        let cookie = first_cookie(response.headers());
        let body = json_body(response).await;

        Self {
            origin,
            cookie,
            csrf_token: body["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn admin() -> Self {
        Self::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await
    }

    async fn customer() -> Self {
        Self::open("/api/v1/auth/csrf", WEB_ORIGIN).await
    }

    async fn post(&self, uri: &str, body: Value) -> Response {
        send(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, self.origin)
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

async fn problem_code(response: Response) -> Value {
    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");

    json_body(response).await["code"].clone()
}

fn credentials() -> Value {
    json!({"email": "staff@example.test", "password": "correct horse battery staple"})
}

#[tokio::test]
async fn admin_csrf_uses_a_dedicated_pre_session_cookie() {
    let response = send(
        Request::builder().uri("/api/v1/admin/auth/csrf"),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);

    let cookie = response.headers()[SET_COOKIE].to_str().unwrap().to_owned();

    assert!(cookie.starts_with("__Host-sc_admin_presession="));

    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(cookie.contains(attribute), "{attribute}");
    }
}

#[tokio::test]
async fn admin_routes_accept_only_the_admin_origin() {
    let page = Page::admin().await;

    let accepted = page.post("/api/v1/admin/auth/login", credentials()).await;

    // Past CSRF: no database in this test.
    assert_eq!(accepted.status(), StatusCode::SERVICE_UNAVAILABLE);

    let foreign = Page {
        origin: WEB_ORIGIN,
        ..Page::admin().await
    };

    let rejected = foreign
        .post("/api/v1/admin/auth/login", credentials())
        .await;

    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(problem_code(rejected).await, "CSRF_INVALID");
}

#[tokio::test]
async fn customer_pages_are_rejected_by_admin_routes() {
    let customer = Page::customer().await;

    // Customer cookie and token, even with the admin origin.
    let forged = Page {
        origin: ADMIN_ORIGIN,
        ..customer
    };

    let response = forged.post("/api/v1/admin/auth/login", credentials()).await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_pages_are_rejected_by_customer_routes() {
    let admin = Page::admin().await;

    let forged = Page {
        origin: WEB_ORIGIN,
        ..admin
    };

    let response = forged.post("/api/v1/auth/login", credentials()).await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_me_requires_a_staff_session() {
    let response = send(Request::builder().uri("/api/v1/admin/me"), Body::empty()).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(problem_code(response).await, "AUTH_REQUIRED");

    // A customer session cookie is not a staff session.
    let response = send(
        Request::builder().uri("/api/v1/admin/me").header(
            COOKIE,
            "__Host-sc_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(problem_code(response).await, "AUTH_REQUIRED");
}

#[tokio::test]
async fn malformed_staff_cookies_clear_the_staff_cookie() {
    let response = send(
        Request::builder()
            .uri("/api/v1/admin/me")
            .header(COOKIE, "__Host-sc_admin_session=not-a-token"),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let cookie = response.headers()[SET_COOKIE].to_str().unwrap().to_owned();

    assert!(cookie.starts_with("__Host-sc_admin_session=;"));
    assert!(cookie.contains("Max-Age=0"));
    assert_eq!(problem_code(response).await, "SESSION_EXPIRED");
}

#[tokio::test]
async fn mfa_verification_requires_exactly_one_proof() {
    let page = Page::admin().await;

    for body in [
        json!({"challenge_id": "x"}),
        json!({"challenge_id": "x", "code": "123456", "recovery_code": "abcd"}),
    ] {
        let response = page.post("/api/v1/admin/auth/mfa/verify", body).await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    let response = page
        .post(
            "/api/v1/admin/auth/mfa/verify",
            json!({"challenge_id": "short", "code": "123456"}),
        )
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(problem_code(response).await, "INVALID_CHALLENGE");
}

#[tokio::test]
async fn enrollment_rejects_malformed_links() {
    let page = Page::admin().await;

    let response = page
        .post(
            "/api/v1/admin/auth/enrollment/start",
            json!({"token": "short"}),
        )
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(problem_code(response).await, "INVALID_CHALLENGE");

    let response = page
        .post(
            "/api/v1/admin/auth/enrollment/confirm",
            json!({"token": "short", "password": "correct horse battery staple", "code": "123456"}),
        )
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_logout_is_idempotent() {
    let response = Page::admin()
        .await
        .post("/api/v1/admin/auth/logout", json!({}))
        .await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        response.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .starts_with("__Host-sc_admin_session=;")
    );
}

#[tokio::test]
async fn admin_routes_only_accept_their_methods() {
    for uri in [
        "/api/v1/admin/auth/login",
        "/api/v1/admin/auth/mfa/verify",
        "/api/v1/admin/auth/logout",
        "/api/v1/admin/auth/enrollment/start",
        "/api/v1/admin/auth/enrollment/confirm",
        "/api/v1/admin/auth/reauthenticate",
        "/api/v1/admin/me/mfa/recovery-codes/rotate",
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
async fn openapi_documents_admin_routes() {
    let response = send(
        Request::builder().uri("/api/v1/openapi.json"),
        Body::empty(),
    )
    .await;

    let document = json_body(response).await;

    for (path, method) in [
        ("/api/v1/admin/auth/csrf", "get"),
        ("/api/v1/admin/auth/login", "post"),
        ("/api/v1/admin/auth/mfa/verify", "post"),
        ("/api/v1/admin/auth/logout", "post"),
        ("/api/v1/admin/auth/enrollment/start", "post"),
        ("/api/v1/admin/auth/enrollment/confirm", "post"),
        ("/api/v1/admin/auth/reauthenticate", "post"),
        ("/api/v1/admin/me", "get"),
        ("/api/v1/admin/me/mfa/recovery-codes/rotate", "post"),
    ] {
        assert!(
            document["paths"][path][method].is_object(),
            "{method} {path}"
        );
    }
}
