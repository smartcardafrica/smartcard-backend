//! HTTP contract tests of the role management routes without PostgreSQL.
//!
//! Without a database no staff session can exist: these tests check the
//! zone protection, the authentication requirement, the methods and the
//! OpenAPI document. Permissions, idempotency and the last security
//! administrator are covered by the ignored `iam_roles` suite.

use axum::{
    body::Body,
    http::{
        Method, Request, StatusCode,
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
const STAFF_ID: &str = "0193a1b2-0000-7000-8000-000000000001";
const IDEMPOTENCY_KEY: &str = "4a1b7c2e-9d3f-4e5a-8b6c-1d2e3f4a5b6c";

/// Pre-session cookie and CSRF token of one zone.
struct Page {
    origin: &'static str,
    cookie: String,
    csrf_token: String,
}

impl Page {
    async fn open(csrf_uri: &str, origin: &'static str) -> Self {
        let response = send(Request::builder().uri(csrf_uri), Body::empty()).await;

        let cookie = response.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let body = json_body(response).await;

        Self {
            origin,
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
                .header(ORIGIN, self.origin)
                .header(COOKIE, &self.cookie)
                .header("x-csrf-token", &self.csrf_token)
                .header("idempotency-key", IDEMPOTENCY_KEY),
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

async fn json_body(response: Response) -> Value {
    let body = response.into_body().collect().await.unwrap().to_bytes();

    serde_json::from_slice(&body).unwrap()
}

async fn problem_code(response: Response) -> Value {
    assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");

    json_body(response).await["code"].clone()
}

fn reads() -> [String; 3] {
    [
        "/api/v1/admin/roles".to_owned(),
        "/api/v1/admin/staff".to_owned(),
        format!("/api/v1/admin/users/{STAFF_ID}/roles"),
    ]
}

fn commands() -> [(String, Value); 3] {
    let reason = "Réorganisation de l'équipe support";

    [
        (
            format!("/api/v1/admin/users/{STAFF_ID}/roles"),
            json!({"role_key": "SUPPORT", "reason": reason}),
        ),
        (
            format!("/api/v1/admin/users/{STAFF_ID}/roles/SUPPORT/revoke"),
            json!({"reason": reason}),
        ),
        (
            format!("/api/v1/admin/users/{STAFF_ID}/sessions/revoke-all"),
            json!({"reason": reason}),
        ),
    ]
}

#[tokio::test]
async fn role_reads_require_a_staff_session() {
    for uri in reads() {
        let response = send(Request::builder().uri(&uri), Body::empty()).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(problem_code(response).await, "AUTH_REQUIRED");

        // A customer session is not a staff session.
        let response = send(
            Request::builder().uri(&uri).header(
                COOKIE,
                "__Host-sc_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            Body::empty(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
}

#[tokio::test]
async fn role_commands_require_a_staff_session() {
    let page = Page::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await;

    for (uri, body) in commands() {
        let response = page.post(&uri, body).await;

        // Past CSRF: the staff session is checked before anything else.
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(problem_code(response).await, "AUTH_REQUIRED");
    }
}

#[tokio::test]
async fn role_commands_belong_to_the_admin_zone() {
    let customer = Page::open("/api/v1/auth/csrf", WEB_ORIGIN).await;
    let admin = Page::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await;

    let foreign_origin = Page {
        origin: WEB_ORIGIN,
        ..Page::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await
    };

    let customer_page = Page {
        origin: ADMIN_ORIGIN,
        ..customer
    };

    for (uri, body) in commands() {
        for page in [&foreign_origin, &customer_page] {
            let response = page.post(&uri, body.clone()).await;

            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(problem_code(response).await, "CSRF_INVALID");
        }

        // Without any CSRF token.
        let response = send(
            Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, ADMIN_ORIGIN)
                .header(COOKIE, &admin.cookie),
            Body::from(body.to_string()),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn malformed_staff_cookies_are_cleared() {
    let response = send(
        Request::builder()
            .uri("/api/v1/admin/roles")
            .header(COOKIE, "__Host-sc_admin_session=not-a-token"),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .starts_with("__Host-sc_admin_session=;")
    );
}

#[tokio::test]
async fn role_routes_only_accept_their_methods() {
    // Valid admin CSRF headers: the method check is reached.
    let page = Page::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await;

    let mut cases = Vec::new();

    for uri in reads() {
        cases.push((Method::DELETE, uri.clone()));
        cases.push((Method::PUT, uri));
    }

    for (index, (uri, _)) in commands().into_iter().enumerate() {
        // GET /admin/users/{id}/roles is the read route of the first one.
        if index > 0 {
            cases.push((Method::GET, uri.clone()));
        }

        cases.push((Method::DELETE, uri));
    }

    // Removal is an explicit action carrying a reason: no DELETE route.
    let removal = format!("/api/v1/admin/users/{STAFF_ID}/roles/SUPPORT");

    for (method, uri) in cases {
        let response = send(
            Request::builder()
                .method(method.clone())
                .uri(&uri)
                .header(ORIGIN, ADMIN_ORIGIN)
                .header(COOKIE, &page.cookie)
                .header("x-csrf-token", &page.csrf_token),
            Body::empty(),
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {uri}"
        );
    }

    let response = send(
        Request::builder()
            .method(Method::DELETE)
            .uri(&removal)
            .header(ORIGIN, ADMIN_ORIGIN)
            .header(COOKIE, &page.cookie)
            .header("x-csrf-token", &page.csrf_token),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn openapi_documents_role_routes() {
    let response = send(
        Request::builder().uri("/api/v1/openapi.json"),
        Body::empty(),
    )
    .await;

    let document = json_body(response).await;

    for (path, method) in [
        ("/api/v1/admin/roles", "get"),
        ("/api/v1/admin/staff", "get"),
        ("/api/v1/admin/users/{id}/roles", "get"),
        ("/api/v1/admin/users/{id}/roles", "post"),
        ("/api/v1/admin/users/{id}/roles/{key}/revoke", "post"),
        ("/api/v1/admin/users/{id}/sessions/revoke-all", "post"),
    ] {
        let operation = &document["paths"][path][method];

        assert!(operation.is_object(), "{method} {path}");
        assert_eq!(operation["tags"], json!(["admin-iam"]), "{method} {path}");
    }

    let assign = &document["paths"]["/api/v1/admin/users/{id}/roles"]["post"];

    assert!(
        assign["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|parameter| parameter["name"] == "Idempotency-Key")
    );
}
