//! HTTP contract tests of the card batch routes and of the public card
//! route, without PostgreSQL.
//!
//! Without a database no staff session can exist: these tests check the
//! zone protection, the authentication requirement, the methods, the
//! public token format and the OpenAPI document. Permissions, issuance,
//! the supplier file and cancellation are covered by the ignored
//! `card_batches` suite.

use axum::{
    body::Body,
    http::{
        Method, Request, StatusCode,
        header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE},
    },
    response::Response,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use smartcard_backend::app::build_router;
use tower::ServiceExt;

const WEB_ORIGIN: &str = "http://localhost:3000";
const ADMIN_ORIGIN: &str = "http://localhost:3001";
const BATCH_ID: &str = "0193a1b2-0000-7000-8000-00000000b001";
const IDEMPOTENCY_KEY: &str = "4a1b7c2e-9d3f-4e5a-8b6c-1d2e3f4a5b6c";
const VALID_TOKEN: &str = "abcdefghijklmnopqrstuvwxyz";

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
        "/api/v1/admin/batches".to_owned(),
        format!("/api/v1/admin/batches/{BATCH_ID}"),
        format!("/api/v1/admin/batches/{BATCH_ID}/cards"),
    ]
}

fn commands() -> [(String, Value); 5] {
    let reason = json!({"reason": "Lot pilote annulé par le fournisseur"});

    [
        (
            "/api/v1/admin/batches".to_owned(),
            json!({"supplier_name": "Fournisseur NFC", "quantity": 50}),
        ),
        (
            format!("/api/v1/admin/batches/{BATCH_ID}/cards"),
            json!({"quantity": 50}),
        ),
        (
            format!("/api/v1/admin/batches/{BATCH_ID}/supplier-file"),
            reason.clone(),
        ),
        (
            format!("/api/v1/admin/batches/{BATCH_ID}/mark-ordered"),
            json!({}),
        ),
        (format!("/api/v1/admin/batches/{BATCH_ID}/cancel"), reason),
    ]
}

#[tokio::test]
async fn batch_reads_require_a_staff_session() {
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
async fn batch_commands_require_a_staff_session() {
    let page = Page::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await;

    for (uri, body) in commands() {
        let response = page.post(&uri, body).await;

        // Past CSRF: the staff session is checked before anything else.
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(problem_code(response).await, "AUTH_REQUIRED");
    }
}

#[tokio::test]
async fn batch_commands_belong_to_the_admin_zone() {
    let customer = Page::open("/api/v1/auth/csrf", WEB_ORIGIN).await;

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
    }
}

#[tokio::test]
async fn batch_routes_only_accept_their_methods() {
    let page = Page::open("/api/v1/admin/auth/csrf", ADMIN_ORIGIN).await;

    let mut cases = vec![
        (Method::DELETE, "/api/v1/admin/batches".to_owned()),
        (Method::PUT, format!("/api/v1/admin/batches/{BATCH_ID}")),
        (Method::DELETE, format!("/api/v1/admin/batches/{BATCH_ID}")),
        (Method::POST, format!("/api/v1/admin/batches/{BATCH_ID}")),
        (
            Method::DELETE,
            format!("/api/v1/admin/batches/{BATCH_ID}/cards"),
        ),
    ];

    // The supplier file carries secrets: never a GET (no caching, no
    // link to share, CSRF-protected reason).
    for action in ["supplier-file", "mark-ordered", "cancel"] {
        cases.push((
            Method::GET,
            format!("/api/v1/admin/batches/{BATCH_ID}/{action}"),
        ));
    }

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
}

#[tokio::test]
async fn public_cards_reject_malformed_tokens() {
    for token in [
        "abc",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxy1",
        "abcdefghijklmnopqrstuvwxyz2",
        "abcdefghijklmnopqrstuvwxy%20",
    ] {
        let response = send(
            Request::builder().uri(format!("/api/v1/public/cards/{token}")),
            Body::empty(),
        )
        .await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{token}");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(problem_code(response).await, "NOT_FOUND");
    }
}

#[tokio::test]
async fn public_cards_need_no_session_nor_csrf() {
    // A well-formed token reaches the card service: without PostgreSQL
    // the API answers 503, never 401 or 403.
    let response = send(
        Request::builder().uri(format!("/api/v1/public/cards/{VALID_TOKEN}")),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Read-only route.
    let response = send(
        Request::builder()
            .method(Method::POST)
            .uri(format!("/api/v1/public/cards/{VALID_TOKEN}")),
        Body::empty(),
    )
    .await;

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn openapi_documents_card_routes() {
    let response = send(
        Request::builder().uri("/api/v1/openapi.json"),
        Body::empty(),
    )
    .await;

    let document = json_body(response).await;

    for (path, method) in [
        ("/api/v1/admin/batches", "get"),
        ("/api/v1/admin/batches", "post"),
        ("/api/v1/admin/batches/{id}", "get"),
        ("/api/v1/admin/batches/{id}/cards", "get"),
        ("/api/v1/admin/batches/{id}/cards", "post"),
        ("/api/v1/admin/batches/{id}/supplier-file", "post"),
        ("/api/v1/admin/batches/{id}/mark-ordered", "post"),
        ("/api/v1/admin/batches/{id}/cancel", "post"),
    ] {
        let operation = &document["paths"][path][method];

        assert!(operation.is_object(), "{method} {path}");
        assert_eq!(operation["tags"], json!(["admin-cards"]), "{method} {path}");
    }

    let public = &document["paths"]["/api/v1/public/cards/{token}"]["get"];

    assert_eq!(public["tags"], json!(["public-cards"]));

    let create = &document["paths"]["/api/v1/admin/batches"]["post"];

    assert!(
        create["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|parameter| parameter["name"] == "Idempotency-Key")
    );
}
