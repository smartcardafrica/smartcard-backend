pub mod cors;
pub mod csrf;
pub mod request_id;
pub mod security;
pub mod timeout;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    middleware::{Next, from_fn},
};

use tower_http::limit::RequestBodyLimitLayer;

use crate::{config::http::HttpConfig, error::normalize_errors};

/// Installs shared HTTP middleware after route registration.
///
/// Request IDs and telemetry must be applied outside this stack.
pub fn with_http_middleware(router: Router, config: &HttpConfig) -> Router {
    let request_timeout = config.request_timeout;
    let docs_enabled = config.docs_enabled;

    let router = router
        // Configure the limit used by Axum body extractors.
        .layer(DefaultBodyLimit::max(config.max_body_bytes))
        // Enforce the body limit at the HTTP service boundary.
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
        // Limit the request processing time.
        .layer(from_fn(move |request: Request, next: Next| async move {
            timeout::apply(request, next, request_timeout).await
        }))
        // Normalize errors produced by handlers and inner middleware.
        .layer(from_fn(normalize_errors));

    // CORS must wrap errors so browser clients can read allowed responses.
    let router = cors::apply(router, config);

    // Security headers must also cover errors and CORS responses.
    router.layer(from_fn(move |request: Request, next: Next| async move {
        security::apply(request, next, docs_enabled).await
    }))
}
