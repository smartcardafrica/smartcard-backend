use std::time::Duration;

use axum::{
    Router,
    http::{HeaderName, Method, header},
};

use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::config::http::HttpConfig;

/// Installs an explicit cross-origin access policy.
///
/// An empty origin list keeps cross-origin access disabled.
pub fn apply(router: Router, config: &HttpConfig) -> Router {
    if config.cors_allowed_origins.is_empty() {
        return router;
    }

    let layer = CorsLayer::new()
        .allow_origin(AllowOrigin::list(config.cors_allowed_origins.clone()))
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::IF_MATCH,
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-csrf-token"),
            HeaderName::from_static("idempotency-key"),
        ])
        .expose_headers([
            header::ETAG,
            header::LOCATION,
            header::RETRY_AFTER,
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("idempotent-replayed"),
        ])
        .allow_credentials(false)
        .max_age(Duration::from_secs(600));

    router.layer(layer)
}
