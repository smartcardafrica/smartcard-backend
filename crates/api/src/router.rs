use axum::{Router, routing::get};

use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    context::AppContext,
    controllers::{health, hello},
    middlewares::{request_id::with_request_ids, with_http_middleware},
    openapi::ApiDoc,
};

/// Builds version-one application endpoints.
fn api_v1_router() -> Router<AppContext> {
    Router::new().route("/hello", get(hello::hello_handler))
}

/// Builds operational health endpoints.
fn health_router() -> Router<AppContext> {
    Router::new()
        .route("/health/live", get(health::live_handler))
        .route("/health/ready", get(health::ready_handler))
}

/// Builds application routes and shared HTTP middleware.
///
/// Observability and request IDs are installed by the caller.
pub fn build_base(context: &AppContext) -> Router {
    let config = context.config();

    let mut router: Router = Router::new()
        .nest("/api/v1", api_v1_router())
        .merge(health_router())
        .with_state(context.clone());

    let docs_allowed =
        config.app.environment.is_development() || config.app.environment.is_testing();

    // Do not register documentation endpoints in public environments.
    if docs_allowed && config.http.docs_enabled {
        router =
            router.merge(SwaggerUi::new("/docs").url("/api/v1/openapi.json", ApiDoc::openapi()));
    }

    with_http_middleware(router, &config.http)
}

/// Builds a standalone router without external telemetry exporters.
///
/// Used by HTTP integration tests.
pub fn build_with_context(context: &AppContext) -> Router {
    with_request_ids(build_base(context), context.config().app.environment)
}
