use axum::{
    Router,
    middleware::from_fn_with_state,
    routing::{delete, get, post},
};

use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    context::AppContext,
    controllers::{admin, auth, health, hello, me},
    middlewares::{csrf, request_id::with_request_ids, with_http_middleware},
    openapi::ApiDoc,
};

/// Builds version-one application endpoints.
fn api_v1_router(context: &AppContext) -> Router<AppContext> {
    Router::new()
        .route("/hello", get(hello::hello_handler))
        .merge(browser_router(context))
        .merge(admin_browser_router(context))
}

/// Builds the endpoints used by browsers with cookies.
///
/// Every unsafe request of this group goes through the CSRF and `Origin`
/// checks. New cookie-authenticated modules must be merged here.
fn browser_router(context: &AppContext) -> Router<AppContext> {
    Router::new()
        .merge(auth_router())
        .merge(me_router())
        .route_layer(from_fn_with_state(context.clone(), csrf::protect))
}

/// Builds the endpoints of the administration application.
///
/// Same protection as `browser_router`, with the administration origin,
/// cookies and CSRF binding kinds. Administration modules (LOT-04.3b
/// and later) must be merged here.
fn admin_browser_router(context: &AppContext) -> Router<AppContext> {
    Router::new()
        .route("/admin/auth/csrf", get(admin::csrf_handler))
        .route("/admin/auth/login", post(admin::login_handler))
        .route("/admin/auth/mfa/verify", post(admin::mfa_verify_handler))
        .route("/admin/auth/logout", post(admin::logout_handler))
        .route(
            "/admin/auth/enrollment/start",
            post(admin::enrollment_start_handler),
        )
        .route(
            "/admin/auth/enrollment/confirm",
            post(admin::enrollment_confirm_handler),
        )
        .route(
            "/admin/auth/reauthenticate",
            post(admin::reauthenticate_handler),
        )
        .route("/admin/me", get(admin::me_handler))
        .route(
            "/admin/me/mfa/recovery-codes/rotate",
            post(admin::rotate_recovery_codes_handler),
        )
        .route_layer(from_fn_with_state(context.clone(), csrf::protect_admin))
}

/// Builds public authentication endpoints.
fn auth_router() -> Router<AppContext> {
    Router::new()
        .route("/auth/csrf", get(auth::csrf_handler))
        .route("/auth/register", post(auth::register_handler))
        .route("/auth/email/verify", post(auth::verify_email_handler))
        .route(
            "/auth/email/resend",
            post(auth::resend_verification_handler),
        )
        .route("/auth/login", post(auth::login_handler))
        .route("/auth/logout", post(auth::logout_handler))
        .route(
            "/auth/password/reset/request",
            post(auth::password_reset_request_handler),
        )
        .route(
            "/auth/password/reset/confirm",
            post(auth::password_reset_confirm_handler),
        )
}

/// Builds endpoints of the authenticated customer.
fn me_router() -> Router<AppContext> {
    Router::new()
        .route("/me", get(me::me_handler))
        .route("/me/sessions", get(me::sessions_handler))
        .route("/me/sessions/{id}", delete(me::revoke_session_handler))
        .route(
            "/me/sessions/revoke-all",
            post(me::revoke_all_sessions_handler),
        )
        .route("/me/password/change", post(me::change_password_handler))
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
        .nest("/api/v1", api_v1_router(context))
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
