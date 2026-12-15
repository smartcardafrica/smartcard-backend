use axum::{
    Router,
    middleware::from_fn_with_state,
    routing::{delete, get, post},
};

use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    context::AppContext,
    controllers::{admin, admin_batches, admin_roles, auth, health, hello, me, public_cards},
    middlewares::{csrf, request_id::with_request_ids, with_http_middleware},
    openapi::ApiDoc,
};

/// Builds version-one application endpoints.
fn api_v1_router(context: &AppContext) -> Router<AppContext> {
    Router::new()
        .route("/hello", get(hello::hello_handler))
        .merge(public_router())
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
/// cookies and CSRF binding kinds. Administration modules must be
/// merged here.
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
        .merge(admin_iam_router())
        .merge(admin_cards_router())
        .route_layer(from_fn_with_state(context.clone(), csrf::protect_admin))
}

/// Builds the role management endpoints (LOT-04.3b).
fn admin_iam_router() -> Router<AppContext> {
    Router::new()
        .route("/admin/roles", get(admin_roles::roles_handler))
        .route("/admin/staff", get(admin_roles::staff_handler))
        .route(
            "/admin/users/{id}/roles",
            get(admin_roles::user_roles_handler).post(admin_roles::assign_role_handler),
        )
        .route(
            "/admin/users/{id}/roles/{key}/revoke",
            post(admin_roles::revoke_role_handler),
        )
        .route(
            "/admin/users/{id}/sessions/revoke-all",
            post(admin_roles::revoke_sessions_handler),
        )
}

/// Builds the card batch endpoints (LOT-05.0).
fn admin_cards_router() -> Router<AppContext> {
    Router::new()
        .route(
            "/admin/batches",
            get(admin_batches::batches_handler).post(admin_batches::create_batch_handler),
        )
        .route("/admin/batches/{id}", get(admin_batches::batch_handler))
        .route(
            "/admin/batches/{id}/cards",
            get(admin_batches::batch_cards_handler).post(admin_batches::issue_cards_handler),
        )
        .route(
            "/admin/batches/{id}/supplier-file",
            post(admin_batches::supplier_file_handler),
        )
        .route(
            "/admin/batches/{id}/mark-ordered",
            post(admin_batches::mark_ordered_handler),
        )
        .route(
            "/admin/batches/{id}/cancel",
            post(admin_batches::cancel_batch_handler),
        )
}

/// Builds anonymous read-only endpoints (no cookie, no CSRF).
fn public_router() -> Router<AppContext> {
    Router::new().route(
        "/public/cards/{token}",
        get(public_cards::public_card_handler),
    )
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
