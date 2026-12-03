use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "SmartCard API",
        version = "0.1.0",
        description = "SmartCard Africa backend HTTP API"
    ),
    paths(
        crate::controllers::auth::csrf_handler,
        crate::controllers::auth::register_handler,
        crate::controllers::auth::verify_email_handler,
        crate::controllers::auth::resend_verification_handler,
        crate::controllers::auth::login_handler,
        crate::controllers::auth::logout_handler,
        crate::controllers::auth::password_reset_request_handler,
        crate::controllers::auth::password_reset_confirm_handler,
        crate::controllers::me::me_handler,
        crate::controllers::me::sessions_handler,
        crate::controllers::me::revoke_session_handler,
        crate::controllers::me::revoke_all_sessions_handler,
        crate::controllers::me::change_password_handler,
        crate::controllers::hello::hello_handler,
        crate::controllers::health::live_handler,
        crate::controllers::health::ready_handler
    ),
    components(
        schemas(
            crate::models::message::MessageResponse,
            crate::models::message::HealthResponse,
            crate::models::auth::RegisterRequest,
            crate::models::auth::VerifyEmailRequest,
            crate::models::auth::ResendVerificationRequest,
            crate::models::auth::AcceptedResponse,
            crate::models::auth::CsrfTokenResponse,
            crate::models::auth::LoginRequest,
            crate::models::auth::LoginResponse,
            crate::models::auth::SessionUser,
            crate::models::auth::PasswordResetRequest,
            crate::models::auth::PasswordResetConfirmRequest,
            crate::models::me::MeResponse,
            crate::models::me::SessionResponse,
            crate::models::me::SessionListResponse,
            crate::models::me::RevokeAllSessionsRequest,
            crate::models::me::ChangePasswordRequest,
            crate::error::ProblemDetails
        )
    ),
    tags(
        (
            name = "auth",
            description = "Registration, email verification, sign-in and password reset. \
                           Unsafe requests require an exact Origin and an X-CSRF-Token \
                           header obtained from GET /api/v1/auth/csrf."
        ),
        (
            name = "me",
            description = "Account and sessions of the signed-in customer \
                           (cookie __Host-sc_session)"
        ),
        (
            name = "hello",
            description = "Greeting endpoints"
        ),
        (
            name = "health",
            description = "Application health endpoints"
        )
    )
)]
pub struct ApiDoc;
