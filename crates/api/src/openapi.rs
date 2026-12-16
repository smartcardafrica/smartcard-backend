use utoipa::{
    Modify, OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, SecurityScheme},
};

/// Name of the security scheme describing the `X-CSRF-Token` header.
pub const CSRF_SECURITY_SCHEME: &str = "csrf_token";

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
        crate::controllers::admin::csrf_handler,
        crate::controllers::admin::login_handler,
        crate::controllers::admin::mfa_verify_handler,
        crate::controllers::admin::logout_handler,
        crate::controllers::admin::enrollment_start_handler,
        crate::controllers::admin::enrollment_confirm_handler,
        crate::controllers::admin::reauthenticate_handler,
        crate::controllers::admin::me_handler,
        crate::controllers::admin::rotate_recovery_codes_handler,
        crate::controllers::admin_roles::roles_handler,
        crate::controllers::admin_roles::staff_handler,
        crate::controllers::admin_roles::user_roles_handler,
        crate::controllers::admin_roles::assign_role_handler,
        crate::controllers::admin_roles::revoke_role_handler,
        crate::controllers::admin_roles::revoke_sessions_handler,
        crate::controllers::admin_batches::create_batch_handler,
        crate::controllers::admin_batches::batches_handler,
        crate::controllers::admin_batches::batch_handler,
        crate::controllers::admin_batches::issue_cards_handler,
        crate::controllers::admin_batches::batch_cards_handler,
        crate::controllers::admin_batches::supplier_file_handler,
        crate::controllers::admin_batches::mark_ordered_handler,
        crate::controllers::admin_batches::cancel_batch_handler,
        crate::controllers::public_cards::public_card_handler,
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
            crate::models::admin::MfaChallengeResponse,
            crate::models::admin::MfaVerifyRequest,
            crate::models::admin::EnrollmentStartRequest,
            crate::models::admin::EnrollmentStartResponse,
            crate::models::admin::EnrollmentConfirmRequest,
            crate::models::admin::RecoveryCodesResponse,
            crate::models::admin::ReauthenticateRequest,
            crate::models::admin::StaffMeResponse,
            crate::models::admin_roles::RoleResponse,
            crate::models::admin_roles::RoleCatalogResponse,
            crate::models::admin_roles::StaffMemberResponse,
            crate::models::admin_roles::StaffListResponse,
            crate::models::admin_roles::RoleAssignmentResponse,
            crate::models::admin_roles::StaffRolesResponse,
            crate::models::admin_roles::AssignRoleRequest,
            crate::models::admin_roles::ReasonRequest,
            crate::models::admin_roles::StaffSessionsRevokedResponse,
            crate::models::admin_batches::CreateBatchRequest,
            crate::models::admin_batches::IssueCardsRequest,
            crate::models::admin_batches::BatchResponse,
            crate::models::admin_batches::BatchListResponse,
            crate::models::admin_batches::CardResponse,
            crate::models::admin_batches::CardListResponse,
            crate::models::admin_batches::PublicCardResponse,
            crate::error::ProblemDetails
        )
    ),
    modifiers(&CsrfSecurityAddon),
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
            name = "admin-auth",
            description = "Staff sign-in (password then TOTP or recovery code), enrollment \
                           and reauthentication. Origin ADMIN_WEB_PUBLIC_BASE_URL and \
                           X-CSRF-Token from GET /api/v1/admin/auth/csrf."
        ),
        (
            name = "admin-me",
            description = "Account of the signed-in staff member (cookie __Host-sc_admin_session)"
        ),
        (
            name = "admin-iam",
            description = "Staff roles and sessions. Permissions are read from the role \
                           catalog at every request. Commands require a second factor \
                           proven within 5 minutes, a reason and an Idempotency-Key."
        ),
        (
            name = "admin-cards",
            description = "Supplier batches of cards: creation, issuance of cards (public \
                           tokens and NFC write passwords), supplier file, ordering and \
                           cancellation. The supplier file and cancellation require a \
                           second factor proven within 5 minutes and a reason."
        ),
        (
            name = "public-cards",
            description = "Anonymous resolution of a card from its public token, never cached"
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

/// Declares the `X-CSRF-Token` header as an API key security scheme.
///
/// Unsafe operations reference it in `security` instead of listing the
/// header as a parameter, so generated clients can inject the token once
/// (for example in a request interceptor) rather than on every call.
/// Validation is unchanged: see `middlewares::csrf`.
struct CsrfSecurityAddon;

impl Modify for CsrfSecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);

        components.add_security_scheme(
            CSRF_SECURITY_SCHEME,
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-CSRF-Token",
                "CSRF token required on unsafe requests (POST, PUT, PATCH, DELETE), \
                 together with an exact Origin. Customer application: GET \
                 /api/v1/auth/csrf. Administration application: GET \
                 /api/v1/admin/auth/csrf. After sign-in, use the token returned by \
                 the login or MFA response, which is bound to the new session.",
            ))),
        );
    }
}
