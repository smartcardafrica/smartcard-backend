//! Administration routes: staff sign-in (password, then second factor),
//! enrollment, reauthentication and recovery codes.
//!
//! Every route of this module is served to `ADMIN_WEB_PUBLIC_BASE_URL`
//! only: the CSRF middleware of the administration zone checks its
//! origin, cookies and binding kinds.

use axum::{
    Json, debug_handler,
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{AppendHeaders, IntoResponse},
};

use smartcard_domain::iam::EmailAddress;
use smartcard_infrastructure::{
    crypto::SecretToken,
    iam::totp::{TOTP_DIGITS, TOTP_PERIOD_SECONDS},
};

use super::auth::{csrf_response, zone_session_cookie, zone_session_csrf_token};
use crate::{
    context::AppContext,
    cookies::{self, ADMIN_PRESESSION_COOKIE, ADMIN_SESSION_COOKIE},
    error::{
        AppError,
        iam::{IamFailure, staff_failure},
    },
    extractors::{ApiJson, CurrentStaff, Meta, session::presented_staff_session},
    middlewares::csrf::ADMIN_ZONE,
    models::{
        admin::{
            EnrollmentConfirmRequest, EnrollmentStartRequest, EnrollmentStartResponse,
            MfaChallengeResponse, MfaVerifyRequest, ReauthenticateRequest, RecoveryCodesResponse,
            StaffMeResponse,
        },
        auth::{CsrfTokenResponse, LoginRequest, LoginResponse, SessionUser},
    },
};

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/auth/csrf",
    tag = "admin-auth",
    responses(
        (
            status = 200,
            description = "CSRF token of the administration application, bound to the \
                           staff session cookie or to a staff pre-session cookie.",
            body = CsrfTokenResponse
        )
    )
)]
pub async fn csrf_handler(
    State(context): State<AppContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, IamFailure> {
    csrf_response(&context, &headers, ADMIN_ZONE)
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/auth/login",
    tag = "admin-auth",
    request_body = LoginRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /admin/auth/csrf")),
    responses(
        (
            status = 200,
            description = "Password verified. No session yet: send a second factor \
                           to /admin/auth/mfa/verify before `expires_at`.",
            body = MfaChallengeResponse
        ),
        (status = 401, description = "Invalid credentials (same response for unknown, customer and pending accounts)", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed attempts", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn login_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<LoginRequest>,
) -> Result<Json<MfaChallengeResponse>, IamFailure> {
    let email = EmailAddress::parse(&request.email).map_err(|_| AppError::invalid_credentials())?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let challenge = iam
        .staff_login(&email, &request.password, &meta)
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.staff.login",
        outcome = "mfa_required",
        "Staff password verified"
    );

    Ok(Json(MfaChallengeResponse {
        status: "MFA_REQUIRED".to_owned(),
        challenge_id: challenge.token.expose_secret().to_owned(),
        methods: vec!["TOTP".to_owned(), "RECOVERY_CODE".to_owned()],
        expires_at: challenge.expires_at,
    }))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/auth/mfa/verify",
    tag = "admin-auth",
    request_body = MfaVerifyRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /admin/auth/csrf")),
    responses(
        (
            status = 200,
            description = "Signed in. The staff session is set in the \
                           `__Host-sc_admin_session` cookie (15 min idle, 8 h max).",
            body = LoginResponse
        ),
        (status = 400, description = "Unknown, expired or already used challenge", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Wrong or already used code", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Both or none of code and recovery_code", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed codes", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn mfa_verify_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    headers: HeaderMap,
    ApiJson(request): ApiJson<MfaVerifyRequest>,
) -> Result<impl IntoResponse, IamFailure> {
    let (challenge_id, proof) = request.into_proof();

    let challenge = SecretToken::parse(&challenge_id).ok_or_else(AppError::invalid_challenge)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let signed_in = iam
        .verify_staff_mfa(
            &challenge,
            proof,
            presented_staff_session(&headers).as_ref(),
            &meta,
        )
        .await
        .map_err(staff_failure)?;

    let csrf_token = zone_session_csrf_token(&context, ADMIN_ZONE, &signed_in)?;

    tracing::info!(
        operation = "iam.staff.mfa",
        outcome = "success",
        "Staff member signed in"
    );

    let response = LoginResponse {
        status: "AUTHENTICATED".to_owned(),
        user: SessionUser {
            id: signed_in.actor.user_id().as_uuid(),
            display_name: signed_in.display_name.clone(),
        },
        csrf_token,
    };

    Ok((
        AppendHeaders([
            (SET_COOKIE, zone_session_cookie(ADMIN_ZONE, &signed_in)),
            (SET_COOKIE, cookies::clear(ADMIN_PRESESSION_COOKIE)),
        ]),
        Json(response),
    ))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/auth/logout",
    tag = "admin-auth",
    params(("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")),
    responses(
        (status = 204, description = "Staff session revoked and cookie cleared (idempotent)"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn logout_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    headers: HeaderMap,
) -> Result<impl IntoResponse, IamFailure> {
    if let Some(token) = presented_staff_session(&headers) {
        let iam = context.iam().ok_or_else(AppError::unavailable)?;

        iam.logout(&token, &meta).await.map_err(staff_failure)?;
    }

    tracing::info!(
        operation = "iam.staff.logout",
        outcome = "success",
        "Staff member signed out"
    );

    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(SET_COOKIE, cookies::clear(ADMIN_SESSION_COOKIE))]),
    ))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/auth/enrollment/start",
    tag = "admin-auth",
    request_body = EnrollmentStartRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /admin/auth/csrf")),
    responses(
        (
            status = 200,
            description = "New TOTP secret, not active until confirmed. Calling again \
                           replaces it.",
            body = EnrollmentStartResponse
        ),
        (status = 400, description = "Unknown, expired or already used link", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn enrollment_start_handler(
    State(context): State<AppContext>,
    ApiJson(request): ApiJson<EnrollmentStartRequest>,
) -> Result<Json<EnrollmentStartResponse>, IamFailure> {
    let token = SecretToken::parse(&request.token).ok_or_else(AppError::invalid_challenge)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let enrollment = iam
        .start_staff_enrollment(&token)
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.staff.enrollment",
        outcome = "started",
        "Staff enrollment started"
    );

    Ok(Json(EnrollmentStartResponse {
        secret: enrollment.secret_base32,
        otpauth_uri: enrollment.otpauth_uri,
        digits: TOTP_DIGITS,
        period_seconds: TOTP_PERIOD_SECONDS,
    }))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/auth/enrollment/confirm",
    tag = "admin-auth",
    request_body = EnrollmentConfirmRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /admin/auth/csrf")),
    responses(
        (
            status = 200,
            description = "Password set and TOTP active. The 10 recovery codes are \
                           shown once. No session: sign in normally.",
            body = RecoveryCodesResponse
        ),
        (status = 400, description = "Unknown, expired or already used link", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Wrong code", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "The password does not satisfy the policy", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed codes", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn enrollment_confirm_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<EnrollmentConfirmRequest>,
) -> Result<Json<RecoveryCodesResponse>, IamFailure> {
    let token = SecretToken::parse(&request.token).ok_or_else(AppError::invalid_challenge)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let recovery_codes = iam
        .confirm_staff_enrollment(&token, request.password, &request.code, &meta)
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.staff.enrollment",
        outcome = "completed",
        "Staff enrollment completed"
    );

    Ok(Json(RecoveryCodesResponse { recovery_codes }))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/auth/reauthenticate",
    tag = "admin-auth",
    request_body = ReauthenticateRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")),
    responses(
        (status = 204, description = "Fresh second factor recorded for 5 minutes"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Wrong code, or missing/invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed codes", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn reauthenticate_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    ApiJson(request): ApiJson<ReauthenticateRequest>,
) -> Result<StatusCode, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.reauthenticate_staff(&actor, &request.code, &meta)
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.staff.reauthenticate",
        outcome = "success",
        "Staff member reauthenticated"
    );

    Ok(StatusCode::NO_CONTENT)
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/me",
    tag = "admin-me",
    responses(
        (status = 200, description = "The authenticated staff member and roles", body = StaffMeResponse),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn me_handler(
    State(context): State<AppContext>,
    CurrentStaff(actor): CurrentStaff,
) -> Result<Json<StaffMeResponse>, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let profile = iam.staff_profile(&actor).await.map_err(staff_failure)?;

    Ok(Json(profile.into()))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/me/mfa/recovery-codes/rotate",
    tag = "admin-me",
    params(("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")),
    responses(
        (
            status = 200,
            description = "New recovery codes, shown once. Previous unused codes are revoked.",
            body = RecoveryCodesResponse
        ),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Reauthentication older than 5 minutes, or missing/invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn rotate_recovery_codes_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
) -> Result<Json<RecoveryCodesResponse>, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let recovery_codes = iam
        .rotate_recovery_codes(&actor, &meta)
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.staff.recovery_codes",
        outcome = "rotated",
        "Recovery codes rotated"
    );

    Ok(Json(RecoveryCodesResponse { recovery_codes }))
}
