use axum::{
    Json, debug_handler,
    extract::State,
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    response::{AppendHeaders, IntoResponse},
};

use smartcard_domain::iam::{DisplayName, EmailAddress, Password};
use smartcard_infrastructure::{
    crypto::SecretToken,
    iam::{RegisterUser, SignedIn},
};

use crate::{
    context::AppContext,
    cookies::{self, PRESESSION_COOKIE, PRESESSION_MAX_AGE, SESSION_COOKIE},
    error::{
        AppError,
        iam::{IamFailure, password_error},
    },
    extractors::{ApiJson, Meta, session::presented_session},
    middlewares::csrf::{CUSTOMER_ZONE, Zone},
    models::auth::{
        AcceptedResponse, CsrfTokenResponse, LoginRequest, LoginResponse,
        PasswordResetConfirmRequest, PasswordResetRequest, RegisterRequest,
        ResendVerificationRequest, SessionUser, VerifyEmailRequest,
    },
};

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/auth/csrf",
    tag = "auth",
    responses(
        (
            status = 200,
            description = "CSRF token for the `X-CSRF-Token` header. Bound to the \
                           session cookie, or to a new pre-session cookie when \
                           the browser has no session.",
            body = CsrfTokenResponse
        )
    )
)]
pub async fn csrf_handler(
    State(context): State<AppContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, IamFailure> {
    csrf_response(&context, &headers, CUSTOMER_ZONE)
}

/// Issues a CSRF token bound to the session cookie of a zone, or to its
/// pre-session cookie (created when missing).
pub(super) fn csrf_response(
    context: &AppContext,
    headers: &HeaderMap,
    zone: Zone,
) -> Result<impl IntoResponse + use<>, IamFailure> {
    let key = &context.config().crypto.csrf_key;
    let read = |name| cookies::read(headers, name).and_then(SecretToken::parse);

    let (kind, binding, new_cookie) = match read(zone.session_cookie) {
        Some(session) => (zone.session_binding, session.digest(), None),

        // Reuse a well-formed pre-session so several tabs share one binding.
        None => match read(zone.presession_cookie) {
            Some(presession) => (zone.presession_binding, presession.digest(), None),

            None => {
                let presession = SecretToken::generate().map_err(|_| AppError::internal())?;

                let cookie = cookies::set(
                    zone.presession_cookie,
                    presession.expose_secret(),
                    PRESESSION_MAX_AGE,
                );

                (zone.presession_binding, presession.digest(), Some(cookie))
            }
        },
    };

    let csrf_token = key
        .issue(kind, &binding)
        .map_err(|_| AppError::internal())?;

    let set_cookies: Vec<_> = new_cookie
        .into_iter()
        .map(|value| (SET_COOKIE, value))
        .collect();

    Ok((
        AppendHeaders(set_cookies),
        Json(CsrfTokenResponse { csrf_token }),
    ))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /auth/csrf")),
    responses(
        (
            status = 202,
            description = "Generic acknowledgement. The response is identical \
                           whether or not the address already has an account.",
            body = AcceptedResponse
        ),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid email, display name or password", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many registrations for this address", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn register_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<RegisterRequest>,
) -> Result<(StatusCode, Json<AcceptedResponse>), IamFailure> {
    let RegisterRequest {
        email,
        password,
        display_name,
    } = request;

    // Pure validation first: it does not depend on stored accounts.
    let email = parse_email(&email)?;

    let display_name = DisplayName::parse(&display_name)
        .map_err(|_| AppError::validation("The display name is invalid"))?;

    let password = Password::new(password, &email).map_err(password_error)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.register(
        RegisterUser {
            email,
            password,
            display_name,
        },
        &meta.request_id,
    )
    .await?;

    tracing::info!(
        operation = "iam.register",
        outcome = "accepted",
        "Registration request processed"
    );

    Ok(accepted())
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/email/verify",
    tag = "auth",
    request_body = VerifyEmailRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /auth/csrf")),
    responses(
        (status = 204, description = "Email verified and account activated"),
        (status = 400, description = "Unknown, expired, revoked or already used link", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn verify_email_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<VerifyEmailRequest>,
) -> Result<StatusCode, IamFailure> {
    let token = SecretToken::parse(&request.token).ok_or_else(AppError::invalid_challenge)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.verify_email(&token, &meta.request_id).await?;

    tracing::info!(
        operation = "iam.email.verify",
        outcome = "success",
        "Email address verified"
    );

    Ok(StatusCode::NO_CONTENT)
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/email/resend",
    tag = "auth",
    request_body = ResendVerificationRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /auth/csrf")),
    responses(
        (status = 202, description = "Generic acknowledgement. A link is sent only to pending accounts.", body = AcceptedResponse),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid email address", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many requests for this address", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn resend_verification_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<ResendVerificationRequest>,
) -> Result<(StatusCode, Json<AcceptedResponse>), IamFailure> {
    let email = parse_email(&request.email)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.resend_verification(&email, &meta.request_id).await?;

    tracing::info!(
        operation = "iam.email.resend",
        outcome = "accepted",
        "Verification resend request processed"
    );

    Ok(accepted())
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /auth/csrf")),
    responses(
        (
            status = 200,
            description = "Signed in. The session secret is set in the \
                           `__Host-sc_session` cookie; the response carries a \
                           CSRF token bound to the new session.",
            body = LoginResponse
        ),
        (status = 401, description = "Invalid credentials (same response for unknown accounts)", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Email not verified, or missing/invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed attempts", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "Service unavailable", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn login_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    headers: HeaderMap,
    ApiJson(request): ApiJson<LoginRequest>,
) -> Result<impl IntoResponse, IamFailure> {
    // A malformed address cannot match an account: same generic error.
    let email = EmailAddress::parse(&request.email).map_err(|_| AppError::invalid_credentials())?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let signed_in = iam
        .login(
            &email,
            &request.password,
            presented_session(&headers).as_ref(),
            &meta,
        )
        .await?;

    let csrf_token = session_csrf_token(&context, &signed_in)?;

    tracing::info!(
        operation = "iam.login",
        outcome = "success",
        "User signed in"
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
            (SET_COOKIE, session_cookie(&signed_in)),
            (SET_COOKIE, cookies::clear(PRESESSION_COOKIE)),
        ]),
        Json(response),
    ))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "auth",
    params(("X-CSRF-Token" = String, Header, description = "Token bound to the session")),
    responses(
        (status = 204, description = "Session revoked and cookie cleared (idempotent)"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn logout_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    headers: HeaderMap,
) -> Result<impl IntoResponse, IamFailure> {
    if let Some(token) = presented_session(&headers) {
        let iam = context.iam().ok_or_else(AppError::unavailable)?;

        iam.logout(&token, &meta).await?;
    }

    tracing::info!(
        operation = "iam.logout",
        outcome = "success",
        "User signed out"
    );

    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(SET_COOKIE, cookies::clear(SESSION_COOKIE))]),
    ))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/reset/request",
    tag = "auth",
    request_body = PasswordResetRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /auth/csrf")),
    responses(
        (status = 202, description = "Generic acknowledgement. A link is sent only to active accounts.", body = AcceptedResponse),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid email address", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many requests for this address", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn password_reset_request_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<PasswordResetRequest>,
) -> Result<(StatusCode, Json<AcceptedResponse>), IamFailure> {
    let email = parse_email(&request.email)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.request_password_reset(&email, &meta).await?;

    tracing::info!(
        operation = "iam.password_reset.request",
        outcome = "accepted",
        "Password reset request processed"
    );

    Ok(accepted())
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/password/reset/confirm",
    tag = "auth",
    request_body = PasswordResetConfirmRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token from GET /auth/csrf")),
    responses(
        (status = 204, description = "Password replaced; every session revoked; no automatic sign-in"),
        (status = 400, description = "Unknown, expired, revoked or already used link", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "The new password does not satisfy the policy", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn password_reset_confirm_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    ApiJson(request): ApiJson<PasswordResetConfirmRequest>,
) -> Result<impl IntoResponse, IamFailure> {
    let token = SecretToken::parse(&request.token).ok_or_else(AppError::invalid_challenge)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.confirm_password_reset(&token, request.new_password, &meta)
        .await?;

    tracing::info!(
        operation = "iam.password_reset.confirm",
        outcome = "success",
        "Password reset completed"
    );

    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(SET_COOKIE, cookies::clear(SESSION_COOKIE))]),
    ))
}

fn accepted() -> (StatusCode, Json<AcceptedResponse>) {
    (StatusCode::ACCEPTED, Json(AcceptedResponse::accepted()))
}

fn parse_email(value: &str) -> Result<EmailAddress, AppError> {
    EmailAddress::parse(value).map_err(|_| AppError::validation("The email address is invalid"))
}

/// Builds the session cookie of a new session.
pub(super) fn session_cookie(signed_in: &SignedIn) -> axum::http::HeaderValue {
    zone_session_cookie(CUSTOMER_ZONE, signed_in)
}

/// Builds the session cookie of a new session in a zone.
pub(super) fn zone_session_cookie(zone: Zone, signed_in: &SignedIn) -> axum::http::HeaderValue {
    cookies::set(
        zone.session_cookie,
        signed_in.token.expose_secret(),
        signed_in.cookie_max_age,
    )
}

/// Issues a CSRF token bound to a new session.
pub(super) fn session_csrf_token(
    context: &AppContext,
    signed_in: &SignedIn,
) -> Result<String, AppError> {
    zone_session_csrf_token(context, CUSTOMER_ZONE, signed_in)
}

/// Issues a CSRF token bound to a new session of a zone.
pub(super) fn zone_session_csrf_token(
    context: &AppContext,
    zone: Zone,
    signed_in: &SignedIn,
) -> Result<String, AppError> {
    context
        .config()
        .crypto
        .csrf_key
        .issue(zone.session_binding, signed_in.actor.token_digest())
        .map_err(|_| AppError::internal())
}
