use axum::{
    Json, debug_handler,
    extract::State,
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};

use smartcard_domain::iam::{DisplayName, EmailAddress, Password, PasswordPolicyError};
use smartcard_infrastructure::{
    crypto::SecretToken,
    iam::{AccountError, RegisterUser},
    password::PasswordHashingError,
};

use crate::{
    context::AppContext,
    error::AppError,
    extractors::{ApiJson, RequestId},
    models::auth::{
        AcceptedResponse, RegisterRequest, ResendVerificationRequest, VerifyEmailRequest,
    },
};

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses(
        (
            status = 202,
            description = "Generic acknowledgement. The response is identical \
                           whether or not the address already has an account.",
            body = AcceptedResponse
        ),
        (
            status = 422,
            description = "Invalid email, display name or password",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        ),
        (
            status = 429,
            description = "Too many registrations for this address",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        ),
        (
            status = 503,
            description = "Service unavailable",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        )
    )
)]
pub async fn register_handler(
    State(context): State<AppContext>,
    RequestId(request_id): RequestId,
    ApiJson(request): ApiJson<RegisterRequest>,
) -> Result<(StatusCode, Json<AcceptedResponse>), AuthFailure> {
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
        &request_id,
    )
    .await
    .map_err(account_error)?;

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
    responses(
        (status = 204, description = "Email verified and account activated"),
        (
            status = 400,
            description = "Unknown, expired, revoked or already used link",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        ),
        (
            status = 503,
            description = "Service unavailable",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        )
    )
)]
pub async fn verify_email_handler(
    State(context): State<AppContext>,
    RequestId(request_id): RequestId,
    ApiJson(request): ApiJson<VerifyEmailRequest>,
) -> Result<StatusCode, AuthFailure> {
    let token = SecretToken::parse(&request.token).ok_or_else(AppError::invalid_challenge)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.verify_email(&token, &request_id)
        .await
        .map_err(account_error)?;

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
    responses(
        (
            status = 202,
            description = "Generic acknowledgement. A link is sent only to \
                           pending accounts.",
            body = AcceptedResponse
        ),
        (
            status = 422,
            description = "Invalid email address",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        ),
        (
            status = 429,
            description = "Too many requests for this address",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        ),
        (
            status = 503,
            description = "Service unavailable",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        )
    )
)]
pub async fn resend_verification_handler(
    State(context): State<AppContext>,
    RequestId(request_id): RequestId,
    ApiJson(request): ApiJson<ResendVerificationRequest>,
) -> Result<(StatusCode, Json<AcceptedResponse>), AuthFailure> {
    let email = parse_email(&request.email)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.resend_verification(&email, &request_id)
        .await
        .map_err(account_error)?;

    tracing::info!(
        operation = "iam.email.resend",
        outcome = "accepted",
        "Verification resend request processed"
    );

    Ok(accepted())
}

fn accepted() -> (StatusCode, Json<AcceptedResponse>) {
    (StatusCode::ACCEPTED, Json(AcceptedResponse::accepted()))
}

fn parse_email(value: &str) -> Result<EmailAddress, AppError> {
    EmailAddress::parse(value).map_err(|_| AppError::validation("The email address is invalid"))
}

fn password_error(error: PasswordPolicyError) -> AppError {
    let detail = match error {
        PasswordPolicyError::TooShort => "The password must contain at least 15 characters",
        PasswordPolicyError::TooLong => "The password must not exceed 128 characters",
        PasswordPolicyError::Common => "The password is too common",
        PasswordPolicyError::ContainsAccountIdentifier => {
            "The password must not contain the email address"
        }
        PasswordPolicyError::RepetitiveCharacters => {
            "The password must not repeat a single character"
        }
    };

    AppError::validation(detail)
}

/// Failure of an account endpoint.
///
/// Wraps `AppError` and adds the `Retry-After` header for rate limits.
#[derive(Debug)]
pub enum AuthFailure {
    App(AppError),
    RateLimited { retry_after_secs: u64 },
}

impl From<AppError> for AuthFailure {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}

impl IntoResponse for AuthFailure {
    fn into_response(self) -> Response {
        match self {
            Self::App(error) => error.into_response(),

            Self::RateLimited { retry_after_secs } => (
                [(RETRY_AFTER, HeaderValue::from(retry_after_secs.max(1)))],
                AppError::rate_limited(),
            )
                .into_response(),
        }
    }
}

/// Maps use case failures without exposing internal details.
fn account_error(error: AccountError) -> AuthFailure {
    match error {
        AccountError::InvalidChallenge => AppError::invalid_challenge().into(),

        AccountError::RateLimited { retry_after } => AuthFailure::RateLimited {
            retry_after_secs: retry_after.as_secs(),
        },

        AccountError::Database(error) => AppError::from_database(error).into(),

        AccountError::PasswordHashing(PasswordHashingError::Timeout) => {
            tracing::warn!(
                operation = "iam.password.hash",
                "Password hashing capacity exceeded"
            );

            AppError::unavailable().into()
        }

        AccountError::PasswordHashing(PasswordHashingError::Failed) => {
            tracing::error!(operation = "iam.password.hash", "Password hashing failed");

            AppError::internal().into()
        }

        AccountError::Crypto(_) | AccountError::Serialization => {
            tracing::error!(
                operation = "iam.email.envelope",
                "Email envelope preparation failed"
            );

            AppError::internal().into()
        }
    }
}
