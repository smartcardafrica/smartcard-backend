//! HTTP mapping of IAM use case failures.

use axum::{
    http::{
        HeaderValue,
        header::{RETRY_AFTER, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};

use smartcard_domain::iam::PasswordPolicyError;
use smartcard_infrastructure::{iam::AccountError, password::PasswordHashingError};

use super::AppError;
use crate::cookies::{self, ADMIN_SESSION_COOKIE, SESSION_COOKIE};

/// Failure of an IAM endpoint.
///
/// Wraps `AppError` and adds the protocol headers IAM needs:
/// `Retry-After` for rate limits and a cookie deletion when the
/// presented session is no longer valid.
#[derive(Debug)]
pub struct IamFailure {
    error: AppError,
    retry_after_secs: Option<u64>,
    /// Session cookie to delete, if any.
    clear_session: Option<&'static str>,
}

impl IamFailure {
    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self {
            error: AppError::rate_limited(),
            retry_after_secs: Some(retry_after_secs.max(1)),
            clear_session: None,
        }
    }

    /// A rejected session: the browser is told to drop its cookie.
    pub fn session_rejected(error: AppError) -> Self {
        Self {
            error,
            retry_after_secs: None,
            clear_session: Some(SESSION_COOKIE),
        }
    }

    /// Same failure in the administration zone: a rejected session
    /// clears the staff cookie instead of the customer one.
    pub fn staff(mut self) -> Self {
        if self.clear_session.is_some() {
            self.clear_session = Some(ADMIN_SESSION_COOKIE);
        }

        self
    }
}

/// Maps a use case failure of an administration endpoint.
pub fn staff_failure(error: AccountError) -> IamFailure {
    IamFailure::from(error).staff()
}

impl From<AppError> for IamFailure {
    fn from(error: AppError) -> Self {
        Self {
            error,
            retry_after_secs: None,
            clear_session: None,
        }
    }
}

impl From<AccountError> for IamFailure {
    fn from(error: AccountError) -> Self {
        account_error(error)
    }
}

impl IntoResponse for IamFailure {
    fn into_response(self) -> Response {
        let mut response = self.error.into_response();
        let headers = response.headers_mut();

        if let Some(seconds) = self.retry_after_secs {
            headers.insert(RETRY_AFTER, HeaderValue::from(seconds));
        }

        if let Some(cookie) = self.clear_session {
            headers.append(SET_COOKIE, cookies::clear(cookie));
        }

        response
    }
}

/// Public detail for a password policy violation.
pub fn password_error(error: PasswordPolicyError) -> AppError {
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

/// Maps use case failures without exposing internal details.
fn account_error(error: AccountError) -> IamFailure {
    match error {
        AccountError::InvalidChallenge => AppError::invalid_challenge().into(),

        AccountError::InvalidCredentials => AppError::invalid_credentials().into(),

        AccountError::EmailNotVerified => AppError::email_not_verified().into(),

        AccountError::SessionInvalid => IamFailure::session_rejected(AppError::session_expired()),

        AccountError::ReauthenticationFailed => AppError::reauth_required().into(),

        AccountError::NotFound => AppError::not_found().into(),

        AccountError::WeakPassword(error) => password_error(error).into(),

        AccountError::InvalidMfaCode => AppError::invalid_mfa_code().into(),

        AccountError::ReauthenticationRequired => AppError::recent_authentication_required().into(),

        AccountError::InvalidRoles => {
            AppError::validation("The role is unknown or cannot be assigned to staff").into()
        }

        AccountError::Forbidden => AppError::forbidden().into(),

        AccountError::SelfAction => AppError::self_action_forbidden().into(),

        AccountError::LastSecurityAdmin => AppError::last_security_admin().into(),

        AccountError::RoleAlreadyAssigned => {
            AppError::invalid_state("The role is already assigned").into()
        }

        AccountError::RoleNotAssigned => AppError::invalid_state("The role is not assigned").into(),

        AccountError::InvalidState => {
            AppError::invalid_state("The account state does not allow this change").into()
        }

        AccountError::IdempotencyConflict => AppError::idempotency_conflict().into(),

        AccountError::RequestInProgress => AppError::request_in_progress().into(),

        // Operator (CLI) error: never produced by HTTP handlers.
        AccountError::EmailAlreadyUsed => {
            AppError::validation("The request cannot be processed").into()
        }

        AccountError::RateLimited { retry_after } => {
            IamFailure::rate_limited(retry_after.as_secs())
        }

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
                operation = "iam.crypto",
                "IAM cryptographic operation failed"
            );

            AppError::internal().into()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::http::StatusCode;

    use super::*;

    #[test]
    fn rate_limits_carry_retry_after() {
        let response = IamFailure::from(AccountError::RateLimited {
            retry_after: Duration::from_secs(42),
        })
        .into_response();

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[RETRY_AFTER], "42");
    }

    #[test]
    fn invalid_sessions_clear_the_cookie() {
        let response = IamFailure::from(AccountError::SessionInvalid).into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let cookie = response.headers()[SET_COOKIE].to_str().unwrap();

        assert!(cookie.starts_with("__Host-sc_session=;"));
        assert!(cookie.contains("Max-Age=0"));
    }

    #[test]
    fn other_resources_are_hidden_as_not_found() {
        let response = IamFailure::from(AccountError::NotFound).into_response();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn authorization_failures_keep_the_session() {
        for (error, status, code) in [
            (AccountError::Forbidden, StatusCode::FORBIDDEN, "FORBIDDEN"),
            (
                AccountError::SelfAction,
                StatusCode::FORBIDDEN,
                "SELF_ACTION_FORBIDDEN",
            ),
            (
                AccountError::LastSecurityAdmin,
                StatusCode::CONFLICT,
                "LAST_SECURITY_ADMIN",
            ),
            (
                AccountError::RoleAlreadyAssigned,
                StatusCode::CONFLICT,
                "INVALID_STATE",
            ),
            (
                AccountError::IdempotencyConflict,
                StatusCode::CONFLICT,
                "IDEMPOTENCY_CONFLICT",
            ),
            (
                AccountError::InvalidRoles,
                StatusCode::UNPROCESSABLE_ENTITY,
                "VALIDATION_FAILED",
            ),
        ] {
            let failure = staff_failure(error);

            assert_eq!(failure.error.status, status);
            assert_eq!(failure.error.code, code);

            let response = failure.into_response();

            assert!(!response.headers().contains_key(SET_COOKIE));
        }
    }

    #[test]
    fn staff_failures_clear_the_staff_cookie() {
        let response = staff_failure(AccountError::SessionInvalid).into_response();

        let cookie = response.headers()[SET_COOKIE].to_str().unwrap();

        assert!(cookie.starts_with("__Host-sc_admin_session=;"));

        let response = staff_failure(AccountError::InvalidMfaCode).into_response();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key(SET_COOKIE));
    }
}
