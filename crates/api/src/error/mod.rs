pub mod cards;
pub mod iam;

use axum::{
    Json,
    body::Body,
    extract::Request,
    http::{
        HeaderValue, Method, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
        },
    },
    middleware::Next,
    response::{IntoResponse, Response},
};

use opentelemetry::trace::TraceContextExt;
use serde::{Deserialize, Serialize};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use utoipa::ToSchema;

const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";

/// RFC 9457 Problem Details with SmartCard correlation extensions.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,

    pub title: String,
    pub status: u16,
    pub code: String,
    pub detail: String,
    pub request_id: String,
    pub trace_id: String,
}

/// Application error containing only public-safe information.
#[derive(Debug, Clone)]
pub struct AppError {
    status: StatusCode,
    code: &'static str,
    detail: &'static str,
}

impl AppError {
    fn new(status: StatusCode, code: &'static str, detail: &'static str) -> Self {
        Self {
            status,
            code,
            detail,
        }
    }

    pub fn bad_request(detail: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", detail)
    }

    pub fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "The requested resource was not found",
        )
    }

    pub fn validation(detail: &'static str) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
            detail,
        )
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "An unexpected error occurred",
        )
    }

    pub fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "The service is temporarily unavailable",
        )
    }

    /// One-time token that is unknown, expired, revoked or already used.
    ///
    /// The cases are deliberately indistinguishable.
    pub fn invalid_challenge() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "INVALID_CHALLENGE",
            "The link is invalid or has expired",
        )
    }
    /// No session was presented.
    pub fn auth_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "AUTH_REQUIRED",
            "Authentication is required",
        )
    }

    /// A session was presented but is expired, revoked or unknown.
    pub fn session_expired() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "SESSION_EXPIRED",
            "The session has expired",
        )
    }

    /// Generic sign-in failure: never says which part was wrong.
    pub fn invalid_credentials() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_CREDENTIALS",
            "The email address or password is incorrect",
        )
    }

    /// Correct credentials for an account whose email is not verified.
    pub fn email_not_verified() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "EMAIL_NOT_VERIFIED",
            "The email address must be verified first",
        )
    }

    /// Missing or invalid CSRF token, or untrusted `Origin`.
    pub fn csrf_invalid() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "CSRF_INVALID",
            "The request could not be verified",
        )
    }

    /// The current password confirmation failed.
    pub fn reauth_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "REAUTH_REQUIRED",
            "The current password is incorrect",
        )
    }

    /// Wrong or already used TOTP or recovery code.
    pub fn invalid_mfa_code() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_MFA_CODE",
            "The verification code is incorrect",
        )
    }

    /// The action needs a second factor proven within the last minutes.
    pub fn recent_authentication_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "REAUTH_REQUIRED",
            "A recent authentication is required",
        )
    }

    /// Anti-abuse limit reached. Callers add a `Retry-After` header.
    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "Too many requests",
        )
    }

    /// The staff member lacks the permission required by the action.
    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "You are not allowed to perform this action",
        )
    }

    /// Staff members never change their own roles or sessions here.
    pub fn self_action_forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "SELF_ACTION_FORBIDDEN",
            "This action cannot target your own account",
        )
    }

    /// Removing the role would leave no active security administrator.
    pub fn last_security_admin() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "LAST_SECURITY_ADMIN",
            "The last active security administrator cannot lose this role",
        )
    }

    /// The resource state does not allow the requested change.
    pub fn invalid_state(detail: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, "INVALID_STATE", detail)
    }

    /// The `Idempotency-Key` was used for another request or expired.
    pub fn idempotency_conflict() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "IDEMPOTENCY_CONFLICT",
            "The idempotency key was already used for another request",
        )
    }

    /// A request with the same `Idempotency-Key` is not finished.
    pub fn request_in_progress() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "REQUEST_IN_PROGRESS",
            "A request with the same idempotency key is in progress",
        )
    }

    /// Malformed pagination cursor.
    pub fn invalid_cursor() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "INVALID_CURSOR",
            "The pagination cursor is invalid",
        )
    }

    pub fn timeout() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "REQUEST_TIMEOUT",
            "The request exceeded its processing time limit",
        )
    }

    /// Maps framework-generated HTTP errors to public application errors.
    pub fn from_status(status: StatusCode) -> Self {
        match status {
            StatusCode::BAD_REQUEST => Self::bad_request("The request is invalid"),

            StatusCode::UNAUTHORIZED => {
                Self::new(status, "AUTH_REQUIRED", "Authentication is required")
            }

            StatusCode::FORBIDDEN => {
                Self::new(status, "FORBIDDEN", "Access to this resource is forbidden")
            }

            StatusCode::NOT_FOUND => Self::not_found(),

            StatusCode::METHOD_NOT_ALLOWED => Self::new(
                status,
                "METHOD_NOT_ALLOWED",
                "The HTTP method is not allowed for this resource",
            ),

            StatusCode::REQUEST_TIMEOUT => Self::new(
                status,
                "REQUEST_TIMEOUT",
                "The request could not be received in time",
            ),

            StatusCode::CONFLICT => Self::new(
                status,
                "INVALID_STATE",
                "The request conflicts with the current resource state",
            ),

            StatusCode::PAYLOAD_TOO_LARGE => Self::new(
                status,
                "PAYLOAD_TOO_LARGE",
                "The request body exceeds the allowed size",
            ),

            StatusCode::UNSUPPORTED_MEDIA_TYPE => Self::new(
                status,
                "UNSUPPORTED_MEDIA_TYPE",
                "The request media type is not supported",
            ),

            StatusCode::UNPROCESSABLE_ENTITY => {
                Self::validation("The request data failed validation")
            }

            StatusCode::TOO_MANY_REQUESTS => Self::new(status, "RATE_LIMITED", "Too many requests"),

            StatusCode::SERVICE_UNAVAILABLE => Self::unavailable(),

            _ if status.is_server_error() => {
                Self::new(status, "INTERNAL_ERROR", "An unexpected error occurred")
            }

            _ => Self::new(status, "HTTP_ERROR", "The request could not be completed"),
        }
    }

    /// Builds a public problem representation.
    fn problem(&self, request_id: String, trace_id: String) -> ProblemDetails {
        ProblemDetails {
            problem_type: "about:blank".to_owned(),

            title: self
                .status
                .canonical_reason()
                .unwrap_or("HTTP Error")
                .to_owned(),

            status: self.status.as_u16(),

            code: self.code.to_owned(),
            detail: self.detail.to_owned(),
            request_id,
            trace_id,
        }
    }

    /// Converts database failures without exposing SQL details.
    pub fn from_database(error: sqlx::Error) -> Self {
        let unavailable = match &error {
            sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::Io(_)
            | sqlx::Error::Tls(_) => true,

            sqlx::Error::Database(database_error) => database_error.code().is_some_and(|code| {
                code.starts_with("08")
                    || matches!(code.as_ref(), "57P01" | "57P02" | "57P03" | "53300")
            }),

            _ => false,
        };

        if unavailable {
            tracing::warn!("Database operation unavailable");

            Self::unavailable()
        } else {
            tracing::error!("Database operation failed");

            Self::internal()
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let problem = self.problem("unknown".to_owned(), "unknown".to_owned());

        let mut response = (self.status, Json(problem)).into_response();

        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(PROBLEM_CONTENT_TYPE));

        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

        // Preserve typed metadata for the error normalization middleware.
        response.extensions_mut().insert(self);

        response
    }
}

/// Retrieves the current OpenTelemetry trace ID when available.
fn current_trace_id() -> Option<String> {
    let context = tracing::Span::current().context();

    let span = context.span();
    let span_context = span.span_context();

    span_context
        .is_valid()
        .then(|| span_context.trace_id().to_string())
}

/// Normalizes application and framework errors into Problem Details.
///
/// Request ID middleware and HTTP telemetry must wrap this middleware.
pub async fn normalize_errors(request: Request, next: Next) -> Response {
    let is_head = request.method() == Method::HEAD;

    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
        .to_owned();

    let trace_id = current_trace_id().unwrap_or_else(|| request_id.clone());

    let response = next.run(request).await;
    let status = response.status();

    if !status.is_client_error() && !status.is_server_error() {
        return response;
    }

    // Never reuse framework error bodies or internal error messages.
    let error = response
        .extensions()
        .get::<AppError>()
        .filter(|error| error.status == status)
        .cloned()
        .unwrap_or_else(|| AppError::from_status(status));

    let problem = error.problem(request_id, trace_id);

    let (mut parts, _) = response.into_parts();

    // Remove representation metadata belonging to the original body.
    for header in [CONTENT_LENGTH, CONTENT_ENCODING, CONTENT_RANGE, ETAG] {
        parts.headers.remove(header);
    }

    for header in ["content-digest", "repr-digest", "digest", "content-md5"] {
        parts.headers.remove(header);
    }

    // Preserve protocol headers such as Allow and Retry-After.
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static(PROBLEM_CONTENT_TYPE));

    parts
        .headers
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

    let body = if is_head {
        Body::empty()
    } else {
        Json(problem).into_response().into_body()
    };

    Response::from_parts(parts, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_errors_use_generic_public_details() {
        let error = AppError::internal();

        let problem = error.problem("request-123".to_owned(), "trace-123".to_owned());

        assert_eq!(problem.status, 500);
        assert_eq!(problem.code, "INTERNAL_ERROR");
        assert_eq!(problem.detail, "An unexpected error occurred",);
    }

    #[test]
    fn unknown_routes_map_to_not_found() {
        let error = AppError::from_status(StatusCode::NOT_FOUND);

        assert_eq!(error.code, "NOT_FOUND");
        assert_eq!(error.status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn framework_errors_preserve_the_http_status() {
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::PAYLOAD_TOO_LARGE,
            StatusCode::UNPROCESSABLE_ENTITY,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert_eq!(AppError::from_status(status).status, status,);
        }
    }

    #[test]
    fn database_pool_timeout_maps_to_service_unavailable() {
        let error = AppError::from_database(sqlx::Error::PoolTimedOut);

        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code, "SERVICE_UNAVAILABLE");
    }

    #[test]
    fn closed_database_pool_maps_to_service_unavailable() {
        let error = AppError::from_database(sqlx::Error::PoolClosed);

        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn unexpected_database_errors_hide_internal_details() {
        let error = AppError::from_database(sqlx::Error::RowNotFound);

        assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.code, "INTERNAL_ERROR");
    }

    #[test]
    fn invalid_challenge_uses_a_dedicated_code() {
        let error = AppError::invalid_challenge();

        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.code, "INVALID_CHALLENGE");
    }

    #[test]
    fn rate_limited_matches_framework_mapping() {
        let error = AppError::rate_limited();
        let framework = AppError::from_status(StatusCode::TOO_MANY_REQUESTS);

        assert_eq!(error.status, framework.status);
        assert_eq!(error.code, framework.code);
    }

    #[test]
    fn iam_errors_use_dedicated_codes() {
        for (error, status, code) in [
            (
                AppError::auth_required(),
                StatusCode::UNAUTHORIZED,
                "AUTH_REQUIRED",
            ),
            (
                AppError::session_expired(),
                StatusCode::UNAUTHORIZED,
                "SESSION_EXPIRED",
            ),
            (
                AppError::invalid_credentials(),
                StatusCode::UNAUTHORIZED,
                "INVALID_CREDENTIALS",
            ),
            (
                AppError::email_not_verified(),
                StatusCode::FORBIDDEN,
                "EMAIL_NOT_VERIFIED",
            ),
            (
                AppError::csrf_invalid(),
                StatusCode::FORBIDDEN,
                "CSRF_INVALID",
            ),
            (
                AppError::reauth_required(),
                StatusCode::FORBIDDEN,
                "REAUTH_REQUIRED",
            ),
            (
                AppError::invalid_mfa_code(),
                StatusCode::UNAUTHORIZED,
                "INVALID_MFA_CODE",
            ),
            (
                AppError::recent_authentication_required(),
                StatusCode::FORBIDDEN,
                "REAUTH_REQUIRED",
            ),
        ] {
            assert_eq!(error.status, status);
            assert_eq!(error.code, code);
        }
    }
}
