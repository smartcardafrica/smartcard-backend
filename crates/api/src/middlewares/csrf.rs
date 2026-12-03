//! CSRF protection for cookie-authenticated browser requests.
//!
//! Every unsafe request (POST, PUT, PATCH, DELETE) must:
//! 1. come from the web application origin (`Origin` header, exact match);
//! 2. carry an `X-CSRF-Token` header signed for the session cookie, or
//!    for the pre-session cookie when no session exists yet.
//!
//! A cross-site page can make the browser send cookies, but it can
//! neither read the token from `GET /auth/csrf` (same-origin policy) nor
//! forge one without the server key. `SameSite=Lax` is an additional,
//! not a sufficient, defense.

use axum::{
    extract::{Request, State},
    http::{HeaderMap, Method, header::ORIGIN},
    middleware::Next,
    response::{IntoResponse, Response},
};

use smartcard_infrastructure::crypto::{CsrfBinding, SecretToken};

use crate::{
    context::AppContext,
    cookies::{self, PRESESSION_COOKIE, SESSION_COOKIE},
    error::AppError,
};

/// Header carrying the CSRF token.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Rejects unsafe requests without a trusted origin and a valid token.
pub async fn protect(State(context): State<AppContext>, request: Request, next: Next) -> Response {
    if is_safe(request.method()) {
        return next.run(request).await;
    }

    let config = context.config();

    if !origin_is_trusted(request.headers(), &config.iam.web_origin())
        || !token_is_valid(request.headers(), &context)
    {
        tracing::warn!(
            operation = "iam.csrf",
            outcome = "rejected",
            "Unsafe request rejected by CSRF protection"
        );

        return AppError::csrf_invalid().into_response();
    }

    next.run(request).await
}

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Requires an exact `Origin`. Requests without it are rejected: every
/// browser sends `Origin` on cross-origin and on unsafe same-origin
/// requests.
fn origin_is_trusted(headers: &HeaderMap, web_origin: &str) -> bool {
    headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|origin| origin == web_origin)
}

fn token_is_valid(headers: &HeaderMap, context: &AppContext) -> bool {
    let Some(token) = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };

    let key = &context.config().crypto.csrf_key;

    [
        (SESSION_COOKIE, CsrfBinding::Session),
        (PRESESSION_COOKIE, CsrfBinding::PreSession),
    ]
    .into_iter()
    .any(|(cookie, kind)| {
        cookies::read(headers, cookie)
            .and_then(SecretToken::parse)
            .is_some_and(|secret| key.verify(token, kind, &secret.digest()))
    })
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn only_read_methods_are_safe() {
        assert!(is_safe(&Method::GET));
        assert!(is_safe(&Method::HEAD));
        assert!(is_safe(&Method::OPTIONS));
        assert!(!is_safe(&Method::POST));
        assert!(!is_safe(&Method::DELETE));
        assert!(!is_safe(&Method::PATCH));
    }

    #[test]
    fn origin_must_match_exactly() {
        let mut headers = HeaderMap::new();

        assert!(!origin_is_trusted(&headers, "http://localhost:3000"));

        for (origin, trusted) in [
            ("http://localhost:3000", true),
            ("http://localhost:3001", false),
            ("https://localhost:3000", false),
            ("http://localhost:3000.evil.example", false),
            ("null", false),
        ] {
            headers.insert(ORIGIN, HeaderValue::from_static(origin));

            assert_eq!(
                origin_is_trusted(&headers, "http://localhost:3000"),
                trusted,
                "{origin}"
            );
        }
    }
}
