//! CSRF protection for cookie-authenticated browser requests.
//!
//! Every unsafe request (POST, PUT, PATCH, DELETE) must:
//! 1. come from the web application origin of its zone (`Origin`
//!    header, exact match);
//! 2. carry an `X-CSRF-Token` header signed for the session cookie of
//!    that zone, or for its pre-session cookie when no session exists.
//!
//! Two zones exist: the customer application and the administration
//! application. They use different origins, cookies and binding kinds:
//! a token or a page of one zone is never accepted by the other.
//!
//! A cross-site page can make the browser send cookies, but it can
//! neither read the token (same-origin policy) nor forge one without the
//! server key. `SameSite=Lax` is an additional, not a sufficient, defense.

use axum::{
    extract::{Request, State},
    http::{HeaderMap, Method, header::ORIGIN},
    middleware::Next,
    response::{IntoResponse, Response},
};

use smartcard_infrastructure::crypto::{CsrfBinding, SecretToken};

use crate::{
    context::AppContext,
    cookies::{
        self, ADMIN_PRESESSION_COOKIE, ADMIN_SESSION_COOKIE, PRESESSION_COOKIE, SESSION_COOKIE,
    },
    error::AppError,
};

/// Header carrying the CSRF token.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Cookies and binding kinds of one browser application.
#[derive(Debug, Clone, Copy)]
pub struct Zone {
    pub session_cookie: &'static str,
    pub presession_cookie: &'static str,
    pub session_binding: CsrfBinding,
    pub presession_binding: CsrfBinding,
}

/// The customer application (`WEB_PUBLIC_BASE_URL`).
pub const CUSTOMER_ZONE: Zone = Zone {
    session_cookie: SESSION_COOKIE,
    presession_cookie: PRESESSION_COOKIE,
    session_binding: CsrfBinding::Session,
    presession_binding: CsrfBinding::PreSession,
};

/// The administration application (`ADMIN_WEB_PUBLIC_BASE_URL`).
pub const ADMIN_ZONE: Zone = Zone {
    session_cookie: ADMIN_SESSION_COOKIE,
    presession_cookie: ADMIN_PRESESSION_COOKIE,
    session_binding: CsrfBinding::StaffSession,
    presession_binding: CsrfBinding::StaffPreSession,
};

/// Protects the customer routes.
pub async fn protect(State(context): State<AppContext>, request: Request, next: Next) -> Response {
    let origin = context.config().iam.web_origin();

    check(&context, CUSTOMER_ZONE, &origin, request, next).await
}

/// Protects the administration routes.
pub async fn protect_admin(
    State(context): State<AppContext>,
    request: Request,
    next: Next,
) -> Response {
    let origin = context.config().iam.admin_web_origin();

    check(&context, ADMIN_ZONE, &origin, request, next).await
}

async fn check(
    context: &AppContext,
    zone: Zone,
    origin: &str,
    request: Request,
    next: Next,
) -> Response {
    if is_safe(request.method()) {
        return next.run(request).await;
    }

    if !origin_is_trusted(request.headers(), origin)
        || !token_is_valid(request.headers(), context, zone)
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

fn token_is_valid(headers: &HeaderMap, context: &AppContext, zone: Zone) -> bool {
    let Some(token) = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };

    let key = &context.config().crypto.csrf_key;

    [
        (zone.session_cookie, zone.session_binding),
        (zone.presession_cookie, zone.presession_binding),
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
            // A subdomain of the trusted host is another origin.
            ("http://admin.localhost:3000", false),
            ("http://localhost:3000/", false),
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

    #[test]
    fn zones_never_share_cookies_or_bindings() {
        assert_ne!(CUSTOMER_ZONE.session_cookie, ADMIN_ZONE.session_cookie);
        assert_ne!(
            CUSTOMER_ZONE.presession_cookie,
            ADMIN_ZONE.presession_cookie
        );
        assert_ne!(CUSTOMER_ZONE.session_binding, ADMIN_ZONE.session_binding);
        assert_ne!(
            CUSTOMER_ZONE.presession_binding,
            ADMIN_ZONE.presession_binding
        );
    }
}
