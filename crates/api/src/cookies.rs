//! Host-only session cookies.
//!
//! `__Host-` cookies are only accepted by browsers when they are
//! `Secure`, have `Path=/` and no `Domain`: they cannot be shared with
//! sibling subdomains. Browsers treat `http://localhost` as a secure
//! context, so the same attributes work in development.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, header::COOKIE};

/// Customer web session (LOT-04.2). Staff uses another cookie (LOT-04.3).
pub const SESSION_COOKIE: &str = "__Host-sc_session";

/// Staff session of the administration application (LOT-04.3).
///
/// Cookies are not isolated by port: in development, where both web
/// applications run on `localhost`, distinct names keep them apart.
pub const ADMIN_SESSION_COOKIE: &str = "__Host-sc_admin_session";

/// Anonymous CSRF binding of the administration sign-in forms.
pub const ADMIN_PRESESSION_COOKIE: &str = "__Host-sc_admin_presession";

/// Anonymous CSRF binding for sign-in and registration forms.
pub const PRESESSION_COOKIE: &str = "__Host-sc_presession";

/// Lifetime of a pre-session: long enough to fill in a form.
pub const PRESESSION_MAX_AGE: Duration = Duration::from_secs(2 * 60 * 60);

const MAX_COOKIE_VALUE_LENGTH: usize = 128;

/// Returns the value of a cookie sent by the browser.
///
/// When a name appears several times, the first occurrence wins, which
/// is the most specific cookie according to RFC 6265 ordering.
pub fn read<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty() && value.len() <= MAX_COOKIE_VALUE_LENGTH)
}

/// Builds a `Set-Cookie` value for a secret cookie.
pub fn set(name: &str, value: &str, max_age: Duration) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={}; Secure; HttpOnly; SameSite=Lax",
        max_age.as_secs()
    ))
    .expect("Cookie names and base64url values are valid header values")
}

/// Builds a `Set-Cookie` value deleting a cookie.
pub fn clear(name: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
    ))
    .expect("Cookie names are valid header values")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();

        for value in values {
            headers.append(COOKIE, HeaderValue::from_str(value).unwrap());
        }

        headers
    }

    #[test]
    fn reads_named_cookies() {
        let headers = headers(&["theme=dark; __Host-sc_session=abc ; other=1"]);

        assert_eq!(read(&headers, SESSION_COOKIE), Some("abc"));
        assert_eq!(read(&headers, PRESESSION_COOKIE), None);
    }

    #[test]
    fn reads_across_multiple_headers() {
        let headers = headers(&["a=1", "__Host-sc_presession=xyz"]);

        assert_eq!(read(&headers, PRESESSION_COOKIE), Some("xyz"));
    }

    #[test]
    fn ignores_empty_and_oversized_values() {
        let oversized = format!("__Host-sc_session={}", "a".repeat(200));

        assert_eq!(
            read(&headers(&["__Host-sc_session="]), SESSION_COOKIE),
            None
        );
        assert_eq!(read(&headers(&[&oversized]), SESSION_COOKIE), None);
    }

    #[test]
    fn session_cookies_are_host_only_and_http_only() {
        let value = set(SESSION_COOKIE, "token", Duration::from_secs(60));
        let value = value.to_str().unwrap();

        assert!(value.starts_with("__Host-sc_session=token;"));

        for attribute in ["Path=/", "Max-Age=60", "Secure", "HttpOnly", "SameSite=Lax"] {
            assert!(value.contains(attribute), "{attribute}");
        }

        assert!(!value.contains("Domain"));
    }

    #[test]
    fn clearing_expires_immediately() {
        let value = clear(SESSION_COOKIE);

        assert!(value.to_str().unwrap().contains("Max-Age=0"));
    }
}
