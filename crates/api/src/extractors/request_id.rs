use std::convert::Infallible;

use axum::{extract::FromRequestParts, http::request::Parts};

const MAX_REQUEST_ID_LENGTH: usize = 128;

/// The normalized request ID, used to correlate audit events.
///
/// The request ID middleware always sets `x-request-id` before handlers
/// run. The fallback only protects handlers used outside that stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub String);

impl<S> FromRequestParts<S> for RequestId
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty() && value.len() <= MAX_REQUEST_ID_LENGTH)
            .unwrap_or("unknown");

        Ok(Self(value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;

    use super::*;

    async fn extract(request: Request<()>) -> RequestId {
        let (mut parts, ()) = request.into_parts();

        RequestId::from_request_parts(&mut parts, &())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn reads_the_normalized_header() {
        let request = Request::builder()
            .header("x-request-id", "request-123")
            .body(())
            .unwrap();

        assert_eq!(extract(request).await.0, "request-123");
    }

    #[tokio::test]
    async fn falls_back_when_missing_or_oversized() {
        let missing = Request::builder().body(()).unwrap();

        assert_eq!(extract(missing).await.0, "unknown");

        let oversized = Request::builder()
            .header("x-request-id", "a".repeat(129))
            .body(())
            .unwrap();

        assert_eq!(extract(oversized).await.0, "unknown");
    }
}
