use axum::{extract::FromRequestParts, http::request::Parts};

use smartcard_application::idempotency::IdempotencyKey;

use crate::error::AppError;

/// Request header carrying the client-chosen idempotency key.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Response header set when an earlier response is replayed.
pub const IDEMPOTENT_REPLAYED_HEADER: &str = "idempotent-replayed";

/// The mandatory `Idempotency-Key` header of a critical command.
///
/// A retried request with the same key and body returns the first
/// response instead of executing the command twice.
#[derive(Debug, Clone)]
pub struct RequiredIdempotencyKey(pub IdempotencyKey);

impl<S: Send + Sync> FromRequestParts<S> for RequiredIdempotencyKey {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .headers
            .get(IDEMPOTENCY_KEY_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(IdempotencyKey::parse)
            .map(Self)
            .ok_or_else(|| {
                AppError::bad_request(
                    "A valid Idempotency-Key header is required (16 to 128 letters, digits, - or _)",
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;

    use super::*;

    async fn extract(value: Option<&str>) -> Result<RequiredIdempotencyKey, AppError> {
        let mut builder = Request::builder();

        if let Some(value) = value {
            builder = builder.header(IDEMPOTENCY_KEY_HEADER, value);
        }

        let (mut parts, ()) = builder.body(()).unwrap().into_parts();

        RequiredIdempotencyKey::from_request_parts(&mut parts, &()).await
    }

    #[tokio::test]
    async fn accepts_a_uuid() {
        let key = extract(Some("0b0b8e4e-3a5c-4f0e-9a49-5d1c0d6f7a21"))
            .await
            .unwrap();

        assert_eq!(key.0.as_str(), "0b0b8e4e-3a5c-4f0e-9a49-5d1c0d6f7a21");
    }

    #[tokio::test]
    async fn rejects_missing_and_malformed_keys() {
        for value in [
            None,
            Some(""),
            Some("short"),
            Some("not valid because spaces"),
        ] {
            assert!(extract(value).await.is_err(), "{value:?}");
        }
    }
}
