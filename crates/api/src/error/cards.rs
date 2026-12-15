//! HTTP mapping of card batch use case failures.

use smartcard_infrastructure::cards::CardError;

use super::AppError;

impl From<CardError> for AppError {
    fn from(error: CardError) -> Self {
        match error {
            CardError::Forbidden => Self::forbidden(),

            CardError::ReauthenticationRequired => Self::recent_authentication_required(),

            CardError::NotFound => Self::not_found(),

            CardError::InvalidState(detail) => Self::invalid_state(detail),

            CardError::Invalid(detail) => Self::validation(detail),

            CardError::IdempotencyConflict => Self::idempotency_conflict(),

            CardError::RequestInProgress => Self::request_in_progress(),

            CardError::Database(error) => Self::from_database(error),

            // Wrong NFC key configuration or corrupted secret: details
            // stay in the server logs, never in the response.
            CardError::Crypto(_) | CardError::Internal => {
                tracing::error!(operation = "cards", "Card batch operation failed");

                Self::internal()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{http::StatusCode, response::IntoResponse};

    use super::*;

    fn status(error: CardError) -> StatusCode {
        AppError::from(error).into_response().status()
    }

    #[test]
    fn card_errors_use_public_statuses() {
        assert_eq!(status(CardError::Forbidden), StatusCode::FORBIDDEN);
        assert_eq!(
            status(CardError::ReauthenticationRequired),
            StatusCode::FORBIDDEN
        );
        assert_eq!(status(CardError::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(
            status(CardError::InvalidState("closed")),
            StatusCode::CONFLICT
        );
        assert_eq!(
            status(CardError::Invalid("quantity")),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(status(CardError::IdempotencyConflict), StatusCode::CONFLICT);
        assert_eq!(
            status(CardError::Internal),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
