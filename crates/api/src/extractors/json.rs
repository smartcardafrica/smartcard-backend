use axum::{
    Json,
    extract::{FromRequest, Request},
};

use serde::de::DeserializeOwned;

use crate::error::AppError;

/// Defines application-level validation for request DTOs.
pub trait Validate {
    fn validate(&self) -> Result<(), AppError>;
}

/// Extracts and validates a JSON request body.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Validate + Send,
{
    type Rejection = AppError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        // Deserialize without exposing framework rejection messages.
        let Json(payload) = Json::<T>::from_request(request, state)
            .await
            .map_err(|rejection| AppError::from_status(rejection.status()))?;

        // Validate the deserialized request DTO.
        payload.validate()?;

        Ok(Self(payload))
    }
}
