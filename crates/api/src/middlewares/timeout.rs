use std::time::Duration;

use axum::{
    extract::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::error::AppError;

/// Limits the time required to produce HTTP response headers.
pub async fn apply(request: Request, next: Next, duration: Duration) -> Response {
    match tokio::time::timeout(duration, next.run(request)).await {
        Ok(response) => response,

        Err(_) => {
            tracing::warn!(
                timeout_seconds = duration.as_secs_f64(),
                "HTTP request processing timed out"
            );

            AppError::timeout().into_response()
        }
    }
}
