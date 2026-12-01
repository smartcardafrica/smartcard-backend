use axum::{Json, debug_handler, extract::State};

use crate::{context::AppContext, error::AppError, models::message::HealthResponse};

#[debug_handler]
#[utoipa::path(
    get,
    path = "/health/live",
    tag = "health",
    responses(
        (
            status = 200,
            description = "The application process is alive",
            body = HealthResponse
        )
    )
)]
pub async fn live_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        is_healthy: true,
        message: "The application is alive".to_owned(),
        status: 200,
    })
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/health/ready",
    tag = "health",
    responses(
        (
            status = 200,
            description = "The application is ready",
            body = HealthResponse
        ),
        (
            status = 503,
            description = "The application is not ready",
            body = crate::error::ProblemDetails,
            content_type = "application/problem+json"
        )
    )
)]
pub async fn ready_handler(
    State(context): State<AppContext>,
) -> Result<Json<HealthResponse>, AppError> {
    if !context.check_readiness().await {
        return Err(AppError::unavailable());
    }

    Ok(Json(HealthResponse {
        is_healthy: true,
        message: "The application is ready".to_owned(),
        status: 200,
    }))
}
