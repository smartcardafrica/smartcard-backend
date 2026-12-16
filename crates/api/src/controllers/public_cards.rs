//! Public resolution of a card, used by the page opened by its URL
//! (`https://<tap domain>/c/{token}/{channel}`).
//!
//! Anonymous and read-only. An unknown or malformed token is a 404:
//! nothing distinguishes a token that never existed from a typo. The
//! response is never cached (`Cache-Control: no-store` on every API
//! response): a revocation is visible at the next scan.

use axum::{
    Json, debug_handler,
    extract::{Path, State},
};

use smartcard_domain::cards::PublicCardToken;

use crate::{context::AppContext, error::AppError, models::admin_batches::PublicCardResponse};

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/public/cards/{token}",
    tag = "public-cards",
    params(("token" = String, Path, description = "Public token of the card (26 characters)")),
    responses(
        (status = 200, description = "Public state of the card. Before activation: `pending_activation`.", body = PublicCardResponse),
        (status = 404, description = "Unknown or malformed token", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn public_card_handler(
    State(context): State<AppContext>,
    Path(token): Path<String>,
) -> Result<Json<PublicCardResponse>, AppError> {
    let token = PublicCardToken::parse(&token).ok_or_else(AppError::not_found)?;

    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let status = cards
        .resolve(&token)
        .await?
        .ok_or_else(AppError::not_found)?;

    Ok(Json(PublicCardResponse {
        status: status.as_str().to_owned(),
    }))
}
