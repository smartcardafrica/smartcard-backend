//! Card batches: creation, issuance of cards, supplier file, ordering
//! and cancellation.
//!
//! Served to the administration application only (origin, cookies and
//! CSRF of the administration zone). Permissions are checked by the
//! use cases from PostgreSQL at every request.

use axum::{
    Json, debug_handler,
    extract::{Path, Query, State},
    http::{
        HeaderValue, StatusCode,
        header::{CONTENT_DISPOSITION, CONTENT_TYPE, LOCATION},
    },
    response::{IntoResponse, Response},
};
use uuid::Uuid;

use smartcard_domain::identifiers::BatchId;
use smartcard_infrastructure::{
    cards::{BatchSummary, Initiator},
    iam::Idempotent,
};

use crate::{
    context::AppContext,
    error::AppError,
    extractors::{
        ApiJson, CurrentStaff, Meta, RequiredIdempotencyKey,
        idempotency::IDEMPOTENT_REPLAYED_HEADER,
    },
    models::{
        admin_batches::{
            BatchListQuery, BatchListResponse, BatchResponse, CardListQuery, CardListResponse,
            CreateBatchRequest, IssueCardsRequest,
        },
        admin_roles::{ReasonRequest, parse_reason},
    },
};

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/batches",
    tag = "admin-cards",
    request_body = CreateBatchRequest,
    params(
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 201, description = "Batch created, without cards yet. The URLs of its cards will use the \
                                      configured public origin, frozen with the batch.", body = BatchResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission inventory.batches.create required, or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid supplier name, quantity (1 to 10000), tag type or notes", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_batch_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    ApiJson(request): ApiJson<CreateBatchRequest>,
) -> Result<Response, AppError> {
    let batch = request.into_new_batch()?;

    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let outcome = cards
        .create_batch(
            Initiator::Staff(&actor),
            batch,
            Some(&idempotency_key),
            &meta,
        )
        .await?;

    tracing::info!(
        operation = "inventory.batch.create",
        outcome = "success",
        replayed = outcome.replayed,
        "Card batch created"
    );

    let location = format!("/api/v1/admin/batches/{}", outcome.value.id);
    let mut response = batch_response(outcome, StatusCode::CREATED);

    if let Ok(location) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(LOCATION, location);
    }

    Ok(response)
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/batches",
    tag = "admin-cards",
    params(BatchListQuery),
    responses(
        (status = 200, description = "One page of batches, newest first", body = BatchListResponse),
        (status = 400, description = "Invalid cursor", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission inventory.read required", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Limit outside 1 to 100", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn batches_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    Query(query): Query<BatchListQuery>,
) -> Result<Json<BatchListResponse>, AppError> {
    let (cursor, limit) = query.into_page()?;

    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let page = cards
        .batches(
            Initiator::Staff(&actor),
            cursor.map(BatchId::from_uuid),
            limit,
            &meta,
        )
        .await?;

    Ok(Json(page.into()))
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/batches/{id}",
    tag = "admin-cards",
    params(("id" = Uuid, Path, description = "Batch identifier")),
    responses(
        (status = 200, description = "The batch", body = BatchResponse),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission inventory.read required", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown batch", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn batch_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    Path(id): Path<Uuid>,
) -> Result<Json<BatchResponse>, AppError> {
    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let batch = cards
        .batch(Initiator::Staff(&actor), BatchId::from_uuid(id), &meta)
        .await?;

    Ok(Json(batch.into()))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/batches/{id}/cards",
    tag = "admin-cards",
    request_body = IssueCardsRequest,
    params(
        ("id" = Uuid, Path, description = "Batch identifier"),
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "Cards issued: a public token and an NFC write password each. \
                                      Returns the batch with its new count.", body = BatchResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission cards.provision required, or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown batch", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Batch not open, ordered quantity exceeded, or Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Quantity outside 1 to 1000", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn issue_cards_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    Path(id): Path<Uuid>,
    ApiJson(request): ApiJson<IssueCardsRequest>,
) -> Result<Response, AppError> {
    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let outcome = cards
        .issue_cards(
            Initiator::Staff(&actor),
            BatchId::from_uuid(id),
            request.quantity,
            Some(&idempotency_key),
            &meta,
        )
        .await?;

    tracing::info!(
        operation = "cards.issue",
        outcome = "success",
        replayed = outcome.replayed,
        quantity = request.quantity,
        "Cards issued"
    );

    Ok(batch_response(outcome, StatusCode::OK))
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/batches/{id}/cards",
    tag = "admin-cards",
    params(("id" = Uuid, Path, description = "Batch identifier"), CardListQuery),
    responses(
        (status = 200, description = "One page of the cards of the batch, in serial order, without secrets", body = CardListResponse),
        (status = 400, description = "Invalid cursor", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission cards.read.staff required", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown batch", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Limit outside 1 to 100", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn batch_cards_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    Path(id): Path<Uuid>,
    Query(query): Query<CardListQuery>,
) -> Result<Json<CardListResponse>, AppError> {
    let (cursor, limit) = query.into_page()?;

    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let page = cards
        .cards(
            Initiator::Staff(&actor),
            BatchId::from_uuid(id),
            cursor,
            limit,
            &meta,
        )
        .await?;

    Ok(Json(page.into()))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/batches/{id}/supplier-file",
    tag = "admin-cards",
    request_body = ReasonRequest,
    params(
        ("id" = Uuid, Path, description = "Batch identifier"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "CSV file for the supplier (`serial_number,nfc_url,qr_url,nfc_pwd,nfc_pack,uid`), \
                                      with the NFC write passwords in clear. Every export is audited.",
         body = String, content_type = "text/csv"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission cards.supplier_file.export required, second factor older than \
                                      5 minutes (REAUTH_REQUIRED), or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown batch", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Batch closed, or cards not all issued", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid reason", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn supplier_file_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    Path(id): Path<Uuid>,
    ApiJson(request): ApiJson<ReasonRequest>,
) -> Result<Response, AppError> {
    let reason = parse_reason(&request.reason)?;

    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let file = cards
        .supplier_file(
            Initiator::Staff(&actor),
            BatchId::from_uuid(id),
            &reason,
            &meta,
        )
        .await?;

    tracing::info!(
        operation = "cards.supplier_file.export",
        outcome = "success",
        cards = file.rows.len(),
        "Supplier file exported"
    );

    let disposition = format!("attachment; filename=\"{}\"", file.file_name());

    let mut response = file.to_csv().into_response();
    let headers = response.headers_mut();

    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );

    if let Ok(disposition) = HeaderValue::from_str(&disposition) {
        headers.insert(CONTENT_DISPOSITION, disposition);
    }

    Ok(response)
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/batches/{id}/mark-ordered",
    tag = "admin-cards",
    params(
        ("id" = Uuid, Path, description = "Batch identifier"),
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "Batch marked as ordered from its supplier", body = BatchResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission inventory.batches.create required, or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown batch", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Batch not open, cards not all issued, or Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn mark_ordered_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    Path(id): Path<Uuid>,
) -> Result<Response, AppError> {
    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let outcome = cards
        .mark_ordered(
            Initiator::Staff(&actor),
            BatchId::from_uuid(id),
            Some(&idempotency_key),
            &meta,
        )
        .await?;

    tracing::info!(
        operation = "inventory.batch.order",
        outcome = "success",
        replayed = outcome.replayed,
        "Card batch marked as ordered"
    );

    Ok(batch_response(outcome, StatusCode::OK))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/batches/{id}/cancel",
    tag = "admin-cards",
    request_body = ReasonRequest,
    params(
        ("id" = Uuid, Path, description = "Batch identifier"),
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "Batch cancelled; its cards are revoked and their tokens never reused", body = BatchResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission inventory.batches.create required, second factor older than \
                                      5 minutes (REAUTH_REQUIRED), or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown batch", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Batch already closed, cards in service, or Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid reason", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn cancel_batch_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    Path(id): Path<Uuid>,
    ApiJson(request): ApiJson<ReasonRequest>,
) -> Result<Response, AppError> {
    let reason = parse_reason(&request.reason)?;

    let cards = context.cards().ok_or_else(AppError::unavailable)?;

    let outcome = cards
        .cancel_batch(
            Initiator::Staff(&actor),
            BatchId::from_uuid(id),
            &reason,
            Some(&idempotency_key),
            &meta,
        )
        .await?;

    tracing::info!(
        operation = "inventory.batch.cancel",
        outcome = "success",
        replayed = outcome.replayed,
        "Card batch cancelled"
    );

    Ok(batch_response(outcome, StatusCode::OK))
}

/// Renders a batch, flagging replayed responses.
fn batch_response(outcome: Idempotent<BatchSummary>, status: StatusCode) -> Response {
    let mut response = (status, Json(BatchResponse::from(outcome.value))).into_response();

    if outcome.replayed {
        response
            .headers_mut()
            .insert(IDEMPOTENT_REPLAYED_HEADER, HeaderValue::from_static("true"));
    }

    response
}
