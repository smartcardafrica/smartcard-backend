use axum::{
    Json, debug_handler,
    extract::{Path, State},
    http::{StatusCode, header::SET_COOKIE},
    response::{AppendHeaders, IntoResponse},
};
use uuid::Uuid;

use smartcard_domain::identifiers::SessionId;

use super::auth::session_cookie;
use crate::{
    context::AppContext,
    cookies::{self, SESSION_COOKIE},
    error::{AppError, iam::IamFailure},
    extractors::{ApiJson, CurrentActor, Meta},
    models::me::{
        ChangePasswordRequest, MeResponse, RevokeAllSessionsRequest, SessionListResponse,
        SessionResponse,
    },
};

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/me",
    tag = "me",
    responses(
        (status = 200, description = "The authenticated account", body = MeResponse),
        (status = 401, description = "No session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn me_handler(
    State(context): State<AppContext>,
    CurrentActor(actor): CurrentActor,
) -> Result<Json<MeResponse>, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let profile = iam.profile(&actor).await?;

    Ok(Json(profile.into()))
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/me/sessions",
    tag = "me",
    responses(
        (status = 200, description = "Active sessions of the account (50 most recent)", body = SessionListResponse),
        (status = 401, description = "No session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn sessions_handler(
    State(context): State<AppContext>,
    CurrentActor(actor): CurrentActor,
) -> Result<Json<SessionListResponse>, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let sessions = iam.list_sessions(&actor).await?;

    Ok(Json(SessionListResponse {
        sessions: sessions.into_iter().map(SessionResponse::from).collect(),
    }))
}

#[debug_handler]
#[utoipa::path(
    delete,
    path = "/api/v1/me/sessions/{id}",
    tag = "me",
    params(
        ("id" = Uuid, Path, description = "Session identifier"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the session")
    ),
    responses(
        (status = 204, description = "Session revoked"),
        (status = 401, description = "No session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Missing or invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown session, or a session of another account", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn revoke_session_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentActor(actor): CurrentActor,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let current = iam
        .revoke_session(&actor, SessionId::from_uuid(id), &meta)
        .await?;

    tracing::info!(
        operation = "iam.session.revoke",
        outcome = "success",
        current,
        "Session revoked by its owner"
    );

    let cookies: Vec<_> = current
        .then(|| (SET_COOKIE, cookies::clear(SESSION_COOKIE)))
        .into_iter()
        .collect();

    Ok((StatusCode::NO_CONTENT, AppendHeaders(cookies)))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/me/sessions/revoke-all",
    tag = "me",
    request_body = RevokeAllSessionsRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token bound to the session")),
    responses(
        (status = 204, description = "Every session revoked, including this one"),
        (status = 401, description = "No session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Wrong current password, or missing/invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed password confirmations", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn revoke_all_sessions_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentActor(actor): CurrentActor,
    ApiJson(request): ApiJson<RevokeAllSessionsRequest>,
) -> Result<impl IntoResponse, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    iam.revoke_all_sessions(&actor, &request.current_password, &meta)
        .await?;

    tracing::info!(
        operation = "iam.sessions.revoke_all",
        outcome = "success",
        "All sessions revoked by their owner"
    );

    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(SET_COOKIE, cookies::clear(SESSION_COOKIE))]),
    ))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/me/password/change",
    tag = "me",
    request_body = ChangePasswordRequest,
    params(("X-CSRF-Token" = String, Header, description = "Token bound to the session")),
    responses(
        (
            status = 204,
            description = "Password changed. Other sessions are revoked and a new \
                           session cookie is set: fetch a new CSRF token with \
                           GET /auth/csrf."
        ),
        (status = 401, description = "No session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Wrong current password, or missing/invalid CSRF token or Origin", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "The new password does not satisfy the policy", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many failed password confirmations", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn change_password_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentActor(actor): CurrentActor,
    ApiJson(request): ApiJson<ChangePasswordRequest>,
) -> Result<impl IntoResponse, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let signed_in = iam
        .change_password(
            &actor,
            &request.current_password,
            request.new_password,
            &meta,
        )
        .await?;

    tracing::info!(
        operation = "iam.password.change",
        outcome = "success",
        "Password changed by its owner"
    );

    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(SET_COOKIE, session_cookie(&signed_in))]),
    ))
}
