//! Staff role management: role catalog, staff list, role assignment
//! and removal, revocation of the sessions of a staff member.
//!
//! Served to the administration application only (origin, cookies and
//! CSRF of the administration zone). Permissions are checked by the
//! use cases from PostgreSQL at every request.

use axum::{
    Json, debug_handler,
    extract::{Path, Query, State},
    http::HeaderValue,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use uuid::Uuid;

use smartcard_domain::identifiers::UserId;
use smartcard_infrastructure::iam::{Idempotent, RoleChange};

use crate::{
    context::AppContext,
    error::{
        AppError,
        iam::{IamFailure, staff_failure},
    },
    extractors::{
        ApiJson, CurrentStaff, Meta, RequiredIdempotencyKey,
        idempotency::IDEMPOTENT_REPLAYED_HEADER,
    },
    models::admin_roles::{
        AssignRoleRequest, ReasonRequest, RoleCatalogResponse, RoleResponse, StaffListQuery,
        StaffListResponse, StaffRolesResponse, StaffSessionsRevokedResponse, parse_reason,
        validate_role_key,
    },
};

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/roles",
    tag = "admin-iam",
    responses(
        (status = 200, description = "Staff roles that can be assigned, with their permissions", body = RoleCatalogResponse),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission iam.roles.assign required", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn roles_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
) -> Result<Json<RoleCatalogResponse>, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let roles = iam
        .role_catalog(&actor, &meta)
        .await
        .map_err(staff_failure)?;

    Ok(Json(RoleCatalogResponse {
        roles: roles.into_iter().map(RoleResponse::from).collect(),
    }))
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/staff",
    tag = "admin-iam",
    params(StaffListQuery),
    responses(
        (status = 200, description = "One page of staff accounts, in creation order", body = StaffListResponse),
        (status = 400, description = "Invalid cursor", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission iam.roles.assign required", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Limit outside 1 to 100", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn staff_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    Query(query): Query<StaffListQuery>,
) -> Result<Json<StaffListResponse>, IamFailure> {
    let (cursor, limit) = query.into_page()?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let page = iam
        .staff_members(&actor, cursor.map(UserId::from_uuid), limit, &meta)
        .await
        .map_err(staff_failure)?;

    Ok(Json(page.into()))
}

#[debug_handler]
#[utoipa::path(
    get,
    path = "/api/v1/admin/users/{id}/roles",
    tag = "admin-iam",
    params(("id" = Uuid, Path, description = "Staff account identifier")),
    responses(
        (status = 200, description = "Roles of the staff member", body = StaffRolesResponse),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission iam.roles.assign required", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown account, or a customer account", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn user_roles_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    Path(id): Path<Uuid>,
) -> Result<Json<StaffRolesResponse>, IamFailure> {
    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let roles = iam
        .staff_roles(&actor, UserId::from_uuid(id), &meta)
        .await
        .map_err(staff_failure)?;

    Ok(Json(roles.into()))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/roles",
    tag = "admin-iam",
    request_body = AssignRoleRequest,
    params(
        ("id" = Uuid, Path, description = "Staff account identifier"),
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "Role assigned; the roles of the staff member. \
                                      `Idempotent-Replayed: true` when a retry returns the first response.", body = StaffRolesResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission iam.roles.assign required, own account (SELF_ACTION_FORBIDDEN), \
                                      second factor older than 5 minutes (REAUTH_REQUIRED), or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown account, or a customer account", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Role already assigned, account not modifiable, or Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Unknown or non-assignable role, or invalid reason", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn assign_role_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    Path(id): Path<Uuid>,
    ApiJson(request): ApiJson<AssignRoleRequest>,
) -> Result<Response, IamFailure> {
    let reason = parse_reason(&request.reason)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let outcome = iam
        .assign_staff_role(
            &actor,
            RoleChange {
                target: UserId::from_uuid(id),
                role_key: &request.role_key,
                reason: &reason,
                idempotency_key: &idempotency_key,
            },
            &meta,
        )
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.role.assign",
        outcome = "success",
        replayed = outcome.replayed,
        "Staff role assigned"
    );

    Ok(idempotent_json::<_, StaffRolesResponse>(outcome))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/roles/{key}/revoke",
    tag = "admin-iam",
    request_body = ReasonRequest,
    params(
        ("id" = Uuid, Path, description = "Staff account identifier"),
        ("key" = String, Path, description = "Role key, for example SUPPORT"),
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "Role removed; the remaining roles of the staff member", body = StaffRolesResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission iam.roles.assign required, own account (SELF_ACTION_FORBIDDEN), \
                                      second factor older than 5 minutes (REAUTH_REQUIRED), or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown account, or a customer account", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Role not assigned, last active security administrator (LAST_SECURITY_ADMIN), \
                                      account not modifiable, or Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Malformed role key or invalid reason", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn revoke_role_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    Path((id, role_key)): Path<(Uuid, String)>,
    ApiJson(request): ApiJson<ReasonRequest>,
) -> Result<Response, IamFailure> {
    validate_role_key(&role_key)?;

    let reason = parse_reason(&request.reason)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let outcome = iam
        .revoke_staff_role(
            &actor,
            RoleChange {
                target: UserId::from_uuid(id),
                role_key: &role_key,
                reason: &reason,
                idempotency_key: &idempotency_key,
            },
            &meta,
        )
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.role.revoke",
        outcome = "success",
        replayed = outcome.replayed,
        "Staff role revoked"
    );

    Ok(idempotent_json::<_, StaffRolesResponse>(outcome))
}

#[debug_handler]
#[utoipa::path(
    post,
    path = "/api/v1/admin/users/{id}/sessions/revoke-all",
    tag = "admin-iam",
    request_body = ReasonRequest,
    params(
        ("id" = Uuid, Path, description = "Staff account identifier"),
        ("Idempotency-Key" = String, Header, description = "One key per intention (UUID recommended)"),
        ("X-CSRF-Token" = String, Header, description = "Token bound to the staff session")
    ),
    responses(
        (status = 200, description = "Every session of the staff member revoked", body = StaffSessionsRevokedResponse),
        (status = 400, description = "Missing or invalid Idempotency-Key", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "No staff session, or the session expired", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission iam.staff.sessions.revoke required, own account (SELF_ACTION_FORBIDDEN), \
                                      second factor older than 5 minutes (REAUTH_REQUIRED), or CSRF", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Unknown account, or a customer account", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Idempotency-Key reused", body = crate::error::ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Invalid reason", body = crate::error::ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn revoke_sessions_handler(
    State(context): State<AppContext>,
    Meta(meta): Meta,
    CurrentStaff(actor): CurrentStaff,
    RequiredIdempotencyKey(idempotency_key): RequiredIdempotencyKey,
    Path(id): Path<Uuid>,
    ApiJson(request): ApiJson<ReasonRequest>,
) -> Result<Response, IamFailure> {
    let reason = parse_reason(&request.reason)?;

    let iam = context.iam().ok_or_else(AppError::unavailable)?;

    let outcome = iam
        .revoke_staff_sessions(
            &actor,
            UserId::from_uuid(id),
            &reason,
            &idempotency_key,
            &meta,
        )
        .await
        .map_err(staff_failure)?;

    tracing::info!(
        operation = "iam.staff.sessions.revoke",
        outcome = "success",
        replayed = outcome.replayed,
        "Staff sessions revoked"
    );

    Ok(idempotent_json::<_, StaffSessionsRevokedResponse>(outcome))
}

/// Renders an idempotent result, flagging replayed responses.
fn idempotent_json<T, R>(outcome: Idempotent<T>) -> Response
where
    R: From<T> + Serialize,
{
    let mut response = Json(R::from(outcome.value)).into_response();

    if outcome.replayed {
        response
            .headers_mut()
            .insert(IDEMPOTENT_REPLAYED_HEADER, HeaderValue::from_static("true"));
    }

    response
}
