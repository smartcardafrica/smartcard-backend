//! DTOs of staff role management (role catalog, staff list, role
//! assignment and removal, revocation of staff sessions).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use smartcard_domain::{
    iam::authorization::is_role_key,
    reason::{ActionReason, ReasonError},
};
use smartcard_infrastructure::iam::{
    MAX_STAFF_PAGE, RoleAssignment, RoleDefinition, StaffMember, StaffPage, StaffRoles,
    StaffSessionsRevoked,
};

use crate::{error::AppError, extractors::Validate};

/// Default page size of `GET /admin/staff`.
const DEFAULT_STAFF_PAGE: u16 = 50;

/// A staff role of the catalog.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RoleResponse {
    #[schema(example = "FINANCE")]
    pub key: String,

    #[schema(example = "Finance")]
    pub label: String,

    pub description: String,

    #[schema(example = json!(["payments.verify", "refunds.approve"]))]
    pub permissions: Vec<String>,
}

impl From<RoleDefinition> for RoleResponse {
    fn from(role: RoleDefinition) -> Self {
        Self {
            key: role.key,
            label: role.label,
            description: role.description,
            permissions: role.permissions,
        }
    }
}

/// Staff roles that can be assigned.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RoleCatalogResponse {
    pub roles: Vec<RoleResponse>,
}

/// Pagination of `GET /admin/staff`.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct StaffListQuery {
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,

    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u16>,
}

impl StaffListQuery {
    /// Returns the validated cursor and page size.
    pub fn into_page(self) -> Result<(Option<Uuid>, u16), AppError> {
        let cursor = self
            .cursor
            .map(|cursor| Uuid::parse_str(&cursor).map_err(|_| AppError::invalid_cursor()))
            .transpose()?;

        let limit = self.limit.unwrap_or(DEFAULT_STAFF_PAGE);

        if !(1..=MAX_STAFF_PAGE).contains(&limit) {
            return Err(AppError::validation("The limit must be between 1 and 100"));
        }

        Ok((cursor, limit))
    }
}

/// A staff account. Customer accounts are never listed.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StaffMemberResponse {
    pub id: Uuid,
    pub email: Option<String>,
    pub display_name: Option<String>,

    #[schema(example = "ACTIVE")]
    pub status: String,

    /// An authenticator is enrolled (false until enrollment).
    pub mfa_enabled: bool,

    #[schema(example = json!(["SUPPORT"]))]
    pub roles: Vec<String>,

    pub created_at: DateTime<Utc>,
}

impl From<StaffMember> for StaffMemberResponse {
    fn from(member: StaffMember) -> Self {
        Self {
            id: member.id.as_uuid(),
            email: member.email,
            display_name: member.display_name,
            status: member.status.as_str().to_owned(),
            mfa_enabled: member.mfa_enabled,
            roles: member.roles,
            created_at: member.created_at,
        }
    }
}

/// One page of staff accounts, in creation order.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StaffListResponse {
    pub staff: Vec<StaffMemberResponse>,

    /// Cursor of the next page; absent on the last page.
    pub next_cursor: Option<Uuid>,
}

impl From<StaffPage> for StaffListResponse {
    fn from(page: StaffPage) -> Self {
        Self {
            staff: page
                .members
                .into_iter()
                .map(StaffMemberResponse::from)
                .collect(),
            next_cursor: page.next_cursor.map(|id| id.as_uuid()),
        }
    }
}

/// A role held by a staff member.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RoleAssignmentResponse {
    #[schema(example = "SUPPORT")]
    pub role_key: String,

    pub label: String,
    pub assigned_at: DateTime<Utc>,

    /// Staff member who assigned the role; null for the bootstrap CLI.
    pub assigned_by: Option<Uuid>,

    pub reason: String,
}

impl From<RoleAssignment> for RoleAssignmentResponse {
    fn from(assignment: RoleAssignment) -> Self {
        Self {
            role_key: assignment.role_key,
            label: assignment.label,
            assigned_at: assignment.assigned_at,
            assigned_by: assignment.assigned_by,
            reason: assignment.reason,
        }
    }
}

/// The roles of a staff member.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StaffRolesResponse {
    pub user_id: Uuid,
    pub roles: Vec<RoleAssignmentResponse>,
}

impl From<StaffRoles> for StaffRolesResponse {
    fn from(roles: StaffRoles) -> Self {
        Self {
            user_id: roles.user_id,
            roles: roles
                .roles
                .into_iter()
                .map(RoleAssignmentResponse::from)
                .collect(),
        }
    }
}

/// Assigns a staff role.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignRoleRequest {
    #[schema(example = "FINANCE")]
    pub role_key: String,

    /// Why the role is needed (10 to 500 characters, audited).
    #[schema(example = "Prise de poste au service financier")]
    pub reason: String,
}

impl Validate for AssignRoleRequest {
    fn validate(&self) -> Result<(), AppError> {
        validate_role_key(&self.role_key)?;
        parse_reason(&self.reason).map(|_| ())
    }
}

/// Justification of a removal or a session revocation.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReasonRequest {
    /// 10 to 500 characters, audited.
    #[schema(example = "Fin de mission au support")]
    pub reason: String,
}

impl Validate for ReasonRequest {
    fn validate(&self) -> Result<(), AppError> {
        parse_reason(&self.reason).map(|_| ())
    }
}

/// Result of the revocation of the sessions of a staff member.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StaffSessionsRevokedResponse {
    pub user_id: Uuid,
    pub revoked_sessions: u64,
}

impl From<StaffSessionsRevoked> for StaffSessionsRevokedResponse {
    fn from(result: StaffSessionsRevoked) -> Self {
        Self {
            user_id: result.user_id,
            revoked_sessions: result.revoked_sessions,
        }
    }
}

/// Checks the syntax of a role key (body or path).
pub fn validate_role_key(role_key: &str) -> Result<(), AppError> {
    if is_role_key(role_key) {
        Ok(())
    } else {
        Err(AppError::validation(
            "The role is unknown or cannot be assigned to staff",
        ))
    }
}

/// Parses a reason already accepted by `Validate`.
pub fn parse_reason(reason: &str) -> Result<ActionReason, AppError> {
    ActionReason::parse(reason).map_err(|error| {
        AppError::validation(match error {
            ReasonError::TooShort => "The reason must contain at least 10 characters",
            ReasonError::TooLong => "The reason must not exceed 500 characters",
            ReasonError::InvalidCharacters => "The reason must not contain control characters",
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assign(role_key: &str, reason: &str) -> AssignRoleRequest {
        AssignRoleRequest {
            role_key: role_key.to_owned(),
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn assignments_need_a_role_key_and_a_reason() {
        assert!(
            assign("FINANCE", "Prise de poste finance")
                .validate()
                .is_ok()
        );
        assert!(
            assign("finance", "Prise de poste finance")
                .validate()
                .is_err()
        );
        assert!(assign("FINANCE", "court").validate().is_err());
        assert!(
            assign("FINANCE", "Ligne\nInjectée dans le motif")
                .validate()
                .is_err()
        );
    }

    #[test]
    fn staff_pages_are_bounded() {
        let page = |cursor: Option<&str>, limit: Option<u16>| {
            StaffListQuery {
                cursor: cursor.map(str::to_owned),
                limit,
            }
            .into_page()
        };

        assert_eq!(page(None, None).unwrap(), (None, 50));
        assert!(page(None, Some(100)).is_ok());

        for limit in [0, 101] {
            assert!(page(None, Some(limit)).is_err());
        }

        let cursor = Uuid::now_v7();

        assert_eq!(
            page(Some(&cursor.to_string()), Some(2)).unwrap(),
            (Some(cursor), 2)
        );
        assert!(page(Some("not-a-uuid"), None).is_err());
    }
}
