//! Staff role management: role catalog, staff list, role assignment
//! and removal, revocation of the sessions of a staff member.
//!
//! Every command:
//! - requires the permission, then a second factor proven within the
//!   reauthentication window;
//! - refuses the actor's own account (no self-elevation, no lockout);
//! - runs in one transaction holding the role-change lock, re-checks
//!   the permission there, and writes the change, its audit event and
//!   its idempotency record together.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use smartcard_application::{
    audit::{ActorKind, AuditOutcome},
    iam::{AUDIT_ROLE_ASSIGNED, AUDIT_ROLE_REVOKED, AUDIT_STAFF_SESSIONS_REVOKED},
    idempotency::{IdempotencyDecision, IdempotencyKey},
};
use smartcard_domain::{
    iam::{Permission, RevocationReason, SECURITY_ADMIN_ROLE, UserStatus},
    identifiers::UserId,
    reason::ActionReason,
};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::{
    accounts::{AccountError, IamAccounts, audit_event},
    authorization::has_permission,
    sessions::{ActorContext, RequestMeta, revoke_user_sessions},
};
use crate::{audit, crypto::sha256, idempotency};

/// Transaction-level advisory lock serializing role changes.
///
/// Two security administrators removing each other's role at the same
/// time would otherwise both see the other one as remaining. Role
/// changes are rare: one global lock is enough.
const ROLE_CHANGES_LOCK: i64 = 0x5343_524f_4c45_0001;

/// Largest page of `staff_members`.
pub const MAX_STAFF_PAGE: u16 = 100;

/// A staff role of the catalog and the permissions it grants.
#[derive(Debug, Clone)]
pub struct RoleDefinition {
    pub key: String,
    pub label: String,
    pub description: String,
    pub permissions: Vec<String>,
}

/// A staff account as shown to a security administrator.
#[derive(Debug, Clone)]
pub struct StaffMember {
    pub id: UserId,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub status: UserStatus,
    pub mfa_enabled: bool,
    pub roles: Vec<String>,
    pub created_at: DateTime<Utc>,
}

/// One page of staff accounts, in creation order.
#[derive(Debug, Clone)]
pub struct StaffPage {
    pub members: Vec<StaffMember>,

    /// Pass as `cursor` to read the next page; `None` on the last page.
    pub next_cursor: Option<UserId>,
}

/// A role held by a staff member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleAssignment {
    pub role_key: String,
    pub label: String,
    pub assigned_at: DateTime<Utc>,

    /// `None` for roles assigned by the bootstrap CLI.
    pub assigned_by: Option<Uuid>,
    pub reason: String,
}

/// The roles of a staff member (also the stored idempotent response).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaffRoles {
    pub user_id: Uuid,
    pub roles: Vec<RoleAssignment>,
}

/// Result of `revoke_staff_sessions` (also the stored response).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaffSessionsRevoked {
    pub user_id: Uuid,
    pub revoked_sessions: u64,
}

/// Result of an idempotent command.
#[derive(Debug)]
pub struct Idempotent<T> {
    pub value: T,

    /// `true` when the response of an earlier request is returned.
    pub replayed: bool,
}

/// Target and justification of a role assignment or removal.
#[derive(Debug)]
pub struct RoleChange<'a> {
    pub target: UserId,
    pub role_key: &'a str,
    pub reason: &'a ActionReason,
    pub idempotency_key: &'a IdempotencyKey,
}

type RoleRow = (String, String, String, Vec<String>);
type StaffRow = (
    Uuid,
    Option<String>,
    Option<String>,
    String,
    bool,
    Vec<String>,
    DateTime<Utc>,
);
type AssignmentRow = (String, String, DateTime<Utc>, Option<Uuid>, String);

impl IamAccounts {
    /// Lists the staff roles that can be assigned and their permissions.
    pub async fn role_catalog(
        &self,
        actor: &ActorContext,
        meta: &RequestMeta,
    ) -> Result<Vec<RoleDefinition>, AccountError> {
        self.authorize(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        let rows = sqlx::query_as::<_, RoleRow>(
            r#"
            SELECT
                role.key,
                role.label,
                role.description,
                COALESCE(
                    array_agg(granted.permission_key ORDER BY granted.permission_key)
                        FILTER (WHERE granted.permission_key IS NOT NULL),
                    '{}'
                )
            FROM iam.roles role
            LEFT JOIN iam.role_permissions granted ON granted.role_key = role.key
            WHERE role.is_staff
                AND role.is_assignable
            GROUP BY role.key
            ORDER BY role.key
            "#,
        )
        .fetch_all(&self.inner.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|(key, label, description, permissions)| RoleDefinition {
                key,
                label,
                description,
                permissions,
            })
            .collect())
    }

    /// Lists staff accounts in creation order (keyset pagination).
    pub async fn staff_members(
        &self,
        actor: &ActorContext,
        cursor: Option<UserId>,
        limit: u16,
        meta: &RequestMeta,
    ) -> Result<StaffPage, AccountError> {
        self.authorize(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        let limit = limit.clamp(1, MAX_STAFF_PAGE);

        let rows = sqlx::query_as::<_, StaffRow>(
            r#"
            SELECT
                account.id,
                account.email_normalized,
                account.display_name,
                account.status,
                EXISTS (
                    SELECT 1
                    FROM iam.mfa_credentials factor
                    WHERE factor.user_id = account.id
                        AND factor.status = 'ACTIVE'
                ),
                COALESCE(
                    array_agg(assignment.role_key ORDER BY assignment.role_key)
                        FILTER (WHERE assignment.role_key IS NOT NULL),
                    '{}'
                ),
                account.created_at
            FROM iam.users account
            LEFT JOIN iam.user_roles assignment ON assignment.user_id = account.id
            WHERE account.account_type = 'STAFF'
                AND ($1::uuid IS NULL OR account.id > $1)
            GROUP BY account.id
            ORDER BY account.id
            LIMIT $2
            "#,
        )
        .bind(cursor.map(UserId::as_uuid))
        // One more row tells whether another page exists.
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.inner.pool)
        .await?;

        let mut members = rows
            .into_iter()
            .map(
                |(id, email, display_name, status, mfa_enabled, roles, created_at)| {
                    Ok(StaffMember {
                        id: UserId::from_uuid(id),
                        email,
                        display_name,
                        status: UserStatus::from_database(&status)
                            .ok_or(AccountError::Serialization)?,
                        mfa_enabled,
                        roles,
                        created_at,
                    })
                },
            )
            .collect::<Result<Vec<_>, AccountError>>()?;

        let next_cursor = if members.len() > usize::from(limit) {
            members.truncate(usize::from(limit));
            members.last().map(|member| member.id)
        } else {
            None
        };

        Ok(StaffPage {
            members,
            next_cursor,
        })
    }

    /// Returns the roles of a staff account (`NotFound` for customers).
    pub async fn staff_roles(
        &self,
        actor: &ActorContext,
        target: UserId,
        meta: &RequestMeta,
    ) -> Result<StaffRoles, AccountError> {
        self.authorize(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        let mut connection = self.inner.pool.acquire().await?;

        let is_staff = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM iam.users
                WHERE id = $1
                    AND account_type = 'STAFF'
            )
            "#,
        )
        .bind(target.as_uuid())
        .fetch_one(&mut *connection)
        .await?;

        if !is_staff {
            return Err(AccountError::NotFound);
        }

        load_staff_roles(&mut connection, target).await
    }

    /// Assigns a staff role to another staff account.
    pub async fn assign_staff_role(
        &self,
        actor: &ActorContext,
        change: RoleChange<'_>,
        meta: &RequestMeta,
    ) -> Result<Idempotent<StaffRoles>, AccountError> {
        let target = change.target;

        self.authorize(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        self.require_recent_authentication(actor)?;

        if target == actor.user_id() {
            self.record_refusal(
                actor,
                AUDIT_ROLE_ASSIGNED,
                target,
                json!({ "role_key": change.role_key, "rule": "self_action" }),
                meta,
            )
            .await?;

            return Err(AccountError::SelfAction);
        }

        let mut transaction = self
            .begin_role_command(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        let scope = idempotency_scope(actor, &format!("POST /admin/users/{target}/roles"));
        let request = format!("{}\u{0}{}", change.role_key, change.reason.as_str());

        if let Some(replayed) =
            reserve(&mut transaction, &scope, change.idempotency_key, &request).await?
        {
            return Ok(replayed);
        }

        lock_modifiable_staff(&mut transaction, target).await?;

        let assignable = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM iam.roles
                WHERE key = $1
                    AND is_staff
                    AND is_assignable
            )
            "#,
        )
        .bind(change.role_key)
        .fetch_one(&mut *transaction)
        .await?;

        if !assignable {
            return Err(AccountError::InvalidRoles);
        }

        let inserted = sqlx::query_scalar::<_, String>(
            r#"
            INSERT INTO iam.user_roles (user_id, role_key, assigned_by, reason)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (user_id, role_key) DO NOTHING
            RETURNING role_key
            "#,
        )
        .bind(target.as_uuid())
        .bind(change.role_key)
        .bind(actor.user_id().as_uuid())
        .bind(change.reason.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        if inserted.is_none() {
            return Err(AccountError::RoleAlreadyAssigned);
        }

        let mut event = audit_event(
            ActorKind::Staff,
            Some(actor.user_id()),
            AUDIT_ROLE_ASSIGNED,
            target,
            AuditOutcome::Success,
            &meta.request_id,
        );

        event.reason = Some(change.reason.as_str().to_owned());
        event.changes_redacted = Some(json!({ "role_key": change.role_key }));

        audit::append(&mut transaction, &event).await?;

        let roles = load_staff_roles(&mut transaction, target).await?;

        complete(&mut transaction, &scope, change.idempotency_key, &roles).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: roles,
            replayed: false,
        })
    }

    /// Removes a role from another staff account.
    ///
    /// The last active security administrator keeps the role: the
    /// platform must always keep someone able to manage roles.
    pub async fn revoke_staff_role(
        &self,
        actor: &ActorContext,
        change: RoleChange<'_>,
        meta: &RequestMeta,
    ) -> Result<Idempotent<StaffRoles>, AccountError> {
        let target = change.target;

        self.authorize(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        self.require_recent_authentication(actor)?;

        if target == actor.user_id() {
            self.record_refusal(
                actor,
                AUDIT_ROLE_REVOKED,
                target,
                json!({ "role_key": change.role_key, "rule": "self_action" }),
                meta,
            )
            .await?;

            return Err(AccountError::SelfAction);
        }

        let mut transaction = self
            .begin_role_command(actor, Permission::IAM_ROLES_ASSIGN, meta)
            .await?;

        let scope = idempotency_scope(
            actor,
            &format!(
                "POST /admin/users/{target}/roles/{}/revoke",
                change.role_key
            ),
        );

        if let Some(replayed) = reserve(
            &mut transaction,
            &scope,
            change.idempotency_key,
            change.reason.as_str(),
        )
        .await?
        {
            return Ok(replayed);
        }

        lock_modifiable_staff(&mut transaction, target).await?;

        let removed = sqlx::query_scalar::<_, String>(
            r#"
            DELETE FROM iam.user_roles
            WHERE user_id = $1
                AND role_key = $2
            RETURNING role_key
            "#,
        )
        .bind(target.as_uuid())
        .bind(change.role_key)
        .fetch_optional(&mut *transaction)
        .await?;

        if removed.is_none() {
            return Err(AccountError::RoleNotAssigned);
        }

        if change.role_key == SECURITY_ADMIN_ROLE
            && active_security_admins(&mut transaction).await? == 0
        {
            drop(transaction);

            self.record_refusal(
                actor,
                AUDIT_ROLE_REVOKED,
                target,
                json!({ "role_key": change.role_key, "rule": "last_security_admin" }),
                meta,
            )
            .await?;

            return Err(AccountError::LastSecurityAdmin);
        }

        let mut event = audit_event(
            ActorKind::Staff,
            Some(actor.user_id()),
            AUDIT_ROLE_REVOKED,
            target,
            AuditOutcome::Success,
            &meta.request_id,
        );

        event.reason = Some(change.reason.as_str().to_owned());
        event.changes_redacted = Some(json!({ "role_key": change.role_key }));

        audit::append(&mut transaction, &event).await?;

        let roles = load_staff_roles(&mut transaction, target).await?;

        complete(&mut transaction, &scope, change.idempotency_key, &roles).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: roles,
            replayed: false,
        })
    }

    /// Revokes every session of another staff account.
    pub async fn revoke_staff_sessions(
        &self,
        actor: &ActorContext,
        target: UserId,
        reason: &ActionReason,
        idempotency_key: &IdempotencyKey,
        meta: &RequestMeta,
    ) -> Result<Idempotent<StaffSessionsRevoked>, AccountError> {
        self.authorize(actor, Permission::IAM_STAFF_SESSIONS_REVOKE, meta)
            .await?;

        self.require_recent_authentication(actor)?;

        if target == actor.user_id() {
            self.record_refusal(
                actor,
                AUDIT_STAFF_SESSIONS_REVOKED,
                target,
                json!({ "rule": "self_action" }),
                meta,
            )
            .await?;

            return Err(AccountError::SelfAction);
        }

        let mut transaction = self.inner.pool.begin().await?;

        let scope = idempotency_scope(
            actor,
            &format!("POST /admin/users/{target}/sessions/revoke-all"),
        );

        if let Some(replayed) =
            reserve(&mut transaction, &scope, idempotency_key, reason.as_str()).await?
        {
            return Ok(replayed);
        }

        // Any staff state: a suspended account may still hold sessions.
        lock_staff(&mut transaction, target).await?;

        let revoked_sessions =
            revoke_user_sessions(&mut transaction, target, RevocationReason::AdminRevoked).await?;

        let mut event = audit_event(
            ActorKind::Staff,
            Some(actor.user_id()),
            AUDIT_STAFF_SESSIONS_REVOKED,
            target,
            AuditOutcome::Success,
            &meta.request_id,
        );

        event.reason = Some(reason.as_str().to_owned());
        event.changes_redacted = Some(json!({ "revoked_sessions": revoked_sessions }));

        audit::append(&mut transaction, &event).await?;

        let result = StaffSessionsRevoked {
            user_id: target.as_uuid(),
            revoked_sessions,
        };

        complete(&mut transaction, &scope, idempotency_key, &result).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: result,
            replayed: false,
        })
    }

    /// Opens a role-change transaction: global lock, then the actor's
    /// permission is checked again under the lock (it may have been
    /// removed by a concurrent change).
    async fn begin_role_command(
        &self,
        actor: &ActorContext,
        permission: Permission,
        meta: &RequestMeta,
    ) -> Result<Transaction<'static, Postgres>, AccountError> {
        let mut transaction = self.inner.pool.begin().await?;

        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ROLE_CHANGES_LOCK)
            .execute(&mut *transaction)
            .await?;

        if !has_permission(&mut transaction, actor, permission).await? {
            drop(transaction);

            self.record_authorization_denial(actor, permission, meta)
                .await?;

            return Err(AccountError::Forbidden);
        }

        Ok(transaction)
    }
}

/// Scope of an idempotency key: principal, method, route and target.
pub(crate) fn idempotency_scope(actor: &ActorContext, route: &str) -> String {
    format!("{}:{route}", actor.user_id())
}

/// Reserves the key; returns the earlier response on a replay.
pub(crate) async fn reserve<T: DeserializeOwned>(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: &IdempotencyKey,
    request: &str,
) -> Result<Option<Idempotent<T>>, AccountError> {
    let decision = idempotency::reserve(
        transaction,
        scope,
        key.as_str(),
        &sha256(request.as_bytes()),
    )
    .await?;

    match decision {
        IdempotencyDecision::New => Ok(None),

        IdempotencyDecision::Replay { body, .. } => {
            let value = serde_json::from_value(body).map_err(|_| AccountError::Serialization)?;

            Ok(Some(Idempotent {
                value,
                replayed: true,
            }))
        }

        IdempotencyDecision::Conflict | IdempotencyDecision::Expired => {
            Err(AccountError::IdempotencyConflict)
        }

        IdempotencyDecision::InProgress => Err(AccountError::RequestInProgress),
    }
}

/// Stores the response of a successful command (status 200).
pub(crate) async fn complete<T: Serialize>(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: &IdempotencyKey,
    response: &T,
) -> Result<(), AccountError> {
    let body = serde_json::to_value(response).map_err(|_| AccountError::Serialization)?;

    if idempotency::complete(transaction, scope, key.as_str(), 200, &body).await? {
        Ok(())
    } else {
        Err(AccountError::RequestInProgress)
    }
}

/// Locks a staff account; `NotFound` for unknown and customer accounts.
async fn lock_staff(
    transaction: &mut Transaction<'_, Postgres>,
    target: UserId,
) -> Result<UserStatus, AccountError> {
    let status = sqlx::query_scalar::<_, String>(
        r#"
        SELECT status
        FROM iam.users
        WHERE id = $1
            AND account_type = 'STAFF'
        FOR UPDATE
        "#,
    )
    .bind(target.as_uuid())
    .fetch_optional(&mut **transaction)
    .await?;

    status
        .as_deref()
        .and_then(UserStatus::from_database)
        .ok_or(AccountError::NotFound)
}

/// Locks a staff account whose roles may change (pending or active).
async fn lock_modifiable_staff(
    transaction: &mut Transaction<'_, Postgres>,
    target: UserId,
) -> Result<(), AccountError> {
    match lock_staff(transaction, target).await? {
        UserStatus::PendingVerification | UserStatus::Active => Ok(()),
        _ => Err(AccountError::InvalidState),
    }
}

/// Active staff accounts holding SECURITY_ADMIN with an active factor.
async fn active_security_admins(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<i64, AccountError> {
    Ok(sqlx::query_scalar::<_, i64>(
        r#"
        SELECT count(*)
        FROM iam.user_roles assignment
        JOIN iam.users account ON account.id = assignment.user_id
        WHERE assignment.role_key = $1
            AND account.account_type = 'STAFF'
            AND account.status = 'ACTIVE'
            AND EXISTS (
                SELECT 1
                FROM iam.mfa_credentials factor
                WHERE factor.user_id = account.id
                    AND factor.status = 'ACTIVE'
            )
        "#,
    )
    .bind(SECURITY_ADMIN_ROLE)
    .fetch_one(&mut **transaction)
    .await?)
}

async fn load_staff_roles(
    connection: &mut PgConnection,
    target: UserId,
) -> Result<StaffRoles, AccountError> {
    let rows = sqlx::query_as::<_, AssignmentRow>(
        r#"
        SELECT
            assignment.role_key,
            role.label,
            assignment.assigned_at,
            assignment.assigned_by,
            assignment.reason
        FROM iam.user_roles assignment
        JOIN iam.roles role ON role.key = assignment.role_key
        WHERE assignment.user_id = $1
        ORDER BY assignment.role_key
        "#,
    )
    .bind(target.as_uuid())
    .fetch_all(&mut *connection)
    .await?;

    Ok(StaffRoles {
        user_id: target.as_uuid(),
        roles: rows
            .into_iter()
            .map(
                |(role_key, label, assigned_at, assigned_by, reason)| RoleAssignment {
                    role_key,
                    label,
                    assigned_at,
                    assigned_by,
                    reason,
                },
            )
            .collect(),
    })
}
