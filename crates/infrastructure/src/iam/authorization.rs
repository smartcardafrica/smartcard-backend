//! Staff authorization: permission checks against the role catalog.
//!
//! `allow = valid MFA staff session ∧ active staff account ∧ a staff
//! role granting the permission`. Roles are never shortcuts: code asks
//! for a permission (`Permission`), PostgreSQL says which roles grant it.

use serde_json::{Value, json};
use smartcard_application::{
    audit::{ActorKind, AuditEvent, AuditOutcome},
    iam::{AUDIT_AUTHORIZATION_DENIED, AUDIT_RESOURCE_PERMISSION},
};
use smartcard_domain::{
    iam::{AuthLevel, Permission, SessionAudience},
    identifiers::{EventId, UserId},
};
use sqlx::PgConnection;

use super::{
    accounts::{AccountError, IamAccounts, audit_event},
    sessions::{ActorContext, RequestMeta},
};
use crate::audit;

impl IamAccounts {
    /// Fails with `Forbidden` unless the staff member holds `permission`.
    ///
    /// Evaluated from PostgreSQL at every request: a removed role takes
    /// effect immediately, without waiting for the session to end.
    /// Refusals are audited (permission key only).
    pub async fn authorize(
        &self,
        actor: &ActorContext,
        permission: Permission,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let mut connection = self.inner.pool.acquire().await?;

        if has_permission(&mut connection, actor, permission).await? {
            return Ok(());
        }

        drop(connection);

        self.record_authorization_denial(actor, permission, meta)
            .await?;

        Err(AccountError::Forbidden)
    }

    /// Audits a missing permission in its own transaction.
    pub(super) async fn record_authorization_denial(
        &self,
        actor: &ActorContext,
        permission: Permission,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let event = AuditEvent {
            id: EventId::generate(),
            actor_id: Some(actor.user_id().as_uuid()),
            actor_kind: ActorKind::Staff,
            action: AUDIT_AUTHORIZATION_DENIED.to_owned(),
            resource_type: AUDIT_RESOURCE_PERMISSION.to_owned(),
            resource_id: None,
            outcome: AuditOutcome::Denied,
            reason: None,
            request_id: meta.request_id.clone(),
            changes_redacted: Some(json!({ "permission": permission.as_str() })),
        };

        let mut transaction = self.inner.pool.begin().await?;

        audit::append(&mut transaction, &event).await?;

        transaction.commit().await?;

        Ok(())
    }

    /// Audits an action refused by a business rule (own account, last
    /// security administrator) in its own transaction: the transaction
    /// of the refused action is rolled back.
    pub(super) async fn record_refusal(
        &self,
        actor: &ActorContext,
        action: &str,
        target: UserId,
        details: Value,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let mut event = audit_event(
            ActorKind::Staff,
            Some(actor.user_id()),
            action,
            target,
            AuditOutcome::Denied,
            &meta.request_id,
        );

        event.changes_redacted = Some(details);

        let mut transaction = self.inner.pool.begin().await?;

        audit::append(&mut transaction, &event).await?;

        transaction.commit().await?;

        Ok(())
    }
}

/// Reports whether the actor currently holds `permission`.
///
/// Runs on any connection, including inside the transaction of the
/// action it protects (after its locks).
pub(super) async fn has_permission(
    connection: &mut PgConnection,
    actor: &ActorContext,
    permission: Permission,
) -> Result<bool, AccountError> {
    // Staff permissions only exist in MFA staff sessions.
    if actor.audience() != SessionAudience::StaffWeb || actor.auth_level() != AuthLevel::Mfa {
        return Ok(false);
    }

    let allowed = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1
            FROM iam.users account
            JOIN iam.user_roles assignment ON assignment.user_id = account.id
            JOIN iam.roles role ON role.key = assignment.role_key
            JOIN iam.role_permissions granted ON granted.role_key = role.key
            WHERE account.id = $1
                AND account.account_type = 'STAFF'
                AND account.status = 'ACTIVE'
                AND role.is_staff
                AND granted.permission_key = $2
        )
        "#,
    )
    .bind(actor.user_id().as_uuid())
    .bind(permission.as_str())
    .fetch_one(&mut *connection)
    .await?;

    Ok(allowed)
}
