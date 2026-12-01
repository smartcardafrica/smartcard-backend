use smartcard_application::audit::AuditEvent;

use sqlx::{Postgres, Transaction};

/// Appends an audit event to the caller-owned transaction.
pub async fn append(
    transaction: &mut Transaction<'_, Postgres>,
    event: &AuditEvent,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO operations.audit_events (
            id,
            actor_id,
            actor_kind,
            action,
            resource_type,
            resource_id,
            outcome,
            reason,
            request_id,
            changes_redacted
        )
        VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, $8, $9, $10
        )
        "#,
    )
    .bind(event.id.as_uuid())
    .bind(event.actor_id)
    .bind(event.actor_kind.as_str())
    .bind(&event.action)
    .bind(&event.resource_type)
    .bind(event.resource_id)
    .bind(event.outcome.as_str())
    .bind(event.reason.as_deref())
    .bind(&event.request_id)
    .bind(event.changes_redacted.as_ref())
    .execute(&mut **transaction)
    .await?;

    Ok(())
}
