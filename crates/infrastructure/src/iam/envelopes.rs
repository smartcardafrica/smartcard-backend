//! Storage of encrypted transactional email envelopes.
//!
//! The API can only insert envelopes. The worker can only read and
//! delete them. Envelopes are deleted as soon as they are delivered.

use std::time::Duration;

use smartcard_domain::identifiers::EmailEnvelopeId;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::crypto::SealedEnvelope;

/// An envelope as loaded by the worker.
pub struct StoredEnvelope {
    pub id: EmailEnvelopeId,
    pub template: String,
    pub key_id: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub expired: bool,
}

type EnvelopeRow = (Uuid, String, String, Vec<u8>, Vec<u8>, bool);

/// Inserts an envelope in the caller-owned transaction.
pub async fn insert(
    transaction: &mut Transaction<'_, Postgres>,
    id: EmailEnvelopeId,
    template: &str,
    sealed: &SealedEnvelope,
    ttl: Duration,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO iam.email_envelopes (
            id,
            template,
            key_id,
            nonce,
            ciphertext,
            expires_at
        )
        VALUES (
            $1, $2, $3, $4, $5,
            clock_timestamp() + make_interval(secs => $6::double precision)
        )
        "#,
    )
    .bind(id.as_uuid())
    .bind(template)
    .bind(&sealed.key_id)
    .bind(&sealed.nonce[..])
    .bind(&sealed.ciphertext)
    .bind(ttl.as_secs_f64())
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

/// Loads an envelope, reporting whether it has expired.
pub async fn load(
    pool: &PgPool,
    id: EmailEnvelopeId,
) -> Result<Option<StoredEnvelope>, sqlx::Error> {
    let row = sqlx::query_as::<_, EnvelopeRow>(
        r#"
        SELECT
            id,
            template,
            key_id,
            nonce,
            ciphertext,
            expires_at <= clock_timestamp()
        FROM iam.email_envelopes
        WHERE id = $1
        "#,
    )
    .bind(id.as_uuid())
    .fetch_optional(pool)
    .await?;

    Ok(row.map(
        |(id, template, key_id, nonce, ciphertext, expired)| StoredEnvelope {
            id: EmailEnvelopeId::from_uuid(id),
            template,
            key_id,
            nonce,
            ciphertext,
            expired,
        },
    ))
}

/// Deletes a delivered or undeliverable envelope.
pub async fn delete(pool: &PgPool, id: EmailEnvelopeId) -> Result<bool, sqlx::Error> {
    let result = sqlx::query("DELETE FROM iam.email_envelopes WHERE id = $1")
        .bind(id.as_uuid())
        .execute(pool)
        .await?;

    Ok(result.rows_affected() == 1)
}
