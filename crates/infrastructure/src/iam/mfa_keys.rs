//! Re-encryption of TOTP secrets before an MFA key rotation.
//!
//! TOTP secrets live as long as the factor: an MFA key can only be
//! removed once no secret is encrypted with it any more. The operator
//! adds the new key as active key, runs the re-encryption, checks the
//! key usage, then removes the old key.
//!
//! The API role cannot rewrite a secret: these functions run with the
//! schema owner role (`database::connect_maintenance`).

use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use super::staff::TOTP_SECRET_LABEL;
use crate::crypto::{CryptoError, EnvelopeKeyring, MFA_SECRET_AAD_CONTEXT};

/// Secrets re-encrypted per transaction.
const BATCH_SIZE: i64 = 100;

/// Number of TOTP secrets encrypted with one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfaKeyUsage {
    pub key_id: String,
    pub secrets: i64,
}

#[derive(Debug, Error)]
pub enum MfaReencryptionError {
    #[error("the keyring is not an MFA keyring")]
    WrongKeyring,

    #[error("a secret is encrypted with key {0}, which is not configured")]
    MissingKey(String),

    #[error("a stored secret cannot be decrypted")]
    Corrupted,

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

type SecretRow = (Uuid, String, Vec<u8>, Vec<u8>);

/// Counts TOTP secrets per key, every status included: a revoked
/// factor still holds a ciphertext.
pub async fn mfa_key_usage(pool: &PgPool) -> Result<Vec<MfaKeyUsage>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, i64)>(
        r#"
        SELECT secret_key_id, count(*)
        FROM iam.mfa_credentials
        WHERE kind = 'TOTP'
        GROUP BY secret_key_id
        ORDER BY secret_key_id
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(key_id, secrets)| MfaKeyUsage { key_id, secrets })
        .collect())
}

/// Re-encrypts every TOTP secret with the active key of `keyring`.
///
/// Each batch runs in a transaction holding row locks: a concurrent
/// sign-in waits a few milliseconds and reads either the old or the new
/// ciphertext, both valid while the old key stays configured in the
/// API. Returns the number of secrets re-encrypted.
pub async fn reencrypt_mfa_secrets(
    pool: &PgPool,
    keyring: &EnvelopeKeyring,
) -> Result<u64, MfaReencryptionError> {
    if keyring.aad_context() != MFA_SECRET_AAD_CONTEXT {
        return Err(MfaReencryptionError::WrongKeyring);
    }

    let mut reencrypted = 0;

    loop {
        let mut transaction = pool.begin().await?;

        let rows = sqlx::query_as::<_, SecretRow>(
            r#"
            SELECT id, secret_key_id, secret_nonce, secret_ciphertext
            FROM iam.mfa_credentials
            WHERE kind = 'TOTP'
                AND secret_key_id <> $1
            ORDER BY id
            LIMIT $2
            FOR UPDATE
            "#,
        )
        .bind(keyring.active_key_id())
        .bind(BATCH_SIZE)
        .fetch_all(&mut *transaction)
        .await?;

        if rows.is_empty() {
            transaction.commit().await?;

            return Ok(reencrypted);
        }

        for (id, key_id, nonce, ciphertext) in rows {
            let secret = keyring
                .open(id, TOTP_SECRET_LABEL, &key_id, &nonce, &ciphertext)
                .map_err(|error| match error {
                    CryptoError::UnknownKey => MfaReencryptionError::MissingKey(key_id.clone()),
                    _ => MfaReencryptionError::Corrupted,
                })?;

            let sealed = keyring.seal(id, TOTP_SECRET_LABEL, &secret)?;

            sqlx::query(
                r#"
                UPDATE iam.mfa_credentials
                SET secret_key_id = $2,
                    secret_nonce = $3,
                    secret_ciphertext = $4
                WHERE id = $1
                "#,
            )
            .bind(id)
            .bind(&sealed.key_id)
            .bind(&sealed.nonce[..])
            .bind(&sealed.ciphertext)
            .execute(&mut *transaction)
            .await?;

            reencrypted += 1;
        }

        transaction.commit().await?;
    }
}
