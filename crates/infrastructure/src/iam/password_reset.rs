//! Password reset by email link.

use smartcard_application::{
    audit::{ActorKind, AuditOutcome},
    iam::{
        AUDIT_PASSWORD_RESET_COMPLETED, AUDIT_PASSWORD_RESET_ISSUED, EmailEnvelopeContent,
        EmailTemplate,
    },
};
use smartcard_domain::{
    iam::{ChallengePurpose, EmailAddress, Password, RevocationReason, UserStatus},
    identifiers::UserId,
};
use uuid::Uuid;

use super::{
    accounts::{AccountError, IamAccounts, audit_event, issue_challenge, lock_customer_by_email},
    sessions::{RequestMeta, password_changed_email, revoke_user_sessions},
};
use crate::{audit, crypto::SecretToken};

const RESET_REQUEST_SCOPE: &str = "iam.password_reset.request.email";

impl IamAccounts {
    /// Sends a reset link to an active account.
    ///
    /// Unknown, pending and blocked addresses are silently ignored: the
    /// caller always returns the same generic response.
    pub async fn request_password_reset(
        &self,
        email: &EmailAddress,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let settings = &self.inner.settings;

        self.enforce_limit(RESET_REQUEST_SCOPE, email, settings.password_reset_limit)
            .await?;

        let mut transaction = self.inner.pool.begin().await?;

        let Some((id, status, display_name)) =
            lock_customer_by_email(&mut transaction, email).await?
        else {
            transaction.commit().await?;
            return Ok(());
        };

        if UserStatus::from_database(&status) != Some(UserStatus::Active) {
            transaction.commit().await?;
            return Ok(());
        }

        let user_id = UserId::from_uuid(id);

        let token = issue_challenge(
            &mut transaction,
            user_id,
            ChallengePurpose::PasswordReset,
            settings.password_reset_ttl,
        )
        .await?;

        // Same fragment-based link as email verification (decision 6).
        let action_url = format!(
            "{}/reset-password#token={}",
            settings.web_public_base_url,
            token.expose_secret()
        );

        self.queue_email(
            &mut transaction,
            EmailEnvelopeContent {
                template: EmailTemplate::PasswordReset,
                recipient: email.as_str().to_owned(),
                display_name,
                action_url: Some(action_url),
                expires_in_hours: None,
                expires_in_minutes: Some(
                    u32::try_from(settings.password_reset_ttl.as_secs() / 60).unwrap_or(u32::MAX),
                ),
            },
        )
        .await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::System,
                None,
                AUDIT_PASSWORD_RESET_ISSUED,
                user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }

    /// Replaces the password with a reset token.
    ///
    /// The token is consumed atomically, every session is revoked and the
    /// owner is notified. The user is not signed in automatically.
    pub async fn confirm_password_reset(
        &self,
        token: &SecretToken,
        new_password: String,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let inner = &self.inner;
        let digest = token.digest();

        // Read without locking: the policy check and Argon2id run
        // outside the transaction. Consumption below is atomic.
        let pending = sqlx::query_as::<_, (Uuid, Option<String>, Option<String>)>(
            r#"
            SELECT challenge.user_id, account.email_normalized, account.display_name
            FROM iam.auth_challenges challenge
            JOIN iam.users account ON account.id = challenge.user_id
            WHERE challenge.token_digest = $1
                AND challenge.purpose = $2
                AND challenge.consumed_at IS NULL
                AND challenge.revoked_at IS NULL
                AND challenge.expires_at > clock_timestamp()
                AND account.status = 'ACTIVE'
            "#,
        )
        .bind(&digest[..])
        .bind(ChallengePurpose::PasswordReset.as_str())
        .fetch_optional(&inner.pool)
        .await?;

        let Some((user_id, Some(email), display_name)) = pending else {
            return Err(AccountError::InvalidChallenge);
        };

        let email = EmailAddress::parse(&email).map_err(|_| AccountError::InvalidChallenge)?;

        let new_password =
            Password::new(new_password, &email).map_err(AccountError::WeakPassword)?;

        let new_hash = inner.hasher.hash(&new_password).await?;

        let mut transaction = inner.pool.begin().await?;

        let consumed = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.auth_challenges
            SET consumed_at = clock_timestamp()
            WHERE token_digest = $1
                AND purpose = $2
                AND consumed_at IS NULL
                AND revoked_at IS NULL
                AND expires_at > clock_timestamp()
            RETURNING user_id
            "#,
        )
        .bind(&digest[..])
        .bind(ChallengePurpose::PasswordReset.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        if consumed != Some(user_id) {
            return Err(AccountError::InvalidChallenge);
        }

        let updated = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.users
            SET password_hash = $2,
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE id = $1
                AND status = 'ACTIVE'
            RETURNING id
            "#,
        )
        .bind(user_id)
        .bind(&new_hash)
        .fetch_optional(&mut *transaction)
        .await?;

        if updated.is_none() {
            return Err(AccountError::InvalidChallenge);
        }

        let user_id = UserId::from_uuid(user_id);

        revoke_user_sessions(&mut transaction, user_id, RevocationReason::PasswordReset).await?;

        self.queue_email(
            &mut transaction,
            password_changed_email(&email, display_name),
        )
        .await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::User,
                Some(user_id),
                AUDIT_PASSWORD_RESET_COMPLETED,
                user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }
}
