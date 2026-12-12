//! Account registration and email verification use cases.

use anyhow::ensure;
use smartcard_application::{
    audit::{ActorKind, AuditEvent, AuditOutcome},
    iam::{
        AUDIT_EMAIL_VERIFICATION_ISSUED, AUDIT_EMAIL_VERIFIED, AUDIT_REGISTRATION_EXISTING_ACCOUNT,
        AUDIT_RESOURCE_USER, AUDIT_USER_REGISTERED, EMAIL_REQUESTED_EVENT, EmailEnvelopeContent,
        EmailTemplate, email_requested_payload,
    },
    outbox::OutboxEvent,
};
use smartcard_domain::{
    iam::{
        ChallengePurpose, DisplayName, EmailAddress, Password, PasswordPolicyError,
        SessionAudience, UserStatus,
    },
    identifiers::{AuthChallengeId, EmailEnvelopeId, EventId, UserId},
};
use sqlx::{PgPool, Postgres, Transaction};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

use super::{
    envelopes,
    rate_limit::{self, RateLimitPolicy},
};
use crate::{
    audit,
    crypto::{CryptoError, EnvelopeKeyring, LookupKey, MFA_SECRET_AAD_CONTEXT, SecretToken},
    outbox,
    password::{Argon2idHasher, PasswordHashingError},
};

const REGISTER_LIMIT_SCOPE: &str = "iam.register.email";
const RESEND_LIMIT_SCOPE: &str = "iam.email_verification.resend.email";

/// Business settings of the account use cases.
#[derive(Debug, Clone)]
pub struct AccountSettings {
    /// Public origin of the web application, without trailing slash.
    pub web_public_base_url: String,

    pub email_verification_ttl: Duration,
    pub email_envelope_ttl: Duration,

    pub registration_limit: RateLimitPolicy,
    pub resend_limit: RateLimitPolicy,

    /// Customer web sessions: inactivity and absolute lifetimes.
    pub session_idle_ttl: Duration,
    pub session_absolute_ttl: Duration,

    pub password_reset_ttl: Duration,

    /// Failed sign-ins per address and client IP.
    pub login_account_ip_limit: RateLimitPolicy,

    /// Failed sign-ins per address from any IP (distributed guessing).
    pub login_account_limit: RateLimitPolicy,

    pub password_reset_limit: RateLimitPolicy,

    /// Failed current-password confirmations per account.
    pub reauth_limit: RateLimitPolicy,

    /// Public origin of the administration application (staff links).
    pub admin_web_public_base_url: String,

    /// Staff web sessions: short lifetimes, no "remember me".
    pub staff_session_idle_ttl: Duration,
    pub staff_session_absolute_ttl: Duration,

    /// Validity of a staff enrollment link.
    pub staff_enrollment_ttl: Duration,

    /// Validity of the second sign-in step after the password.
    pub mfa_challenge_ttl: Duration,

    /// Failed second-factor verifications per account.
    pub mfa_limit: RateLimitPolicy,

    /// Maximum age of the last authentication for sensitive actions.
    pub reauth_max_age: Duration,
}

impl AccountSettings {
    pub fn for_testing() -> Self {
        const MINUTE: Duration = Duration::from_secs(60);
        const HOUR: Duration = Duration::from_secs(60 * 60);

        Self {
            web_public_base_url: "http://localhost:3000".to_owned(),
            email_verification_ttl: 24 * HOUR,
            email_envelope_ttl: HOUR,
            registration_limit: RateLimitPolicy {
                max_hits: 5,
                window: HOUR,
            },
            resend_limit: RateLimitPolicy {
                max_hits: 3,
                window: HOUR,
            },
            session_idle_ttl: 24 * HOUR,
            session_absolute_ttl: 7 * 24 * HOUR,
            password_reset_ttl: 30 * MINUTE,
            login_account_ip_limit: RateLimitPolicy {
                max_hits: 5,
                window: 15 * MINUTE,
            },
            login_account_limit: RateLimitPolicy {
                max_hits: 20,
                window: 15 * MINUTE,
            },
            password_reset_limit: RateLimitPolicy {
                max_hits: 3,
                window: 15 * MINUTE,
            },
            reauth_limit: RateLimitPolicy {
                max_hits: 5,
                window: 15 * MINUTE,
            },

            admin_web_public_base_url: "http://localhost:3001".to_owned(),
            staff_session_idle_ttl: 15 * MINUTE,
            staff_session_absolute_ttl: 8 * HOUR,
            staff_enrollment_ttl: 24 * HOUR,
            mfa_challenge_ttl: 5 * MINUTE,
            mfa_limit: RateLimitPolicy {
                max_hits: 5,
                window: 5 * MINUTE,
            },
            reauth_max_age: 5 * MINUTE,
        }
    }

    /// Inactivity and absolute lifetimes of a session audience.
    pub(super) fn session_ttls(&self, audience: SessionAudience) -> (Duration, Duration) {
        match audience {
            SessionAudience::CustomerWeb => (self.session_idle_ttl, self.session_absolute_ttl),
            SessionAudience::StaffWeb => {
                (self.staff_session_idle_ttl, self.staff_session_absolute_ttl)
            }
        }
    }

    fn verification_ttl_hours(&self) -> u32 {
        u32::try_from(self.email_verification_ttl.as_secs() / 3600).unwrap_or(u32::MAX)
    }
}

/// Input of the registration use case, already validated by the domain.
#[derive(Debug)]
pub struct RegisterUser {
    pub email: EmailAddress,
    pub password: Password,
    pub display_name: DisplayName,
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("the challenge is invalid or expired")]
    InvalidChallenge,

    #[error("the credentials are invalid")]
    InvalidCredentials,

    #[error("the email address is not verified")]
    EmailNotVerified,

    #[error("the session is missing, expired or revoked")]
    SessionInvalid,

    #[error("the current password is incorrect")]
    ReauthenticationFailed,

    #[error("the resource was not found")]
    NotFound,

    #[error("the new password does not satisfy the policy")]
    WeakPassword(PasswordPolicyError),

    #[error("the second-factor code is invalid")]
    InvalidMfaCode,

    #[error("a recent authentication is required")]
    ReauthenticationRequired,

    #[error("the email address is already used by an account")]
    EmailAlreadyUsed,

    #[error("the roles are unknown or not assignable to staff")]
    InvalidRoles,

    #[error("the staff member lacks the required permission")]
    Forbidden,

    #[error("staff members cannot target their own account")]
    SelfAction,

    #[error("the last active security administrator cannot lose the role")]
    LastSecurityAdmin,

    #[error("the role is already assigned")]
    RoleAlreadyAssigned,

    #[error("the role is not assigned")]
    RoleNotAssigned,

    #[error("the account state does not allow this operation")]
    InvalidState,

    #[error("the idempotency key was used for another request or has expired")]
    IdempotencyConflict,

    #[error("a request with the same idempotency key is in progress")]
    RequestInProgress,

    #[error("rate limit exceeded")]
    RateLimited { retry_after: Duration },

    #[error("password hashing failed")]
    PasswordHashing(#[from] PasswordHashingError),

    #[error("cryptographic operation failed")]
    Crypto(#[from] CryptoError),

    #[error("envelope serialization failed")]
    Serialization,

    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
}

/// Registration, email verification and verification resend.
///
/// Every operation writes its business rows, audit event and outbox
/// event in one PostgreSQL transaction. Emails are sent by the worker
/// after commit, never inside the HTTP request.
#[derive(Clone)]
pub struct IamAccounts {
    pub(super) inner: Arc<IamAccountsInner>,
}

pub(super) struct IamAccountsInner {
    pub(super) pool: PgPool,
    pub(super) hasher: Argon2idHasher,
    pub(super) envelope_keyring: EnvelopeKeyring,
    pub(super) lookup_key: LookupKey,
    pub(super) settings: AccountSettings,
    pub(super) mfa_keyring: EnvelopeKeyring,
}

pub(super) type ExistingUserRow = (Uuid, String, Option<String>);

impl IamAccounts {
    /// Builds the IAM service.
    ///
    /// Refuses an MFA keyring that is not the dedicated one: TOTP secrets
    /// encrypted with the email envelope keys would be readable with a
    /// worker key and lost at the next envelope key rotation.
    pub fn new(
        pool: PgPool,
        hasher: Argon2idHasher,
        envelope_keyring: EnvelopeKeyring,
        mfa_keyring: EnvelopeKeyring,
        lookup_key: LookupKey,
        settings: AccountSettings,
    ) -> anyhow::Result<Self> {
        ensure!(
            mfa_keyring.aad_context() == MFA_SECRET_AAD_CONTEXT,
            "The MFA keyring must use the MFA secret context"
        );

        ensure!(
            !mfa_keyring.shares_key_with(&envelope_keyring),
            "The MFA keyring must not share keys with the envelope keyring"
        );

        Ok(Self {
            inner: Arc::new(IamAccountsInner {
                pool,
                hasher,
                envelope_keyring,
                mfa_keyring,
                lookup_key,
                settings,
            }),
        })
    }

    /// Registers an account without revealing whether it already exists.
    ///
    /// - new address: creates a pending account and sends a verification link;
    /// - pending account: replaces its credentials with this registration
    ///   and sends a new link (the latest registration wins, older links
    ///   are revoked);
    /// - active account: notifies the owner, changes nothing;
    /// - other states: changes nothing.
    ///
    /// The caller always returns the same generic response.
    pub async fn register(
        &self,
        command: RegisterUser,
        request_id: &str,
    ) -> Result<(), AccountError> {
        let inner = &self.inner;

        self.enforce_limit(
            REGISTER_LIMIT_SCOPE,
            &command.email,
            inner.settings.registration_limit,
        )
        .await?;

        // Hash in every branch so response time does not reveal
        // whether the address is already registered.
        let password_hash = inner.hasher.hash(&command.password).await?;

        let mut transaction = inner.pool.begin().await?;

        let user_id = UserId::generate();

        let inserted = sqlx::query_scalar::<_, Uuid>(
            r#"
            INSERT INTO iam.users (
                id,
                email_normalized,
                password_hash,
                display_name,
                status
            )
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (email_normalized) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(command.email.as_str())
        .bind(&password_hash)
        .bind(command.display_name.as_str())
        .bind(UserStatus::PendingVerification.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        if inserted.is_some() {
            self.issue_verification(
                &mut transaction,
                user_id,
                &command.email,
                command.display_name.as_str(),
                request_id,
            )
            .await?;

            audit::append(
                &mut transaction,
                &audit_event(
                    ActorKind::User,
                    Some(user_id),
                    AUDIT_USER_REGISTERED,
                    user_id,
                    AuditOutcome::Success,
                    request_id,
                ),
            )
            .await?;
        } else {
            self.register_existing(&mut transaction, &command, &password_hash, request_id)
                .await?;
        }

        transaction.commit().await?;

        Ok(())
    }

    async fn register_existing(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        command: &RegisterUser,
        password_hash: &str,
        request_id: &str,
    ) -> Result<(), AccountError> {
        let Some((id, status, display_name)) =
            lock_customer_by_email(transaction, &command.email).await?
        else {
            // Staff address (invisible to customer flows) or a row that
            // disappeared concurrently: nothing to do, same response.
            return Ok(());
        };

        let user_id = UserId::from_uuid(id);

        match UserStatus::from_database(&status) {
            Some(UserStatus::PendingVerification) => {
                sqlx::query(
                    r#"
                    UPDATE iam.users
                    SET password_hash = $2,
                        display_name = $3,
                        version = version + 1,
                        updated_at = clock_timestamp()
                    WHERE id = $1
                        AND status = 'PENDING_VERIFICATION'
                    "#,
                )
                .bind(id)
                .bind(password_hash)
                .bind(command.display_name.as_str())
                .execute(&mut **transaction)
                .await?;

                self.issue_verification(
                    transaction,
                    user_id,
                    &command.email,
                    command.display_name.as_str(),
                    request_id,
                )
                .await?;
            }

            Some(UserStatus::Active) => {
                self.queue_email(
                    transaction,
                    EmailEnvelopeContent {
                        template: EmailTemplate::AccountAlreadyExists,
                        recipient: command.email.as_str().to_owned(),
                        display_name,
                        action_url: None,
                        expires_in_hours: None,
                        expires_in_minutes: None,
                    },
                )
                .await?;
            }

            _ => {}
        }

        audit::append(
            transaction,
            &audit_event(
                ActorKind::System,
                None,
                AUDIT_REGISTRATION_EXISTING_ACCOUNT,
                user_id,
                AuditOutcome::Denied,
                request_id,
            ),
        )
        .await?;

        Ok(())
    }

    /// Consumes an email verification token and activates the account.
    ///
    /// Unknown, expired, revoked and already used tokens produce the
    /// same error.
    pub async fn verify_email(
        &self,
        token: &SecretToken,
        request_id: &str,
    ) -> Result<(), AccountError> {
        let mut transaction = self.inner.pool.begin().await?;

        // The row lock makes concurrent submissions of the same token
        // serialize: only the first one sees `consumed_at IS NULL`.
        let challenge = sqlx::query_scalar::<_, Uuid>(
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
        .bind(&token.digest()[..])
        .bind(ChallengePurpose::EmailVerification.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        let Some(user_id) = challenge else {
            return Err(AccountError::InvalidChallenge);
        };

        let activated = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.users
            SET status = 'ACTIVE',
                email_verified_at = clock_timestamp(),
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE id = $1
                AND status = 'PENDING_VERIFICATION'
            RETURNING id
            "#,
        )
        .bind(user_id)
        .fetch_optional(&mut *transaction)
        .await?;

        if activated.is_none() {
            // Dropping the transaction rolls back the consumption.
            return Err(AccountError::InvalidChallenge);
        }

        let user_id = UserId::from_uuid(user_id);

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::User,
                Some(user_id),
                AUDIT_EMAIL_VERIFIED,
                user_id,
                AuditOutcome::Success,
                request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }

    /// Sends a new verification link to a pending account.
    ///
    /// Unknown and non-pending addresses are silently ignored.
    pub async fn resend_verification(
        &self,
        email: &EmailAddress,
        request_id: &str,
    ) -> Result<(), AccountError> {
        self.enforce_limit(RESEND_LIMIT_SCOPE, email, self.inner.settings.resend_limit)
            .await?;

        let mut transaction = self.inner.pool.begin().await?;

        let Some((id, status, display_name)) =
            lock_customer_by_email(&mut transaction, email).await?
        else {
            transaction.commit().await?;
            return Ok(());
        };

        if UserStatus::from_database(&status) == Some(UserStatus::PendingVerification) {
            let user_id = UserId::from_uuid(id);

            self.issue_verification(
                &mut transaction,
                user_id,
                email,
                display_name.as_deref().unwrap_or_default(),
                request_id,
            )
            .await?;
        }

        transaction.commit().await?;

        Ok(())
    }

    pub(super) async fn enforce_limit(
        &self,
        scope: &str,
        email: &EmailAddress,
        policy: RateLimitPolicy,
    ) -> Result<(), AccountError> {
        let key = self.inner.lookup_key.digest(scope, email.as_str());

        let decision = rate_limit::hit(&self.inner.pool, scope, &key, policy).await?;

        if decision.allowed {
            Ok(())
        } else {
            Err(AccountError::RateLimited {
                retry_after: decision.retry_after,
            })
        }
    }

    /// Revokes open verification challenges and issues a new one.
    async fn issue_verification(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: UserId,
        email: &EmailAddress,
        display_name: &str,
        request_id: &str,
    ) -> Result<(), AccountError> {
        let settings = &self.inner.settings;

        let token = issue_challenge(
            transaction,
            user_id,
            ChallengePurpose::EmailVerification,
            settings.email_verification_ttl,
        )
        .await?;

        // The token travels in the URL fragment: browsers never send
        // fragments to servers, so it cannot leak through access logs
        // or Referer headers. The web page posts it to the API.
        let action_url = format!(
            "{}/verify-email#token={}",
            settings.web_public_base_url,
            token.expose_secret()
        );

        self.queue_email(
            transaction,
            EmailEnvelopeContent {
                template: EmailTemplate::EmailVerification,
                recipient: email.as_str().to_owned(),
                display_name: (!display_name.is_empty()).then(|| display_name.to_owned()),
                action_url: Some(action_url),
                expires_in_hours: Some(settings.verification_ttl_hours()),
                expires_in_minutes: None,
            },
        )
        .await?;

        audit::append(
            transaction,
            &audit_event(
                ActorKind::System,
                None,
                AUDIT_EMAIL_VERIFICATION_ISSUED,
                user_id,
                AuditOutcome::Success,
                request_id,
            ),
        )
        .await?;

        Ok(())
    }

    /// Encrypts an email and queues its delivery in the same transaction.
    pub(super) async fn queue_email(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        content: EmailEnvelopeContent,
    ) -> Result<(), AccountError> {
        let envelope_id = EmailEnvelopeId::generate();
        let template = content.template.as_str();

        let plaintext = serde_json::to_vec(&content).map_err(|_| AccountError::Serialization)?;

        let sealed =
            self.inner
                .envelope_keyring
                .seal(envelope_id.as_uuid(), template, &plaintext)?;

        envelopes::insert(
            transaction,
            envelope_id,
            template,
            &sealed,
            self.inner.settings.email_envelope_ttl,
        )
        .await?;

        let event = OutboxEvent::new(EMAIL_REQUESTED_EVENT, email_requested_payload(envelope_id))
            .with_dedupe_key(format!("iam.email_envelope:{envelope_id}"));

        outbox::append(transaction, &event).await?;

        Ok(())
    }
}

/// Revokes the open challenge of a purpose and issues a new one.
///
/// Returns the one-time token; only its digest is stored.
pub(super) async fn issue_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    purpose: ChallengePurpose,
    ttl: Duration,
) -> Result<SecretToken, AccountError> {
    sqlx::query(
        r#"
        UPDATE iam.auth_challenges
        SET revoked_at = clock_timestamp()
        WHERE user_id = $1
            AND purpose = $2
            AND consumed_at IS NULL
            AND revoked_at IS NULL
        "#,
    )
    .bind(user_id.as_uuid())
    .bind(purpose.as_str())
    .execute(&mut **transaction)
    .await?;

    let token = SecretToken::generate()?;

    sqlx::query(
        r#"
        INSERT INTO iam.auth_challenges (
            id,
            user_id,
            purpose,
            token_digest,
            expires_at
        )
        VALUES (
            $1, $2, $3, $4,
            clock_timestamp() + make_interval(secs => $5::double precision)
        )
        "#,
    )
    .bind(AuthChallengeId::generate().as_uuid())
    .bind(user_id.as_uuid())
    .bind(purpose.as_str())
    .bind(&token.digest()[..])
    .bind(ttl.as_secs_f64())
    .execute(&mut **transaction)
    .await?;

    Ok(token)
}

/// Locks a customer account by email.
///
/// Staff accounts are invisible to customer flows (registration,
/// verification resend, password reset): they behave like unknown
/// addresses.
pub(super) async fn lock_customer_by_email(
    transaction: &mut Transaction<'_, Postgres>,
    email: &EmailAddress,
) -> Result<Option<ExistingUserRow>, sqlx::Error> {
    sqlx::query_as::<_, ExistingUserRow>(
        r#"
        SELECT id, status, display_name
        FROM iam.users
        WHERE email_normalized = $1
            AND account_type = 'CUSTOMER'
        FOR UPDATE
        "#,
    )
    .bind(email.as_str())
    .fetch_optional(&mut **transaction)
    .await
}

pub(super) fn audit_event(
    actor_kind: ActorKind,
    actor_id: Option<UserId>,
    action: &str,
    resource_id: UserId,
    outcome: AuditOutcome,
    request_id: &str,
) -> AuditEvent {
    resource_audit_event(
        actor_kind,
        actor_id,
        action,
        AUDIT_RESOURCE_USER,
        resource_id.as_uuid(),
        outcome,
        request_id,
    )
}

/// Builds an audit event for any IAM resource.
pub(super) fn resource_audit_event(
    actor_kind: ActorKind,
    actor_id: Option<UserId>,
    action: &str,
    resource_type: &str,
    resource_id: Uuid,
    outcome: AuditOutcome,
    request_id: &str,
) -> AuditEvent {
    AuditEvent {
        id: EventId::generate(),
        actor_id: actor_id.map(UserId::as_uuid),
        actor_kind,
        action: action.to_owned(),
        resource_type: resource_type.to_owned(),
        resource_id: Some(resource_id),
        outcome,
        reason: None,
        request_id: request_id.to_owned(),
        changes_redacted: None,
    }
}

#[cfg(test)]
mod tests {
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use crate::{crypto::SymmetricKey, password::PasswordHashingConfig};

    fn build(mfa_keyring: EnvelopeKeyring) -> anyhow::Result<IamAccounts> {
        // Never connects: the guard runs before any query.
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://smartcard_api@127.0.0.1/unused")
            .unwrap();

        IamAccounts::new(
            pool,
            Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap(),
            EnvelopeKeyring::for_testing(),
            mfa_keyring,
            LookupKey::for_testing(),
            AccountSettings::for_testing(),
        )
    }

    #[tokio::test]
    async fn requires_the_dedicated_mfa_keyring() {
        // The envelope keyring passed twice.
        assert!(build(EnvelopeKeyring::for_testing()).is_err());

        // Envelope keys relabelled with the MFA context.
        assert!(
            build(EnvelopeKeyring::for_testing().with_aad_context(MFA_SECRET_AAD_CONTEXT)).is_err()
        );

        let dedicated = EnvelopeKeyring::new(
            vec![("mfa-1".to_owned(), SymmetricKey::from_bytes([0x66; 32]))],
            "mfa-1",
        )
        .unwrap();

        // Distinct keys without the MFA context.
        assert!(build(dedicated.clone()).is_err());

        assert!(build(dedicated.with_aad_context(MFA_SECRET_AAD_CONTEXT)).is_ok());
    }
}
