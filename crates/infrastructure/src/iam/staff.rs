//! Staff accounts: creation by an operator, enrollment (password and
//! TOTP), two-step sign-in, reauthentication and recovery codes.
//!
//! Staff and customer accounts are separate identities: a staff
//! account never signs in through the customer flow, and every staff
//! session is created with a second factor (`AuthLevel::Mfa`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use smartcard_application::{
    audit::{ActorKind, AuditOutcome},
    iam::{
        AUDIT_LOGIN_SUCCEEDED, AUDIT_MFA_CHALLENGE_ISSUED, AUDIT_MFA_FAILED, AUDIT_REAUTHENTICATED,
        AUDIT_RECOVERY_CODE_USED, AUDIT_RECOVERY_CODES_ROTATED, AUDIT_RESOURCE_MFA_CREDENTIAL,
        AUDIT_RESOURCE_SESSION, AUDIT_STAFF_CREATED, AUDIT_STAFF_ENROLLED,
        AUDIT_STAFF_ENROLLMENT_ISSUED,
    },
};
use smartcard_domain::{
    iam::{
        AccountType, AuthLevel, ChallengePurpose, DisplayName, EmailAddress, Password,
        RevocationReason, SessionAudience, UserStatus,
    },
    identifiers::{MfaCredentialId, RecoveryCodeId, UserId},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    accounts::{AccountError, IamAccounts, audit_event, issue_challenge, resource_audit_event},
    rate_limit::{self, RateLimitPolicy},
    recovery_codes::{self, RECOVERY_CODE_COUNT},
    sessions::{
        AccountProfile, ActorContext, RequestMeta, SignedIn, revoke_by_digest, revoke_user_sessions,
    },
    totp::TotpSecret,
};
use crate::{audit, crypto::SecretToken};

const STAFF_LOGIN_ACCOUNT_IP_SCOPE: &str = "iam.staff_login.failure.account_ip";
const STAFF_LOGIN_ACCOUNT_SCOPE: &str = "iam.staff_login.failure.account";
const MFA_FAILURE_SCOPE: &str = "iam.mfa.failure.user";

/// Associated-data label of encrypted TOTP secrets.
pub(super) const TOTP_SECRET_LABEL: &str = "TOTP";

/// Reason recorded for roles assigned by the bootstrap CLI.
const BOOTSTRAP_ROLE_REASON: &str = "Bootstrap assignment (smartcard-admin create-staff)";

/// Input of `create_staff`, validated by the domain and the CLI.
#[derive(Debug)]
pub struct NewStaff {
    pub email: EmailAddress,
    pub display_name: DisplayName,
    pub roles: Vec<String>,
}

/// A one-time enrollment link, shown once by the CLI.
#[derive(Debug)]
pub struct StaffEnrollmentLink {
    pub user_id: UserId,
    pub url: String,
    pub expires_in: Duration,
}

/// TOTP secret to register in an authenticator application.
#[derive(Debug)]
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

/// Second sign-in step: the token identifies the challenge.
#[derive(Debug)]
pub struct MfaChallenge {
    pub token: SecretToken,
    pub expires_at: DateTime<Utc>,
}

/// Proof submitted for the second factor.
#[derive(Debug)]
pub enum MfaProof {
    Totp(String),
    RecoveryCode(String),
}

/// The authenticated staff member and their roles.
#[derive(Debug)]
pub struct StaffProfile {
    pub account: AccountProfile,
    pub roles: Vec<String>,
    pub auth_time: DateTime<Utc>,
}

/// An encrypted TOTP factor loaded from the database.
struct StoredTotp {
    id: Uuid,
    secret: TotpSecret,
    last_used_step: Option<i64>,
}

type EnrollmentRow = (Uuid, Option<String>);
type CredentialRow = (Uuid, String, Vec<u8>, Vec<u8>, Option<i64>);

impl IamAccounts {
    /// Creates a staff account with its first roles (CLI only).
    ///
    /// The account has no password and no factor: the returned link
    /// lets the staff member choose both. No default password exists.
    pub async fn create_staff(
        &self,
        staff: NewStaff,
        meta: &RequestMeta,
    ) -> Result<StaffEnrollmentLink, AccountError> {
        let mut roles = staff.roles;

        roles.sort();
        roles.dedup();

        if roles.is_empty() {
            return Err(AccountError::InvalidRoles);
        }

        let mut transaction = self.inner.pool.begin().await?;

        let assignable = sqlx::query_scalar::<_, i64>(
            r#"
            SELECT count(*)
            FROM iam.roles
            WHERE key = ANY($1)
                AND is_staff
                AND is_assignable
            "#,
        )
        .bind(&roles)
        .fetch_one(&mut *transaction)
        .await?;

        if usize::try_from(assignable).ok() != Some(roles.len()) {
            return Err(AccountError::InvalidRoles);
        }

        let user_id = UserId::generate();

        let inserted = sqlx::query_scalar::<_, Uuid>(
            r#"
            INSERT INTO iam.users (
                id,
                email_normalized,
                display_name,
                status,
                account_type
            )
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (email_normalized) DO NOTHING
            RETURNING id
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(staff.email.as_str())
        .bind(staff.display_name.as_str())
        .bind(UserStatus::PendingVerification.as_str())
        .bind(AccountType::Staff.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        if inserted.is_none() {
            return Err(AccountError::EmailAlreadyUsed);
        }

        sqlx::query(
            r#"
            INSERT INTO iam.user_roles (user_id, role_key, assigned_by, reason)
            SELECT $1, role_key, NULL, $3
            FROM unnest($2::text[]) AS role_key
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(&roles)
        .bind(BOOTSTRAP_ROLE_REASON)
        .execute(&mut *transaction)
        .await?;

        let mut event = audit_event(
            ActorKind::System,
            None,
            AUDIT_STAFF_CREATED,
            user_id,
            AuditOutcome::Success,
            &meta.request_id,
        );

        event.reason = Some(format!("roles: {}", roles.join(", ")));

        audit::append(&mut transaction, &event).await?;

        let link = self
            .issue_enrollment(&mut transaction, user_id, meta)
            .await?;

        transaction.commit().await?;

        Ok(link)
    }

    /// Resets the credentials of a staff account (CLI only).
    ///
    /// Used when a device or password is lost: factors, recovery codes
    /// and sessions are revoked, the password is removed and a new
    /// enrollment link is issued.
    pub async fn reissue_staff_enrollment(
        &self,
        email: &EmailAddress,
        meta: &RequestMeta,
    ) -> Result<StaffEnrollmentLink, AccountError> {
        let mut transaction = self.inner.pool.begin().await?;

        let user = sqlx::query_scalar::<_, Uuid>(
            r#"
            SELECT id
            FROM iam.users
            WHERE email_normalized = $1
                AND account_type = 'STAFF'
                AND status IN ('PENDING_VERIFICATION', 'ACTIVE')
            FOR UPDATE
            "#,
        )
        .bind(email.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        let Some(user_id) = user.map(UserId::from_uuid) else {
            return Err(AccountError::NotFound);
        };

        sqlx::query(
            r#"
            UPDATE iam.mfa_credentials
            SET status = 'REVOKED',
                revoked_at = clock_timestamp()
            WHERE user_id = $1
                AND status IN ('PENDING', 'ACTIVE')
            "#,
        )
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await?;

        revoke_recovery_codes(&mut transaction, user_id).await?;

        revoke_user_sessions(&mut transaction, user_id, RevocationReason::AdminRevoked).await?;

        sqlx::query(
            r#"
            UPDATE iam.users
            SET status = 'PENDING_VERIFICATION',
                password_hash = NULL,
                email_verified_at = NULL,
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE id = $1
            "#,
        )
        .bind(user_id.as_uuid())
        .execute(&mut *transaction)
        .await?;

        let link = self
            .issue_enrollment(&mut transaction, user_id, meta)
            .await?;

        transaction.commit().await?;

        Ok(link)
    }

    /// Starts an enrollment: returns a new, not yet active, TOTP secret.
    ///
    /// Can be called again with the same link (a previous pending
    /// secret is replaced). The link is consumed by the confirmation.
    pub async fn start_staff_enrollment(
        &self,
        token: &SecretToken,
    ) -> Result<TotpEnrollment, AccountError> {
        let (user_id, email) = self.pending_enrollment(token).await?;

        let secret = TotpSecret::generate()?;
        let otpauth_uri = secret
            .otpauth_uri(&email)
            .ok_or(AccountError::InvalidChallenge)?;

        let credential_id = MfaCredentialId::generate();

        let sealed = self.inner.mfa_keyring.seal(
            credential_id.as_uuid(),
            TOTP_SECRET_LABEL,
            secret.as_bytes(),
        )?;

        let mut transaction = self.inner.pool.begin().await?;

        sqlx::query(
            r#"
            UPDATE iam.mfa_credentials
            SET status = 'REVOKED',
                revoked_at = clock_timestamp()
            WHERE user_id = $1
                AND kind = 'TOTP'
                AND status = 'PENDING'
            "#,
        )
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO iam.mfa_credentials (
                id,
                user_id,
                kind,
                status,
                secret_key_id,
                secret_nonce,
                secret_ciphertext
            )
            VALUES ($1, $2, 'TOTP', 'PENDING', $3, $4, $5)
            "#,
        )
        .bind(credential_id.as_uuid())
        .bind(user_id)
        .bind(&sealed.key_id)
        .bind(&sealed.nonce[..])
        .bind(&sealed.ciphertext)
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;

        Ok(TotpEnrollment {
            secret_base32: secret.base32(),
            otpauth_uri,
        })
    }

    /// Completes an enrollment: password, first TOTP code, recovery codes.
    ///
    /// Returns the recovery codes, shown once. The staff member then
    /// signs in normally (password, then TOTP).
    pub async fn confirm_staff_enrollment(
        &self,
        token: &SecretToken,
        password: String,
        code: &str,
        meta: &RequestMeta,
    ) -> Result<Vec<String>, AccountError> {
        let inner = &self.inner;
        let (user_id, email) = self.pending_enrollment(token).await?;
        let user_id = UserId::from_uuid(user_id);

        // The password policy is checked before the code so that a
        // rejected password does not consume a TOTP step.
        let email = EmailAddress::parse(&email).map_err(|_| AccountError::InvalidChallenge)?;
        let password = Password::new(password, &email).map_err(AccountError::WeakPassword)?;

        let limit_key = self.mfa_limit_key(user_id);
        self.check_mfa_limit(&limit_key).await?;

        let Some(pending) = self.load_totp(user_id, "PENDING").await? else {
            return Err(AccountError::InvalidChallenge);
        };

        let Some(step) = pending.secret.verify(code, unix_now()) else {
            self.record_mfa_failure(&limit_key, user_id, meta).await?;
            return Err(AccountError::InvalidMfaCode);
        };

        let password_hash = inner.hasher.hash(&password).await?;
        let codes = generate_recovery_codes()?;

        let mut transaction = inner.pool.begin().await?;

        let consumed =
            consume_challenge(&mut transaction, token, ChallengePurpose::StaffEnrollment).await?;

        if consumed != Some(user_id.as_uuid()) {
            return Err(AccountError::InvalidChallenge);
        }

        let activated = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.mfa_credentials
            SET status = 'ACTIVE',
                confirmed_at = clock_timestamp(),
                last_used_step = $2
            WHERE id = $1
                AND status = 'PENDING'
            RETURNING id
            "#,
        )
        .bind(pending.id)
        .bind(step_value(step)?)
        .fetch_optional(&mut *transaction)
        .await?;

        if activated.is_none() {
            return Err(AccountError::InvalidChallenge);
        }

        let updated = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.users
            SET password_hash = $2,
                status = 'ACTIVE',
                email_verified_at = clock_timestamp(),
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE id = $1
                AND account_type = 'STAFF'
                AND status = 'PENDING_VERIFICATION'
            RETURNING id
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(&password_hash)
        .fetch_optional(&mut *transaction)
        .await?;

        if updated.is_none() {
            return Err(AccountError::InvalidChallenge);
        }

        self.store_recovery_codes(&mut transaction, user_id, &codes)
            .await?;

        audit::append(
            &mut transaction,
            &resource_audit_event(
                ActorKind::Staff,
                Some(user_id),
                AUDIT_STAFF_ENROLLED,
                AUDIT_RESOURCE_MFA_CREDENTIAL,
                pending.id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(codes)
    }

    /// First sign-in step for staff: email and password.
    ///
    /// Same generic failures and failure-only limits as the customer
    /// sign-in, with separate counters. Success opens a short MFA
    /// challenge, never a session.
    pub async fn staff_login(
        &self,
        email: &EmailAddress,
        password: &str,
        meta: &RequestMeta,
    ) -> Result<MfaChallenge, AccountError> {
        let inner = &self.inner;
        let keys = self.staff_login_keys(email, meta);

        for (scope, key, policy) in &keys {
            let decision = rate_limit::peek(&inner.pool, scope, key, *policy).await?;

            if !decision.allowed {
                return Err(AccountError::RateLimited {
                    retry_after: decision.retry_after,
                });
            }
        }

        let user = sqlx::query_as::<_, (Uuid, String, Option<String>)>(
            r#"
            SELECT account.id, account.status, account.password_hash
            FROM iam.users account
            WHERE account.email_normalized = $1
                AND account.account_type = 'STAFF'
            "#,
        )
        .bind(email.as_str())
        .fetch_optional(&inner.pool)
        .await?;

        let stored_hash = user.as_ref().and_then(|(_, _, hash)| hash.as_deref());

        let verified = inner.hasher.verify_or_dummy(password, stored_hash).await?;

        let active = user.as_ref().is_some_and(|(_, status, _)| {
            UserStatus::from_database(status) == Some(UserStatus::Active)
        });

        let Some((id, _, _)) = user.filter(|_| verified && active) else {
            for (scope, key, policy) in &keys {
                rate_limit::hit(&inner.pool, scope, key, *policy).await?;
            }

            return Err(AccountError::InvalidCredentials);
        };

        let user_id = UserId::from_uuid(id);
        let ttl = inner.settings.mfa_challenge_ttl;

        let mut transaction = inner.pool.begin().await?;

        let token =
            issue_challenge(&mut transaction, user_id, ChallengePurpose::MfaLogin, ttl).await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::Staff,
                Some(user_id),
                AUDIT_MFA_CHALLENGE_ISSUED,
                user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(MfaChallenge {
            token,
            expires_at: Utc::now()
                + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::MAX),
        })
    }

    /// Second sign-in step: TOTP code or recovery code.
    ///
    /// Opens a staff session (`STAFF_WEB`, `MFA`). A TOTP step is never
    /// accepted twice; a recovery code is consumed.
    pub async fn verify_staff_mfa(
        &self,
        challenge: &SecretToken,
        proof: MfaProof,
        previous_session: Option<&SecretToken>,
        meta: &RequestMeta,
    ) -> Result<SignedIn, AccountError> {
        let inner = &self.inner;

        let pending = sqlx::query_as::<_, (Uuid, Option<String>)>(
            r#"
            SELECT challenge.user_id, account.display_name
            FROM iam.auth_challenges challenge
            JOIN iam.users account ON account.id = challenge.user_id
            WHERE challenge.token_digest = $1
                AND challenge.purpose = 'MFA_LOGIN'
                AND challenge.consumed_at IS NULL
                AND challenge.revoked_at IS NULL
                AND challenge.expires_at > clock_timestamp()
                AND account.account_type = 'STAFF'
                AND account.status = 'ACTIVE'
            "#,
        )
        .bind(&challenge.digest()[..])
        .fetch_optional(&inner.pool)
        .await?;

        let Some((user_id, display_name)) = pending else {
            return Err(AccountError::InvalidChallenge);
        };

        let user_id = UserId::from_uuid(user_id);
        let limit_key = self.mfa_limit_key(user_id);

        self.check_mfa_limit(&limit_key).await?;

        // Cheap, lock-free checks first; the atomic updates below make
        // the decision final.
        let accepted = match &proof {
            MfaProof::Totp(code) => self.match_totp(user_id, code).await?,
            MfaProof::RecoveryCode(code) => {
                recovery_codes::normalize(code).map(VerifiedProof::RecoveryCode)
            }
        };

        let Some(accepted) = accepted else {
            self.record_mfa_failure(&limit_key, user_id, meta).await?;
            return Err(AccountError::InvalidMfaCode);
        };

        let mut transaction = inner.pool.begin().await?;

        let consumed =
            consume_challenge(&mut transaction, challenge, ChallengePurpose::MfaLogin).await?;

        if consumed != Some(user_id.as_uuid()) {
            return Err(AccountError::InvalidChallenge);
        }

        let used_recovery_code = match &accepted {
            VerifiedProof::Totp { credential, step } => {
                if !record_totp_step(&mut transaction, *credential, *step).await? {
                    drop(transaction);
                    self.record_mfa_failure(&limit_key, user_id, meta).await?;
                    return Err(AccountError::InvalidMfaCode);
                }

                None
            }

            VerifiedProof::RecoveryCode(normalized) => {
                let used = self
                    .use_recovery_code(&mut transaction, user_id, normalized)
                    .await?;

                if used.is_none() {
                    drop(transaction);
                    self.record_mfa_failure(&limit_key, user_id, meta).await?;
                    return Err(AccountError::InvalidMfaCode);
                }

                used
            }
        };

        if let Some(previous) = previous_session {
            revoke_by_digest(
                &mut transaction,
                &previous.digest(),
                RevocationReason::Rotated,
            )
            .await?;
        }

        let (actor, token) = self
            .insert_session(
                &mut transaction,
                user_id,
                meta.user_agent.as_deref(),
                SessionAudience::StaffWeb,
                AuthLevel::Mfa,
            )
            .await?;

        if let Some(code_id) = used_recovery_code {
            audit::append(
                &mut transaction,
                &resource_audit_event(
                    ActorKind::Staff,
                    Some(user_id),
                    AUDIT_RECOVERY_CODE_USED,
                    AUDIT_RESOURCE_MFA_CREDENTIAL,
                    code_id,
                    AuditOutcome::Success,
                    &meta.request_id,
                ),
            )
            .await?;
        }

        audit::append(
            &mut transaction,
            &resource_audit_event(
                ActorKind::Staff,
                Some(user_id),
                AUDIT_LOGIN_SUCCEEDED,
                AUDIT_RESOURCE_SESSION,
                actor.session_id().as_uuid(),
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        let cookie_max_age = inner.settings.session_ttls(SessionAudience::StaffWeb).1;

        Ok(SignedIn {
            actor,
            token,
            display_name,
            cookie_max_age,
        })
    }

    /// Proves a fresh second factor for the current staff session.
    ///
    /// Moves `auth_time` forward; sensitive actions require it to be
    /// recent (`reauth_max_age`). Recovery codes are not accepted here.
    pub async fn reauthenticate_staff(
        &self,
        actor: &ActorContext,
        code: &str,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let user_id = actor.user_id();
        let limit_key = self.mfa_limit_key(user_id);

        self.check_mfa_limit(&limit_key).await?;

        let Some(VerifiedProof::Totp { credential, step }) = self.match_totp(user_id, code).await?
        else {
            self.record_mfa_failure(&limit_key, user_id, meta).await?;
            return Err(AccountError::ReauthenticationFailed);
        };

        let mut transaction = self.inner.pool.begin().await?;

        if !record_totp_step(&mut transaction, credential, step).await? {
            drop(transaction);
            self.record_mfa_failure(&limit_key, user_id, meta).await?;
            return Err(AccountError::ReauthenticationFailed);
        }

        let refreshed = sqlx::query_scalar::<_, Uuid>(
            r#"
            WITH clock AS (SELECT clock_timestamp() AS now)
            UPDATE iam.sessions
            SET auth_time = clock.now,
                last_seen_at = clock.now
            FROM clock
            WHERE id = $1
                AND revoked_at IS NULL
            RETURNING id
            "#,
        )
        .bind(actor.session_id().as_uuid())
        .fetch_optional(&mut *transaction)
        .await?;

        if refreshed.is_none() {
            return Err(AccountError::SessionInvalid);
        }

        audit::append(
            &mut transaction,
            &resource_audit_event(
                ActorKind::Staff,
                Some(user_id),
                AUDIT_REAUTHENTICATED,
                AUDIT_RESOURCE_SESSION,
                actor.session_id().as_uuid(),
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }

    /// Replaces the recovery codes. Requires a recent authentication.
    pub async fn rotate_recovery_codes(
        &self,
        actor: &ActorContext,
        meta: &RequestMeta,
    ) -> Result<Vec<String>, AccountError> {
        self.require_recent_authentication(actor)?;

        let user_id = actor.user_id();
        let codes = generate_recovery_codes()?;

        let mut transaction = self.inner.pool.begin().await?;

        self.store_recovery_codes(&mut transaction, user_id, &codes)
            .await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::Staff,
                Some(user_id),
                AUDIT_RECOVERY_CODES_ROTATED,
                user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(codes)
    }

    /// Returns the authenticated staff member and their roles.
    pub async fn staff_profile(&self, actor: &ActorContext) -> Result<StaffProfile, AccountError> {
        let account = self.profile(actor).await?;

        let roles = sqlx::query_scalar::<_, String>(
            r#"
            SELECT role_key
            FROM iam.user_roles
            WHERE user_id = $1
            ORDER BY role_key
            "#,
        )
        .bind(actor.user_id().as_uuid())
        .fetch_all(&self.inner.pool)
        .await?;

        Ok(StaffProfile {
            account,
            roles,
            auth_time: actor.auth_time(),
        })
    }

    /// Fails unless the session authenticated within `reauth_max_age`.
    pub fn require_recent_authentication(&self, actor: &ActorContext) -> Result<(), AccountError> {
        let max_age = chrono::Duration::from_std(self.inner.settings.reauth_max_age)
            .unwrap_or(chrono::Duration::zero());

        if Utc::now() - actor.auth_time() <= max_age {
            Ok(())
        } else {
            Err(AccountError::ReauthenticationRequired)
        }
    }

    async fn issue_enrollment(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: UserId,
        meta: &RequestMeta,
    ) -> Result<StaffEnrollmentLink, AccountError> {
        let settings = &self.inner.settings;

        let token = issue_challenge(
            transaction,
            user_id,
            ChallengePurpose::StaffEnrollment,
            settings.staff_enrollment_ttl,
        )
        .await?;

        audit::append(
            transaction,
            &audit_event(
                ActorKind::System,
                None,
                AUDIT_STAFF_ENROLLMENT_ISSUED,
                user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        Ok(StaffEnrollmentLink {
            user_id,
            url: format!(
                "{}/enroll#token={}",
                settings.admin_web_public_base_url,
                token.expose_secret()
            ),
            expires_in: settings.staff_enrollment_ttl,
        })
    }

    /// Returns the account of a valid, unconsumed enrollment link.
    async fn pending_enrollment(
        &self,
        token: &SecretToken,
    ) -> Result<(Uuid, String), AccountError> {
        let row = sqlx::query_as::<_, EnrollmentRow>(
            r#"
            SELECT challenge.user_id, account.email_normalized
            FROM iam.auth_challenges challenge
            JOIN iam.users account ON account.id = challenge.user_id
            WHERE challenge.token_digest = $1
                AND challenge.purpose = 'STAFF_ENROLLMENT'
                AND challenge.consumed_at IS NULL
                AND challenge.revoked_at IS NULL
                AND challenge.expires_at > clock_timestamp()
                AND account.account_type = 'STAFF'
                AND account.status = 'PENDING_VERIFICATION'
            "#,
        )
        .bind(&token.digest()[..])
        .fetch_optional(&self.inner.pool)
        .await?;

        match row {
            Some((user_id, Some(email))) => Ok((user_id, email)),
            _ => Err(AccountError::InvalidChallenge),
        }
    }

    async fn load_totp(
        &self,
        user_id: UserId,
        status: &str,
    ) -> Result<Option<StoredTotp>, AccountError> {
        let row = sqlx::query_as::<_, CredentialRow>(
            r#"
            SELECT id, secret_key_id, secret_nonce, secret_ciphertext, last_used_step
            FROM iam.mfa_credentials
            WHERE user_id = $1
                AND kind = 'TOTP'
                AND status = $2
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(status)
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some((id, key_id, nonce, ciphertext, last_used_step)) = row else {
            return Ok(None);
        };

        let plaintext =
            self.inner
                .mfa_keyring
                .open(id, TOTP_SECRET_LABEL, &key_id, &nonce, &ciphertext)?;

        let secret = TotpSecret::from_bytes(&plaintext).ok_or(AccountError::Serialization)?;

        Ok(Some(StoredTotp {
            id,
            secret,
            last_used_step,
        }))
    }

    /// Verifies a code against the active factor, refusing old steps.
    async fn match_totp(
        &self,
        user_id: UserId,
        code: &str,
    ) -> Result<Option<VerifiedProof>, AccountError> {
        let Some(totp) = self.load_totp(user_id, "ACTIVE").await? else {
            return Ok(None);
        };

        let fresh = totp.secret.verify(code, unix_now()).filter(|step| {
            totp.last_used_step
                .is_none_or(|last| i64::try_from(*step).is_ok_and(|step| step > last))
        });

        Ok(fresh.map(|step| VerifiedProof::Totp {
            credential: totp.id,
            step,
        }))
    }

    async fn use_recovery_code(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: UserId,
        normalized: &str,
    ) -> Result<Option<Uuid>, AccountError> {
        let digest = recovery_codes::digest(&self.inner.lookup_key, normalized);

        Ok(sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.mfa_recovery_codes
            SET used_at = clock_timestamp()
            WHERE user_id = $1
                AND code_digest = $2
                AND used_at IS NULL
                AND revoked_at IS NULL
            RETURNING id
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(&digest[..])
        .fetch_optional(&mut **transaction)
        .await?)
    }

    /// Revokes unused codes and stores the digests of new ones.
    async fn store_recovery_codes(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: UserId,
        codes: &[String],
    ) -> Result<(), AccountError> {
        revoke_recovery_codes(transaction, user_id).await?;

        for code in codes {
            let normalized = recovery_codes::normalize(code).ok_or(AccountError::Serialization)?;

            sqlx::query(
                r#"
                INSERT INTO iam.mfa_recovery_codes (id, user_id, code_digest)
                VALUES ($1, $2, $3)
                "#,
            )
            .bind(RecoveryCodeId::generate().as_uuid())
            .bind(user_id.as_uuid())
            .bind(&recovery_codes::digest(&self.inner.lookup_key, &normalized)[..])
            .execute(&mut **transaction)
            .await?;
        }

        Ok(())
    }

    fn mfa_limit_key(&self, user_id: UserId) -> [u8; 32] {
        self.inner
            .lookup_key
            .digest(MFA_FAILURE_SCOPE, &user_id.to_string())
    }

    async fn check_mfa_limit(&self, key: &[u8; 32]) -> Result<(), AccountError> {
        let decision = rate_limit::peek(
            &self.inner.pool,
            MFA_FAILURE_SCOPE,
            key,
            self.inner.settings.mfa_limit,
        )
        .await?;

        if decision.allowed {
            Ok(())
        } else {
            Err(AccountError::RateLimited {
                retry_after: decision.retry_after,
            })
        }
    }

    async fn record_mfa_failure(
        &self,
        key: &[u8; 32],
        user_id: UserId,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let inner = &self.inner;

        rate_limit::hit(
            &inner.pool,
            MFA_FAILURE_SCOPE,
            key,
            inner.settings.mfa_limit,
        )
        .await?;

        let mut transaction = inner.pool.begin().await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::Staff,
                Some(user_id),
                AUDIT_MFA_FAILED,
                user_id,
                AuditOutcome::Denied,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }

    fn staff_login_keys(
        &self,
        email: &EmailAddress,
        meta: &RequestMeta,
    ) -> [(&'static str, [u8; 32], RateLimitPolicy); 2] {
        let inner = &self.inner;
        let ip = meta
            .client_ip
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());

        [
            (
                STAFF_LOGIN_ACCOUNT_IP_SCOPE,
                inner.lookup_key.digest(
                    STAFF_LOGIN_ACCOUNT_IP_SCOPE,
                    &format!("{}\u{0}{ip}", email.as_str()),
                ),
                inner.settings.login_account_ip_limit,
            ),
            (
                STAFF_LOGIN_ACCOUNT_SCOPE,
                inner
                    .lookup_key
                    .digest(STAFF_LOGIN_ACCOUNT_SCOPE, email.as_str()),
                inner.settings.login_account_limit,
            ),
        ]
    }
}

/// A second factor that passed the lock-free checks.
enum VerifiedProof {
    Totp { credential: Uuid, step: u64 },
    RecoveryCode(String),
}

/// Records a TOTP step; `false` when it was already used (replay).
async fn record_totp_step(
    transaction: &mut Transaction<'_, Postgres>,
    credential: Uuid,
    step: u64,
) -> Result<bool, AccountError> {
    let updated = sqlx::query_scalar::<_, Uuid>(
        r#"
        UPDATE iam.mfa_credentials
        SET last_used_step = $2
        WHERE id = $1
            AND status = 'ACTIVE'
            AND (last_used_step IS NULL OR last_used_step < $2)
        RETURNING id
        "#,
    )
    .bind(credential)
    .bind(step_value(step)?)
    .fetch_optional(&mut **transaction)
    .await?;

    Ok(updated.is_some())
}

/// Consumes a challenge; returns its account when it was still valid.
async fn consume_challenge(
    transaction: &mut Transaction<'_, Postgres>,
    token: &SecretToken,
    purpose: ChallengePurpose,
) -> Result<Option<Uuid>, AccountError> {
    Ok(sqlx::query_scalar::<_, Uuid>(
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
    .bind(purpose.as_str())
    .fetch_optional(&mut **transaction)
    .await?)
}

async fn revoke_recovery_codes(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: UserId,
) -> Result<(), AccountError> {
    sqlx::query(
        r#"
        UPDATE iam.mfa_recovery_codes
        SET revoked_at = clock_timestamp()
        WHERE user_id = $1
            AND used_at IS NULL
            AND revoked_at IS NULL
        "#,
    )
    .bind(user_id.as_uuid())
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

fn generate_recovery_codes() -> Result<Vec<String>, AccountError> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| recovery_codes::generate().map_err(AccountError::from))
        .collect()
}

fn step_value(step: u64) -> Result<i64, AccountError> {
    i64::try_from(step).map_err(|_| AccountError::InvalidMfaCode)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
