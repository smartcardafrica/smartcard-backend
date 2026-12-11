//! Customer web sessions: sign-in, validation, listing, revocation and
//! password change.

use std::{net::IpAddr, time::Duration};

use chrono::{DateTime, Utc};
use smartcard_application::{
    audit::{ActorKind, AuditOutcome},
    iam::{
        AUDIT_LOGIN_FAILED, AUDIT_LOGIN_SUCCEEDED, AUDIT_PASSWORD_CHANGED, AUDIT_RESOURCE_SESSION,
        AUDIT_SESSION_REVOKED, AUDIT_SESSIONS_REVOKED_ALL, EmailEnvelopeContent, EmailTemplate,
    },
};
use smartcard_domain::{
    iam::{AuthLevel, EmailAddress, Password, RevocationReason, SessionAudience, UserStatus},
    identifiers::{SessionId, UserId},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    accounts::{AccountError, IamAccounts, audit_event, resource_audit_event},
    rate_limit::{self, RateLimitPolicy},
};
use crate::{audit, crypto::SecretToken};

/// `last_seen_at` is written at most once per interval per session.
pub const SESSION_TOUCH_INTERVAL: Duration = Duration::from_secs(5 * 60);

const MAX_USER_AGENT_CHARS: usize = 256;
const MAX_LISTED_SESSIONS: i64 = 50;

const LOGIN_ACCOUNT_IP_SCOPE: &str = "iam.login.failure.account_ip";
const LOGIN_ACCOUNT_SCOPE: &str = "iam.login.failure.account";
const REAUTH_SCOPE: &str = "iam.reauth.failure.user";

/// Metadata of the HTTP request performing an IAM operation.
///
/// The client IP is only used, pseudonymized, as an anti-abuse key. It
/// is never stored.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub request_id: String,
    pub user_agent: Option<String>,
    pub client_ip: Option<IpAddr>,
}

/// The authenticated actor of a request.
///
/// Fields are private: the only way to obtain an `ActorContext` is to
/// validate a session (`IamAccounts::authenticate`) or to sign in.
#[derive(Debug, Clone)]
pub struct ActorContext {
    session_id: SessionId,
    user_id: UserId,
    audience: SessionAudience,
    auth_level: AuthLevel,
    auth_time: DateTime<Utc>,
    token_digest: [u8; 32],
}

impl ActorContext {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn audience(&self) -> SessionAudience {
        self.audience
    }

    pub fn auth_level(&self) -> AuthLevel {
        self.auth_level
    }

    pub fn auth_time(&self) -> DateTime<Utc> {
        self.auth_time
    }

    /// Digest of the session secret, used to bind CSRF tokens.
    pub fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
    }
}

/// A newly created session. The caller sets the cookie.
#[derive(Debug)]
pub struct SignedIn {
    pub actor: ActorContext,
    pub token: SecretToken,
    pub display_name: Option<String>,

    /// Cookie lifetime: the absolute session lifetime.
    pub cookie_max_age: Duration,
}

/// A session as shown to its owner. Never contains the secret or digest.
#[derive(Debug, Clone)]
pub struct SessionSummary {
    pub id: SessionId,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub user_agent: Option<String>,
    pub current: bool,
}

/// The account of the authenticated user.
#[derive(Debug, Clone)]
pub struct AccountProfile {
    pub id: UserId,
    pub email: String,
    pub display_name: Option<String>,
    pub status: UserStatus,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

type LoginRow = (Uuid, String, Option<String>, Option<String>);
type SessionRow = (Uuid, Uuid, String, DateTime<Utc>, bool);
type SummaryRow = (
    Uuid,
    DateTime<Utc>,
    DateTime<Utc>,
    DateTime<Utc>,
    Option<String>,
);
type ProfileRow = (
    Uuid,
    Option<String>,
    Option<String>,
    String,
    Option<DateTime<Utc>>,
    DateTime<Utc>,
);

impl IamAccounts {
    /// Signs a customer in with email and password.
    ///
    /// Unknown accounts, wrong passwords and blocked accounts produce the
    /// same `InvalidCredentials` error after the same Argon2id work.
    /// A correct password on a pending account reports
    /// `EmailNotVerified`, which only the password holder can observe.
    pub async fn login(
        &self,
        email: &EmailAddress,
        password: &str,
        previous_session: Option<&SecretToken>,
        meta: &RequestMeta,
    ) -> Result<SignedIn, AccountError> {
        let inner = &self.inner;
        let keys = self.login_keys(email, meta.client_ip);

        // Refuse before any password work once a failure limit is reached.
        for (scope, key, policy) in &keys {
            let decision = rate_limit::peek(&inner.pool, scope, key, *policy).await?;

            if !decision.allowed {
                return Err(AccountError::RateLimited {
                    retry_after: decision.retry_after,
                });
            }
        }

        let user = sqlx::query_as::<_, LoginRow>(
            r#"
            SELECT id, status, password_hash, display_name
            FROM iam.users
            WHERE email_normalized = $1 AND account_type = 'CUSTOMER'
            "#,
        )
        .bind(email.as_str())
        .fetch_optional(&inner.pool)
        .await?;

        let stored_hash = user.as_ref().and_then(|(_, _, hash, _)| hash.as_deref());

        let verified = inner.hasher.verify_or_dummy(password, stored_hash).await?;

        let Some((id, status, stored_hash, display_name)) = user else {
            self.record_login_failure(&keys).await?;
            return Err(AccountError::InvalidCredentials);
        };

        let user_id = UserId::from_uuid(id);
        let status = UserStatus::from_database(&status);

        if !verified {
            self.record_login_failure(&keys).await?;
            self.audit_login_failure(user_id, meta).await?;
            return Err(AccountError::InvalidCredentials);
        }

        match status {
            Some(UserStatus::Active) => {}

            Some(UserStatus::PendingVerification) => return Err(AccountError::EmailNotVerified),

            _ => {
                self.audit_login_failure(user_id, meta).await?;
                return Err(AccountError::InvalidCredentials);
            }
        }

        // Opportunistic rehash when the cost parameters were raised.
        let rehashed = match stored_hash.as_deref() {
            Some(stored) if inner.hasher.needs_rehash(stored) => {
                Some((stored.to_owned(), inner.hasher.hash_raw(password).await?))
            }
            _ => None,
        };

        let mut transaction = inner.pool.begin().await?;

        if let Some((old_hash, new_hash)) = rehashed {
            sqlx::query(
                r#"
                UPDATE iam.users
                SET password_hash = $2,
                    version = version + 1,
                    updated_at = clock_timestamp()
                WHERE id = $1
                    AND password_hash = $3
                "#,
            )
            .bind(id)
            .bind(new_hash)
            .bind(old_hash)
            .execute(&mut *transaction)
            .await?;
        }

        // Session fixation defense: a session presented at sign-in is
        // always replaced by a new one.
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
                SessionAudience::CustomerWeb,
                AuthLevel::Password,
            )
            .await?;

        audit::append(
            &mut transaction,
            &resource_audit_event(
                ActorKind::User,
                Some(user_id),
                AUDIT_LOGIN_SUCCEEDED,
                AUDIT_RESOURCE_SESSION,
                actor.session_id.as_uuid(),
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(SignedIn {
            actor,
            token,
            display_name,
            cookie_max_age: inner.settings.session_ttls(SessionAudience::CustomerWeb).1,
        })
    }

    /// Validates a session secret and returns the authenticated actor.
    ///
    /// Revoked, expired, unknown sessions and sessions of accounts that
    /// are no longer active are all rejected with `SessionInvalid`.
    pub async fn authenticate(
        &self,
        token: &SecretToken,
        audience: SessionAudience,
    ) -> Result<ActorContext, AccountError> {
        let inner = &self.inner;
        let digest = token.digest();

        let row = sqlx::query_as::<_, SessionRow>(
            r#"
            SELECT
                session.id,
                session.user_id,
                session.auth_level,
                session.auth_time,
                session.last_seen_at
                    < clock_timestamp() - make_interval(secs => $3::double precision)
            FROM iam.sessions session
            JOIN iam.users account ON account.id = session.user_id
            WHERE session.token_digest = $1
                AND session.audience = $2
                AND session.revoked_at IS NULL
                AND session.idle_expires_at > clock_timestamp()
                AND session.absolute_expires_at > clock_timestamp()
                AND account.status = 'ACTIVE'
            "#,
        )
        .bind(&digest[..])
        .bind(audience.as_str())
        .bind(SESSION_TOUCH_INTERVAL.as_secs_f64())
        .fetch_optional(&inner.pool)
        .await?;

        let Some((session_id, user_id, auth_level, auth_time, needs_touch)) = row else {
            return Err(AccountError::SessionInvalid);
        };

        let auth_level =
            AuthLevel::from_database(&auth_level).ok_or(AccountError::SessionInvalid)?;

        if needs_touch {
            // Sliding inactivity window, never beyond the absolute expiry.
            sqlx::query(
                r#"
                UPDATE iam.sessions
                SET last_seen_at = clock_timestamp(),
                    idle_expires_at = LEAST(
                        clock_timestamp() + make_interval(secs => $2::double precision),
                        absolute_expires_at
                    )
                WHERE id = $1
                    AND revoked_at IS NULL
                "#,
            )
            .bind(session_id)
            .bind(inner.settings.session_ttls(audience).0.as_secs_f64())
            .execute(&inner.pool)
            .await?;
        }

        Ok(ActorContext {
            session_id: SessionId::from_uuid(session_id),
            user_id: UserId::from_uuid(user_id),
            audience,
            auth_level,
            auth_time,
            token_digest: digest,
        })
    }

    /// Revokes the session of a secret. Unknown secrets are ignored.
    pub async fn logout(
        &self,
        token: &SecretToken,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let mut transaction = self.inner.pool.begin().await?;

        let revoked =
            revoke_by_digest(&mut transaction, &token.digest(), RevocationReason::Logout).await?;

        if let Some((session_id, user_id)) = revoked {
            audit::append(
                &mut transaction,
                &resource_audit_event(
                    ActorKind::User,
                    Some(user_id),
                    AUDIT_SESSION_REVOKED,
                    AUDIT_RESOURCE_SESSION,
                    session_id.as_uuid(),
                    AuditOutcome::Success,
                    &meta.request_id,
                ),
            )
            .await?;
        }

        transaction.commit().await?;

        Ok(())
    }

    /// Returns the account of the authenticated user.
    pub async fn profile(&self, actor: &ActorContext) -> Result<AccountProfile, AccountError> {
        let row = sqlx::query_as::<_, ProfileRow>(
            r#"
            SELECT id, email_normalized, display_name, status, email_verified_at, created_at
            FROM iam.users
            WHERE id = $1
            "#,
        )
        .bind(actor.user_id.as_uuid())
        .fetch_optional(&self.inner.pool)
        .await?;

        let Some((id, Some(email), display_name, status, email_verified_at, created_at)) = row
        else {
            return Err(AccountError::SessionInvalid);
        };

        Ok(AccountProfile {
            id: UserId::from_uuid(id),
            email,
            display_name,
            status: UserStatus::from_database(&status).ok_or(AccountError::SessionInvalid)?,
            email_verified_at,
            created_at,
        })
    }

    /// Lists the active sessions of the authenticated user.
    pub async fn list_sessions(
        &self,
        actor: &ActorContext,
    ) -> Result<Vec<SessionSummary>, AccountError> {
        let rows = sqlx::query_as::<_, SummaryRow>(
            r#"
            SELECT
                id,
                created_at,
                last_seen_at,
                LEAST(idle_expires_at, absolute_expires_at),
                user_agent
            FROM iam.sessions
            WHERE user_id = $1
                AND audience = $2
                AND revoked_at IS NULL
                AND idle_expires_at > clock_timestamp()
                AND absolute_expires_at > clock_timestamp()
            ORDER BY created_at DESC
            LIMIT $3
            "#,
        )
        .bind(actor.user_id.as_uuid())
        .bind(actor.audience.as_str())
        .bind(MAX_LISTED_SESSIONS)
        .fetch_all(&self.inner.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, created_at, last_seen_at, expires_at, user_agent)| SessionSummary {
                    id: SessionId::from_uuid(id),
                    created_at,
                    last_seen_at,
                    expires_at,
                    user_agent,
                    current: id == actor.session_id.as_uuid(),
                },
            )
            .collect())
    }

    /// Revokes one session of the authenticated user.
    ///
    /// Sessions of other users are reported as `NotFound`, exactly like
    /// unknown identifiers (no BOLA). Returns whether the revoked
    /// session is the current one.
    pub async fn revoke_session(
        &self,
        actor: &ActorContext,
        session_id: SessionId,
        meta: &RequestMeta,
    ) -> Result<bool, AccountError> {
        let mut transaction = self.inner.pool.begin().await?;

        let revoked = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE iam.sessions
            SET revoked_at = clock_timestamp(),
                revocation_reason = $3
            WHERE id = $1
                AND user_id = $2
                AND revoked_at IS NULL
            RETURNING id
            "#,
        )
        .bind(session_id.as_uuid())
        .bind(actor.user_id.as_uuid())
        .bind(RevocationReason::UserRevoked.as_str())
        .fetch_optional(&mut *transaction)
        .await?;

        if revoked.is_none() {
            return Err(AccountError::NotFound);
        }

        audit::append(
            &mut transaction,
            &resource_audit_event(
                ActorKind::User,
                Some(actor.user_id),
                AUDIT_SESSION_REVOKED,
                AUDIT_RESOURCE_SESSION,
                session_id.as_uuid(),
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(session_id == actor.session_id)
    }

    /// Signs the user out everywhere, including the current session.
    ///
    /// Requires the current password (reauthentication). LOT-04.3 will
    /// replace it by a short-lived reauthentication proof.
    pub async fn revoke_all_sessions(
        &self,
        actor: &ActorContext,
        current_password: &str,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        self.confirm_password(actor, current_password).await?;

        let mut transaction = self.inner.pool.begin().await?;

        revoke_user_sessions(&mut transaction, actor.user_id, RevocationReason::RevokeAll).await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::User,
                Some(actor.user_id),
                AUDIT_SESSIONS_REVOKED_ALL,
                actor.user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }

    /// Changes the password of the authenticated user.
    ///
    /// Every session of the account is revoked and a new session is
    /// issued for the caller. The owner is notified by email.
    pub async fn change_password(
        &self,
        actor: &ActorContext,
        current_password: &str,
        new_password: String,
        meta: &RequestMeta,
    ) -> Result<SignedIn, AccountError> {
        let inner = &self.inner;

        let (email, display_name) = self.confirm_password(actor, current_password).await?;

        let email = EmailAddress::parse(&email).map_err(|_| AccountError::SessionInvalid)?;

        let new_password =
            Password::new(new_password, &email).map_err(AccountError::WeakPassword)?;

        let new_hash = inner.hasher.hash(&new_password).await?;

        let mut transaction = inner.pool.begin().await?;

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
        .bind(actor.user_id.as_uuid())
        .bind(&new_hash)
        .fetch_optional(&mut *transaction)
        .await?;

        if updated.is_none() {
            return Err(AccountError::SessionInvalid);
        }

        revoke_user_sessions(
            &mut transaction,
            actor.user_id,
            RevocationReason::PasswordChanged,
        )
        .await?;

        let (new_actor, token) = self
            .insert_session(
                &mut transaction,
                actor.user_id,
                meta.user_agent.as_deref(),
                actor.audience,
                actor.auth_level,
            )
            .await?;

        self.queue_email(
            &mut transaction,
            password_changed_email(&email, display_name.clone()),
        )
        .await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::User,
                Some(actor.user_id),
                AUDIT_PASSWORD_CHANGED,
                actor.user_id,
                AuditOutcome::Success,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        let cookie_max_age = inner.settings.session_ttls(new_actor.audience).1;

        Ok(SignedIn {
            actor: new_actor,
            token,
            display_name,
            cookie_max_age,
        })
    }

    /// Verifies the current password of the authenticated user.
    ///
    /// Returns the normalized email and display name.
    async fn confirm_password(
        &self,
        actor: &ActorContext,
        password: &str,
    ) -> Result<(String, Option<String>), AccountError> {
        let inner = &self.inner;
        let policy = inner.settings.reauth_limit;
        let key = inner
            .lookup_key
            .digest(REAUTH_SCOPE, &actor.user_id.to_string());

        let decision = rate_limit::peek(&inner.pool, REAUTH_SCOPE, &key, policy).await?;

        if !decision.allowed {
            return Err(AccountError::RateLimited {
                retry_after: decision.retry_after,
            });
        }

        let row = sqlx::query_as::<_, (Option<String>, Option<String>, Option<String>)>(
            r#"
            SELECT email_normalized, password_hash, display_name
            FROM iam.users
            WHERE id = $1
                AND status = 'ACTIVE'
            "#,
        )
        .bind(actor.user_id.as_uuid())
        .fetch_optional(&inner.pool)
        .await?;

        let Some((Some(email), stored_hash, display_name)) = row else {
            return Err(AccountError::SessionInvalid);
        };

        if !inner
            .hasher
            .verify_or_dummy(password, stored_hash.as_deref())
            .await?
        {
            rate_limit::hit(&inner.pool, REAUTH_SCOPE, &key, policy).await?;
            return Err(AccountError::ReauthenticationFailed);
        }

        Ok((email, display_name))
    }

    /// Creates a web session in the caller's transaction.
    pub(super) async fn insert_session(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        user_id: UserId,
        user_agent: Option<&str>,
        audience: SessionAudience,
        auth_level: AuthLevel,
    ) -> Result<(ActorContext, SecretToken), AccountError> {
        let (idle_ttl, absolute_ttl) = self.inner.settings.session_ttls(audience);
        let session_id = SessionId::generate();
        let token = SecretToken::generate()?;
        let digest = token.digest();

        let user_agent = user_agent
            .map(|value| value.chars().take(MAX_USER_AGENT_CHARS).collect::<String>())
            .filter(|value| !value.is_empty());

        let auth_time = sqlx::query_scalar::<_, DateTime<Utc>>(
            r#"
            WITH clock AS (SELECT clock_timestamp() AS now)
            INSERT INTO iam.sessions (
                id,
                user_id,
                token_digest,
                audience,
                auth_level,
                auth_time,
                created_at,
                last_seen_at,
                idle_expires_at,
                absolute_expires_at,
                user_agent
            )
            SELECT
                $1, $2, $3, $4, $5,
                clock.now,
                clock.now,
                clock.now,
                clock.now + make_interval(secs => $6::double precision),
                clock.now + make_interval(secs => $7::double precision),
                $8
            FROM clock
            RETURNING auth_time
            "#,
        )
        .bind(session_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(&digest[..])
        .bind(audience.as_str())
        .bind(auth_level.as_str())
        .bind(idle_ttl.as_secs_f64())
        .bind(absolute_ttl.as_secs_f64())
        .bind(user_agent)
        .fetch_one(&mut **transaction)
        .await?;

        Ok((
            ActorContext {
                session_id,
                user_id,
                audience,
                auth_level,
                auth_time,
                token_digest: digest,
            },
            token,
        ))
    }

    /// Failure counters keyed by HMAC pseudonyms: (address + IP) and
    /// address alone. No IP-only counter: carrier-grade NAT would let
    /// one abusive user lock out a whole mobile network.
    fn login_keys(
        &self,
        email: &EmailAddress,
        client_ip: Option<IpAddr>,
    ) -> [(&'static str, [u8; 32], RateLimitPolicy); 2] {
        let inner = &self.inner;
        let ip = client_ip.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());

        [
            (
                LOGIN_ACCOUNT_IP_SCOPE,
                inner.lookup_key.digest(
                    LOGIN_ACCOUNT_IP_SCOPE,
                    &format!("{}\u{0}{ip}", email.as_str()),
                ),
                inner.settings.login_account_ip_limit,
            ),
            (
                LOGIN_ACCOUNT_SCOPE,
                inner.lookup_key.digest(LOGIN_ACCOUNT_SCOPE, email.as_str()),
                inner.settings.login_account_limit,
            ),
        ]
    }

    async fn record_login_failure(
        &self,
        keys: &[(&'static str, [u8; 32], RateLimitPolicy); 2],
    ) -> Result<(), AccountError> {
        for (scope, key, policy) in keys {
            rate_limit::hit(&self.inner.pool, scope, key, *policy).await?;
        }

        Ok(())
    }

    async fn audit_login_failure(
        &self,
        user_id: UserId,
        meta: &RequestMeta,
    ) -> Result<(), AccountError> {
        let mut transaction = self.inner.pool.begin().await?;

        audit::append(
            &mut transaction,
            &audit_event(
                ActorKind::System,
                None,
                AUDIT_LOGIN_FAILED,
                user_id,
                AuditOutcome::Denied,
                &meta.request_id,
            ),
        )
        .await?;

        transaction.commit().await?;

        Ok(())
    }
}

/// Notification sent after any password change or reset.
pub(super) fn password_changed_email(
    email: &EmailAddress,
    display_name: Option<String>,
) -> EmailEnvelopeContent {
    EmailEnvelopeContent {
        template: EmailTemplate::PasswordChanged,
        recipient: email.as_str().to_owned(),
        display_name,
        action_url: None,
        expires_in_hours: None,
        expires_in_minutes: None,
    }
}

/// Revokes the session of a secret digest, whoever owns it.
pub(super) async fn revoke_by_digest(
    transaction: &mut Transaction<'_, Postgres>,
    digest: &[u8; 32],
    reason: RevocationReason,
) -> Result<Option<(SessionId, UserId)>, AccountError> {
    let row = sqlx::query_as::<_, (Uuid, Uuid)>(
        r#"
        UPDATE iam.sessions
        SET revoked_at = clock_timestamp(),
            revocation_reason = $2
        WHERE token_digest = $1
            AND revoked_at IS NULL
        RETURNING id, user_id
        "#,
    )
    .bind(&digest[..])
    .bind(reason.as_str())
    .fetch_optional(&mut **transaction)
    .await?;

    Ok(row.map(|(session_id, user_id)| {
        (SessionId::from_uuid(session_id), UserId::from_uuid(user_id))
    }))
}

/// Revokes every active session of an account.
pub(super) async fn revoke_user_sessions(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    reason: RevocationReason,
) -> Result<u64, AccountError> {
    let result = sqlx::query(
        r#"
        UPDATE iam.sessions
        SET revoked_at = clock_timestamp(),
            revocation_reason = $2
        WHERE user_id = $1
            AND revoked_at IS NULL
        "#,
    )
    .bind(user_id.as_uuid())
    .bind(reason.as_str())
    .execute(&mut **transaction)
    .await?;

    Ok(result.rows_affected())
}
