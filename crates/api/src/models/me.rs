use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use smartcard_domain::iam::password::MAX_PASSWORD_BYTES;
use smartcard_infrastructure::iam::{AccountProfile, SessionSummary};

use crate::{error::AppError, extractors::Validate};

/// The authenticated account.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MeResponse {
    pub id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    #[schema(example = "ACTIVE")]
    pub status: String,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl From<AccountProfile> for MeResponse {
    fn from(profile: AccountProfile) -> Self {
        Self {
            id: profile.id.as_uuid(),
            email: profile.email,
            display_name: profile.display_name,
            status: profile.status.as_str().to_owned(),
            email_verified_at: profile.email_verified_at,
            created_at: profile.created_at,
        }
    }
}

/// An active session of the account. Never contains secrets.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SessionResponse {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub user_agent: Option<String>,

    /// True for the session making this request.
    pub current: bool,
}

impl From<SessionSummary> for SessionResponse {
    fn from(session: SessionSummary) -> Self {
        Self {
            id: session.id.as_uuid(),
            created_at: session.created_at,
            last_seen_at: session.last_seen_at,
            expires_at: session.expires_at,
            user_agent: session.user_agent,
            current: session.current,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SessionListResponse {
    pub sessions: Vec<SessionResponse>,
}

/// Reauthentication with the current password.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeAllSessionsRequest {
    #[schema(format = Password, max_length = 128)]
    pub current_password: String,
}

impl fmt::Debug for RevokeAllSessionsRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RevokeAllSessionsRequest(<redacted>)")
    }
}

impl Validate for RevokeAllSessionsRequest {
    fn validate(&self) -> Result<(), AppError> {
        validate_current_password(&self.current_password)
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    #[schema(format = Password, max_length = 128)]
    pub current_password: String,

    #[schema(format = Password, min_length = 15, max_length = 128)]
    pub new_password: String,
}

impl fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChangePasswordRequest(<redacted>)")
    }
}

impl Validate for ChangePasswordRequest {
    fn validate(&self) -> Result<(), AppError> {
        validate_current_password(&self.current_password)?;

        if self.new_password.len() > MAX_PASSWORD_BYTES {
            return Err(AppError::validation(
                "The password must not exceed 128 characters",
            ));
        }

        Ok(())
    }
}

fn validate_current_password(value: &str) -> Result<(), AppError> {
    if value.is_empty() || value.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::reauth_required());
    }

    Ok(())
}
