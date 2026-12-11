//! DTOs of the administration routes (staff sign-in and enrollment).

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use smartcard_domain::iam::password::MAX_PASSWORD_BYTES;
use smartcard_infrastructure::iam::{MfaProof, StaffProfile};

use super::auth::MAX_TOKEN_INPUT_BYTES;
use crate::{error::AppError, extractors::Validate};

/// Longest accepted second-factor input (recovery codes with dashes).
const MAX_MFA_CODE_INPUT_BYTES: usize = 64;

/// First sign-in step succeeded: a second factor is required.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MfaChallengeResponse {
    #[schema(example = "MFA_REQUIRED")]
    pub status: String,

    /// Opaque challenge identifier, valid 5 minutes, single use.
    pub challenge_id: String,

    #[schema(example = json!(["TOTP", "RECOVERY_CODE"]))]
    pub methods: Vec<String>,

    pub expires_at: DateTime<Utc>,
}

/// Second sign-in step: exactly one of `code` and `recovery_code`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MfaVerifyRequest {
    pub challenge_id: String,

    /// 6-digit code of the authenticator application.
    #[schema(example = "123456")]
    pub code: Option<String>,

    /// One of the recovery codes shown at enrollment.
    pub recovery_code: Option<String>,
}

impl MfaVerifyRequest {
    /// Returns the submitted proof (validated by `Validate`).
    pub fn into_proof(self) -> (String, MfaProof) {
        let proof = match (self.code, self.recovery_code) {
            (Some(code), _) => MfaProof::Totp(code),
            (None, Some(code)) => MfaProof::RecoveryCode(code),
            (None, None) => MfaProof::Totp(String::new()),
        };

        (self.challenge_id, proof)
    }
}

impl fmt::Debug for MfaVerifyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MfaVerifyRequest(<redacted>)")
    }
}

impl Validate for MfaVerifyRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.challenge_id.len() > MAX_TOKEN_INPUT_BYTES {
            return Err(AppError::invalid_challenge());
        }

        match (&self.code, &self.recovery_code) {
            (Some(code), None) | (None, Some(code)) if code.len() <= MAX_MFA_CODE_INPUT_BYTES => {
                Ok(())
            }

            (Some(_), Some(_)) | (None, None) => Err(AppError::validation(
                "Provide exactly one of code and recovery_code",
            )),

            _ => Err(AppError::invalid_mfa_code()),
        }
    }
}

/// Enrollment link token, read by the page from the `#token=` fragment.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentStartRequest {
    pub token: String,
}

impl fmt::Debug for EnrollmentStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EnrollmentStartRequest(<redacted>)")
    }
}

impl Validate for EnrollmentStartRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.token.len() > MAX_TOKEN_INPUT_BYTES {
            return Err(AppError::invalid_challenge());
        }

        Ok(())
    }
}

/// TOTP secret to add to an authenticator application.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct EnrollmentStartResponse {
    /// Base32 secret for manual entry.
    pub secret: String,

    /// `otpauth://` URI, to display as a QR code.
    pub otpauth_uri: String,

    #[schema(example = 6)]
    pub digits: u8,

    #[schema(example = 30)]
    pub period_seconds: u64,
}

impl fmt::Debug for EnrollmentStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EnrollmentStartResponse(<redacted>)")
    }
}

/// Completes the enrollment: password and first TOTP code.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentConfirmRequest {
    pub token: String,

    #[schema(format = Password, min_length = 15, max_length = 128)]
    pub password: String,

    #[schema(example = "123456")]
    pub code: String,
}

impl fmt::Debug for EnrollmentConfirmRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EnrollmentConfirmRequest(<redacted>)")
    }
}

impl Validate for EnrollmentConfirmRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.token.len() > MAX_TOKEN_INPUT_BYTES {
            return Err(AppError::invalid_challenge());
        }

        if self.password.len() > MAX_PASSWORD_BYTES {
            return Err(AppError::validation(
                "The password must not exceed 128 characters",
            ));
        }

        if self.code.len() > MAX_MFA_CODE_INPUT_BYTES {
            return Err(AppError::invalid_mfa_code());
        }

        Ok(())
    }
}

/// Recovery codes, shown once. Each code can be used a single time.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct RecoveryCodesResponse {
    #[schema(example = json!(["3f9a-07c2-1b2c-3d4e-5f60-7182-93a4-b5c6"]))]
    pub recovery_codes: Vec<String>,
}

impl fmt::Debug for RecoveryCodesResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCodesResponse(<redacted>)")
    }
}

/// Fresh second factor for sensitive actions.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReauthenticateRequest {
    #[schema(example = "123456")]
    pub code: String,
}

impl fmt::Debug for ReauthenticateRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReauthenticateRequest(<redacted>)")
    }
}

impl Validate for ReauthenticateRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.code.is_empty() || self.code.len() > MAX_MFA_CODE_INPUT_BYTES {
            return Err(AppError::reauth_required());
        }

        Ok(())
    }
}

/// The authenticated staff member.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StaffMeResponse {
    pub id: Uuid,
    pub email: String,
    pub display_name: Option<String>,

    #[schema(example = json!(["SECURITY_ADMIN"]))]
    pub roles: Vec<String>,

    /// Time of the last password + second-factor proof.
    pub auth_time: DateTime<Utc>,
}

impl From<StaffProfile> for StaffMeResponse {
    fn from(profile: StaffProfile) -> Self {
        Self {
            id: profile.account.id.as_uuid(),
            email: profile.account.email,
            display_name: profile.account.display_name,
            roles: profile.roles,
            auth_time: profile.auth_time,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(code: Option<&str>, recovery: Option<&str>) -> MfaVerifyRequest {
        MfaVerifyRequest {
            challenge_id: "challenge".to_owned(),
            code: code.map(str::to_owned),
            recovery_code: recovery.map(str::to_owned),
        }
    }

    #[test]
    fn exactly_one_proof_is_required() {
        assert!(verify(Some("123456"), None).validate().is_ok());
        assert!(verify(None, Some("3f9a-07c2")).validate().is_ok());
        assert!(verify(None, None).validate().is_err());
        assert!(verify(Some("123456"), Some("3f9a")).validate().is_err());
        assert!(verify(Some(&"1".repeat(100)), None).validate().is_err());
    }

    #[test]
    fn debug_output_hides_secrets() {
        let request = verify(Some("123456"), None);

        assert!(!format!("{request:?}").contains("123456"));
    }
}
