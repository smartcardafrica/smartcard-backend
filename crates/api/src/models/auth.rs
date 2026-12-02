use std::fmt;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use smartcard_domain::iam::{
    display_name::MAX_DISPLAY_NAME_CHARS, email::MAX_EMAIL_LENGTH, password::MAX_PASSWORD_BYTES,
};

use crate::{error::AppError, extractors::Validate};

/// Cheap size guards applied before domain validation.
///
/// They bound the work done on hostile input. The domain types perform
/// the real validation and normalization.
const MAX_EMAIL_INPUT_BYTES: usize = MAX_EMAIL_LENGTH + 64;
const MAX_DISPLAY_NAME_INPUT_BYTES: usize = MAX_DISPLAY_NAME_CHARS * 4 + 64;
const MAX_TOKEN_INPUT_BYTES: usize = 128;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    #[schema(example = "client@example.invalid", max_length = 254)]
    pub email: String,

    /// 15 to 128 characters. No composition rules.
    #[schema(format = Password, min_length = 15, max_length = 128)]
    pub password: String,

    #[schema(example = "Afi Dossou", max_length = 100)]
    pub display_name: String,
}

/// Passwords must never reach logs through `Debug`.
impl fmt::Debug for RegisterRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RegisterRequest(<redacted>)")
    }
}

impl Validate for RegisterRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.email.len() > MAX_EMAIL_INPUT_BYTES {
            return Err(AppError::validation("The email address is invalid"));
        }

        if self.password.len() > MAX_PASSWORD_BYTES {
            return Err(AppError::validation(
                "The password must not exceed 128 characters",
            ));
        }

        if self.display_name.len() > MAX_DISPLAY_NAME_INPUT_BYTES {
            return Err(AppError::validation("The display name is invalid"));
        }

        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyEmailRequest {
    /// Token read by the web page from the `#token=` URL fragment.
    pub token: String,
}

impl fmt::Debug for VerifyEmailRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifyEmailRequest(<redacted>)")
    }
}

impl Validate for VerifyEmailRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.token.len() > MAX_TOKEN_INPUT_BYTES {
            return Err(AppError::invalid_challenge());
        }

        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResendVerificationRequest {
    #[schema(example = "client@example.invalid", max_length = 254)]
    pub email: String,
}

impl fmt::Debug for ResendVerificationRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ResendVerificationRequest(<redacted>)")
    }
}

impl Validate for ResendVerificationRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.email.len() > MAX_EMAIL_INPUT_BYTES {
            return Err(AppError::validation("The email address is invalid"));
        }

        Ok(())
    }
}

/// Generic acknowledgement that never reveals account existence.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AcceptedResponse {
    #[schema(example = "ACCEPTED")]
    pub status: String,
}

impl AcceptedResponse {
    pub fn accepted() -> Self {
        Self {
            status: "ACCEPTED".to_owned(),
        }
    }
}
