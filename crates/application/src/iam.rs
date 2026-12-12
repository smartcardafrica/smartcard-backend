//! IAM application contracts shared by the API and the worker.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use smartcard_domain::identifiers::EmailEnvelopeId;
use uuid::Uuid;

/// Outbox event requesting the delivery of an encrypted email envelope.
///
/// The payload only contains the envelope identifier: recipients, links
/// and tokens never appear in `operations.outbox`.
pub const EMAIL_REQUESTED_EVENT: &str = "iam.email.requested.v1";

/// Audit resource type for user accounts.
pub const AUDIT_RESOURCE_USER: &str = "iam.user";

/// A new account was created and a verification email was queued.
pub const AUDIT_USER_REGISTERED: &str = "iam.user.registered";

/// A registration targeted an address that already has an account.
pub const AUDIT_REGISTRATION_EXISTING_ACCOUNT: &str = "iam.registration.existing_account";

/// A new email verification challenge was issued.
pub const AUDIT_EMAIL_VERIFICATION_ISSUED: &str = "iam.email_verification.issued";

/// An email address was verified and the account activated.
pub const AUDIT_EMAIL_VERIFIED: &str = "iam.email.verified";

/// Audit resource type for web sessions.
pub const AUDIT_RESOURCE_SESSION: &str = "iam.session";

/// A user signed in and a session was created.
pub const AUDIT_LOGIN_SUCCEEDED: &str = "iam.login.succeeded";

/// A sign-in attempt for an existing account was rejected.
pub const AUDIT_LOGIN_FAILED: &str = "iam.login.failed";

/// A session was revoked (logout, user action, rotation).
pub const AUDIT_SESSION_REVOKED: &str = "iam.session.revoked";

/// All sessions of an account were revoked by its owner.
pub const AUDIT_SESSIONS_REVOKED_ALL: &str = "iam.sessions.revoked_all";

/// A password reset link was issued.
pub const AUDIT_PASSWORD_RESET_ISSUED: &str = "iam.password_reset.issued";

/// A password was replaced through a reset link.
pub const AUDIT_PASSWORD_RESET_COMPLETED: &str = "iam.password_reset.completed";

/// A password was changed by its authenticated owner.
pub const AUDIT_PASSWORD_CHANGED: &str = "iam.password.changed";

/// Audit resource type for MFA factors.
pub const AUDIT_RESOURCE_MFA_CREDENTIAL: &str = "iam.mfa_credential";

/// A staff account was created by an operator (CLI).
pub const AUDIT_STAFF_CREATED: &str = "iam.staff.created";

/// A staff enrollment link was issued or reissued.
pub const AUDIT_STAFF_ENROLLMENT_ISSUED: &str = "iam.staff.enrollment_issued";

/// A staff member chose a password and confirmed a TOTP factor.
pub const AUDIT_STAFF_ENROLLED: &str = "iam.staff.enrolled";

/// A staff password was verified and an MFA challenge issued.
pub const AUDIT_MFA_CHALLENGE_ISSUED: &str = "iam.mfa.challenge_issued";

/// A second-factor verification failed.
pub const AUDIT_MFA_FAILED: &str = "iam.mfa.failed";

/// A recovery code was consumed instead of a TOTP code.
pub const AUDIT_RECOVERY_CODE_USED: &str = "iam.mfa.recovery_code_used";

/// The recovery codes of an account were replaced.
pub const AUDIT_RECOVERY_CODES_ROTATED: &str = "iam.mfa.recovery_codes_rotated";

/// A staff session proved a fresh second factor.
pub const AUDIT_REAUTHENTICATED: &str = "iam.session.reauthenticated";

/// Audit resource type for permissions (authorization refusals).
pub const AUDIT_RESOURCE_PERMISSION: &str = "iam.permission";

/// A staff member lacked the permission required by an action.
pub const AUDIT_AUTHORIZATION_DENIED: &str = "iam.authorization.denied";

/// A role was assigned to a staff member through the API.
pub const AUDIT_ROLE_ASSIGNED: &str = "iam.role.assigned";

/// A role was removed from a staff member.
pub const AUDIT_ROLE_REVOKED: &str = "iam.role.revoked";

/// Every session of a staff member was revoked by another one.
pub const AUDIT_STAFF_SESSIONS_REVOKED: &str = "iam.staff.sessions_revoked";

/// Transactional email templates rendered by the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EmailTemplate {
    EmailVerification,
    AccountAlreadyExists,
    PasswordReset,
    PasswordChanged,
}

impl EmailTemplate {
    /// Returns the stable database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "EMAIL_VERIFICATION",
            Self::AccountAlreadyExists => "ACCOUNT_ALREADY_EXISTS",
            Self::PasswordReset => "PASSWORD_RESET",
            Self::PasswordChanged => "PASSWORD_CHANGED",
        }
    }
}

/// Plaintext content sealed inside an encrypted email envelope.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailEnvelopeContent {
    pub template: EmailTemplate,
    pub recipient: String,
    pub display_name: Option<String>,
    pub action_url: Option<String>,
    pub expires_in_hours: Option<u32>,

    #[serde(default)]
    pub expires_in_minutes: Option<u32>,
}

/// The content contains personal data and one-time secrets.
impl fmt::Debug for EmailEnvelopeContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EmailEnvelopeContent")
            .field("template", &self.template)
            .finish_non_exhaustive()
    }
}

/// Builds the outbox payload of an email request.
pub fn email_requested_payload(envelope_id: EmailEnvelopeId) -> Value {
    json!({ "envelope_id": envelope_id.to_string() })
}

/// Extracts the envelope identifier from an email request payload.
pub fn parse_email_requested_payload(payload: &Value) -> Option<EmailEnvelopeId> {
    let value = payload.get("envelope_id")?.as_str()?;

    Uuid::parse_str(value).ok().map(EmailEnvelopeId::from_uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_use_stable_values() {
        assert_eq!(
            EmailTemplate::EmailVerification.as_str(),
            "EMAIL_VERIFICATION"
        );
        assert_eq!(
            EmailTemplate::AccountAlreadyExists.as_str(),
            "ACCOUNT_ALREADY_EXISTS"
        );
    }

    #[test]
    fn template_serialization_matches_database_values() {
        for template in [
            EmailTemplate::EmailVerification,
            EmailTemplate::AccountAlreadyExists,
            EmailTemplate::PasswordReset,
            EmailTemplate::PasswordChanged,
        ] {
            assert_eq!(serde_json::to_value(template).unwrap(), template.as_str());
        }
    }

    #[test]
    fn email_payload_round_trip() {
        let id = EmailEnvelopeId::generate();

        let payload = email_requested_payload(id);

        assert_eq!(parse_email_requested_payload(&payload), Some(id));
        assert_eq!(payload.as_object().unwrap().len(), 1);
    }

    #[test]
    fn rejects_malformed_email_payloads() {
        for payload in [
            json!({}),
            json!({"envelope_id": 42}),
            json!({"envelope_id": "not-a-uuid"}),
        ] {
            assert_eq!(parse_email_requested_payload(&payload), None);
        }
    }

    #[test]
    fn envelope_debug_output_hides_personal_data() {
        let content = EmailEnvelopeContent {
            template: EmailTemplate::EmailVerification,
            recipient: "secret@example.org".to_owned(),
            display_name: Some("Afi".to_owned()),
            action_url: Some("https://example.org/#token=abc".to_owned()),
            expires_in_hours: Some(24),
            expires_in_minutes: None,
        };

        let output = format!("{content:?}");

        assert!(!output.contains("secret@example.org"));
        assert!(!output.contains("token"));
    }
}
