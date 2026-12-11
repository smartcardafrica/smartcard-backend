/// Purpose of a one-time authentication challenge.
///
/// A token issued for one purpose can never be consumed for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengePurpose {
    EmailVerification,
    PasswordReset,
    /// Link given to a new staff member to choose a password and TOTP.
    StaffEnrollment,

    /// Second step of a staff sign-in, after the password.
    MfaLogin,
}

impl ChallengePurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "EMAIL_VERIFICATION",
            Self::PasswordReset => "PASSWORD_RESET",
            Self::StaffEnrollment => "STAFF_ENROLLMENT",
            Self::MfaLogin => "MFA_LOGIN",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_use_stable_database_values() {
        assert_eq!(
            ChallengePurpose::EmailVerification.as_str(),
            "EMAIL_VERIFICATION"
        );
        assert_eq!(ChallengePurpose::PasswordReset.as_str(), "PASSWORD_RESET");
        assert_eq!(
            ChallengePurpose::StaffEnrollment.as_str(),
            "STAFF_ENROLLMENT"
        );
        assert_eq!(ChallengePurpose::MfaLogin.as_str(), "MFA_LOGIN");
    }
}
