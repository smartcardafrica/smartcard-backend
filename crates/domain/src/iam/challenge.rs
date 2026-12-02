/// Purpose of a one-time authentication challenge.
///
/// A token issued for one purpose can never be consumed for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengePurpose {
    EmailVerification,
    PasswordReset,
}

impl ChallengePurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "EMAIL_VERIFICATION",
            Self::PasswordReset => "PASSWORD_RESET",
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
    }
}
