//! Web session vocabulary.

/// The application zone a session belongs to.
///
/// Customer and staff sessions use different cookies and are never
/// interchangeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAudience {
    CustomerWeb,
    StaffWeb,
}

impl SessionAudience {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CustomerWeb => "CUSTOMER_WEB",
            Self::StaffWeb => "STAFF_WEB",
        }
    }

    pub fn from_database(value: &str) -> Option<Self> {
        match value {
            "CUSTOMER_WEB" => Some(Self::CustomerWeb),
            "STAFF_WEB" => Some(Self::StaffWeb),
            _ => None,
        }
    }
}

/// Strength of the authentication that created the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLevel {
    Password,
    Mfa,
}

impl AuthLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "PASSWORD",
            Self::Mfa => "MFA",
        }
    }

    pub fn from_database(value: &str) -> Option<Self> {
        match value {
            "PASSWORD" => Some(Self::Password),
            "MFA" => Some(Self::Mfa),
            _ => None,
        }
    }
}

/// Why a session stopped being valid before its expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    Logout,
    UserRevoked,
    RevokeAll,
    Rotated,
    PasswordChanged,
    PasswordReset,

    /// Revoked by an operator (MFA reset, enrollment reissue).
    AdminRevoked,
}

impl RevocationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logout => "LOGOUT",
            Self::UserRevoked => "USER_REVOKED",
            Self::RevokeAll => "REVOKE_ALL",
            Self::Rotated => "ROTATED",
            Self::PasswordChanged => "PASSWORD_CHANGED",
            Self::PasswordReset => "PASSWORD_RESET",
            Self::AdminRevoked => "ADMIN_REVOKED",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audiences_round_trip() {
        for audience in [SessionAudience::CustomerWeb, SessionAudience::StaffWeb] {
            assert_eq!(
                SessionAudience::from_database(audience.as_str()),
                Some(audience)
            );
        }

        assert_eq!(SessionAudience::from_database("ADMIN"), None);
    }

    #[test]
    fn auth_levels_round_trip() {
        for level in [AuthLevel::Password, AuthLevel::Mfa] {
            assert_eq!(AuthLevel::from_database(level.as_str()), Some(level));
        }
    }

    #[test]
    fn revocation_reasons_use_database_values() {
        assert_eq!(RevocationReason::Logout.as_str(), "LOGOUT");
        assert_eq!(RevocationReason::PasswordReset.as_str(), "PASSWORD_RESET");
    }
}
