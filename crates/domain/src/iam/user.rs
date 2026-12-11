/// Lifecycle state of a user account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    PendingVerification,
    Active,
    Suspended,
    DeletionPending,
    Deleted,
}

impl UserStatus {
    /// Returns the stable database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingVerification => "PENDING_VERIFICATION",
            Self::Active => "ACTIVE",
            Self::Suspended => "SUSPENDED",
            Self::DeletionPending => "DELETION_PENDING",
            Self::Deleted => "DELETED",
        }
    }

    /// Parses the stable database representation.
    pub fn from_database(value: &str) -> Option<Self> {
        match value {
            "PENDING_VERIFICATION" => Some(Self::PendingVerification),
            "ACTIVE" => Some(Self::Active),
            "SUSPENDED" => Some(Self::Suspended),
            "DELETION_PENDING" => Some(Self::DeletionPending),
            "DELETED" => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// Customer and staff accounts are separate identities.
///
/// The type is fixed at creation. Staff accounts are created by the
/// `smartcard-admin` CLI and always sign in with MFA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountType {
    Customer,
    Staff,
}

impl AccountType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Customer => "CUSTOMER",
            Self::Staff => "STAFF",
        }
    }

    pub fn from_database(value: &str) -> Option<Self> {
        match value {
            "CUSTOMER" => Some(Self::Customer),
            "STAFF" => Some(Self::Staff),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_values_round_trip() {
        for status in [
            UserStatus::PendingVerification,
            UserStatus::Active,
            UserStatus::Suspended,
            UserStatus::DeletionPending,
            UserStatus::Deleted,
        ] {
            assert_eq!(UserStatus::from_database(status.as_str()), Some(status));
        }
    }

    #[test]
    fn rejects_unknown_values() {
        assert_eq!(UserStatus::from_database("active"), None);
    }

    #[test]
    fn account_types_round_trip() {
        for kind in [AccountType::Customer, AccountType::Staff] {
            assert_eq!(AccountType::from_database(kind.as_str()), Some(kind));
        }

        assert_eq!(AccountType::from_database("ADMIN"), None);
    }
}
