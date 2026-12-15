//! Staff authorization vocabulary.
//!
//! The role and permission catalog lives in PostgreSQL (`iam.roles`,
//! `iam.permissions`, `iam.role_permissions`). Code only names the
//! permissions it checks: a role is never a shortcut (`if admin`).

/// A permission key of `iam.permissions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permission(&'static str);

impl Permission {
    /// Read the role catalog and the staff list, assign and revoke
    /// staff roles.
    pub const IAM_ROLES_ASSIGN: Self = Self("iam.roles.assign");

    /// Revoke every session of a staff member.
    pub const IAM_STAFF_SESSIONS_REVOKE: Self = Self("iam.staff.sessions.revoke");

    /// Create supplier batches, mark them ordered, cancel them.
    pub const INVENTORY_BATCHES_CREATE: Self = Self("inventory.batches.create");

    /// Read batches.
    pub const INVENTORY_READ: Self = Self("inventory.read");

    /// Issue the cards of a batch (tokens and write passwords).
    pub const CARDS_PROVISION: Self = Self("cards.provision");

    /// Read cards, never their secrets.
    pub const CARDS_READ_STAFF: Self = Self("cards.read.staff");

    /// Export the supplier file of a batch (URLs and NFC write passwords).
    pub const CARDS_SUPPLIER_FILE_EXPORT: Self = Self("cards.supplier_file.export");

    /// Every permission checked by the code. Each one must exist in
    /// the catalog (verified by the PostgreSQL test suite).
    pub const CHECKED: [Self; 7] = [
        Self::IAM_ROLES_ASSIGN,
        Self::IAM_STAFF_SESSIONS_REVOKE,
        Self::INVENTORY_BATCHES_CREATE,
        Self::INVENTORY_READ,
        Self::CARDS_PROVISION,
        Self::CARDS_READ_STAFF,
        Self::CARDS_SUPPLIER_FILE_EXPORT,
    ];
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// The role that manages roles. Its last active holder cannot lose it.
pub const SECURITY_ADMIN_ROLE: &str = "SECURITY_ADMIN";

/// Longest role key accepted by `iam.roles.key`.
const MAX_ROLE_KEY_CHARS: usize = 64;

/// Checks the syntax of a role key (`^[A-Z][A-Z0-9_]{1,63}$`).
///
/// Existence and assignability are checked against the catalog.
pub fn is_role_key(value: &str) -> bool {
    let mut characters = value.chars();

    matches!(characters.next(), Some('A'..='Z'))
        && (2..=MAX_ROLE_KEY_CHARS).contains(&value.len())
        && characters.all(|character| matches!(character, 'A'..='Z' | '0'..='9' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_permissions_use_catalog_syntax() {
        for permission in Permission::CHECKED {
            let key = permission.as_str();

            assert!(key.contains('.'));
            assert!(
                key.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '.' || c == '_')
            );
        }
    }

    #[test]
    fn accepts_catalog_role_keys() {
        for key in ["SECURITY_ADMIN", "SALES", "AUDITOR", "A1"] {
            assert!(is_role_key(key), "{key}");
        }

        assert!(is_role_key(SECURITY_ADMIN_ROLE));
    }

    #[test]
    fn rejects_malformed_role_keys() {
        for key in [
            "",
            "A",
            "sales",
            "1SALES",
            "_SALES",
            "SALES-TEAM",
            "SALES ",
            "SÉCURITÉ",
        ] {
            assert!(!is_role_key(key), "{key}");
        }

        assert!(!is_role_key(&"A".repeat(65)));
        assert!(is_role_key(&"A".repeat(64)));
    }
}
