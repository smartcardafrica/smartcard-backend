use std::fmt;

use uuid::Uuid;

/// Declares a strongly typed UUID version 7 identifier.
///
/// Each identifier is a distinct type, so a `UserId` can never be
/// passed where an `EventId` is expected.
macro_rules! uuid_identifier {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(Uuid);

        impl $name {
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }

            pub const fn from_uuid(value: Uuid) -> Self {
                Self(value)
            }

            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

uuid_identifier!(
    /// Strongly typed identifier for a durable event.
    EventId
);

uuid_identifier!(
    /// Identifier of a user account.
    UserId
);

uuid_identifier!(
    /// Identifier of a one-time authentication challenge.
    AuthChallengeId
);

uuid_identifier!(
    /// Identifier of an encrypted transactional email envelope.
    EmailEnvelopeId
);

uuid_identifier!(
    /// Public identifier of a web session (never its secret).
    SessionId
);

uuid_identifier!(
    /// Identifier of an MFA factor (TOTP today, WebAuthn later).
    MfaCredentialId
);

uuid_identifier!(
    /// Identifier of a single-use MFA recovery code.
    RecoveryCodeId
);

uuid_identifier!(
    /// Identifier of a supplier batch of cards.
    BatchId
);

uuid_identifier!(
    /// Internal identifier of a card (never its public token).
    CardId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_version_seven_identifiers() {
        let id = EventId::generate();

        assert_eq!(id.as_uuid().get_version_num(), 7);
    }

    #[test]
    fn generates_distinct_identifiers() {
        assert_ne!(EventId::generate(), EventId::generate());
    }

    #[test]
    fn preserves_existing_uuid() {
        let uuid = Uuid::now_v7();

        let id = EventId::from_uuid(uuid);

        assert_eq!(id.as_uuid(), uuid);
    }

    #[test]
    fn displays_underlying_uuid() {
        let uuid = Uuid::now_v7();

        assert_eq!(EventId::from_uuid(uuid).to_string(), uuid.to_string());
    }

    #[test]
    fn iam_identifiers_use_version_seven() {
        assert_eq!(UserId::generate().as_uuid().get_version_num(), 7);
        assert_eq!(AuthChallengeId::generate().as_uuid().get_version_num(), 7);
        assert_eq!(EmailEnvelopeId::generate().as_uuid().get_version_num(), 7);
        assert_eq!(SessionId::generate().as_uuid().get_version_num(), 7);
        assert_eq!(MfaCredentialId::generate().as_uuid().get_version_num(), 7);
        assert_eq!(RecoveryCodeId::generate().as_uuid().get_version_num(), 7);
    }
}
