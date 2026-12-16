//! Functional lifecycle of a card (cahier des charges §4.6).
//!
//! ```text
//! CREATED -> PROVISIONED -> READY -> ACTIVE <-> LOST
//! ACTIVE/LOST -> DISABLED -> ACTIVE
//! any non-terminal state -> REVOKED (terminal, irreversible)
//! ```
//!
//! Production, stock and commercial states are tracked separately.
//! LOT-05.0 only creates cards (CREATED) and revokes the cards of a
//! cancelled batch; the other transitions arrive with LOT-08.

/// State of a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardStatus {
    /// Token generated, chip not yet verified.
    Created,
    /// Chip written and read back.
    Provisioned,
    /// Quality check passed, can be activated.
    Ready,
    /// Linked to a profile.
    Active,
    /// Declared lost by its owner.
    Lost,
    /// Suspended.
    Disabled,
    /// Permanently withdrawn. Never reversed.
    Revoked,
}

impl CardStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "CREATED",
            Self::Provisioned => "PROVISIONED",
            Self::Ready => "READY",
            Self::Active => "ACTIVE",
            Self::Lost => "LOST",
            Self::Disabled => "DISABLED",
            Self::Revoked => "REVOKED",
        }
    }

    pub fn from_database(value: &str) -> Option<Self> {
        Some(match value {
            "CREATED" => Self::Created,
            "PROVISIONED" => Self::Provisioned,
            "READY" => Self::Ready,
            "ACTIVE" => Self::Active,
            "LOST" => Self::Lost,
            "DISABLED" => Self::Disabled,
            "REVOKED" => Self::Revoked,
            _ => return None,
        })
    }

    /// Whether the card can still change state.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Revoked)
    }

    /// What the public page of a card may say about it.
    pub const fn public_status(self) -> PublicCardStatus {
        match self {
            Self::Created | Self::Provisioned | Self::Ready => PublicCardStatus::PendingActivation,
            Self::Active => PublicCardStatus::Active,
            Self::Lost => PublicCardStatus::Lost,
            Self::Disabled => PublicCardStatus::Disabled,
            Self::Revoked => PublicCardStatus::Revoked,
        }
    }
}

/// State of a card as shown to anyone scanning it.
///
/// Internal production states are not exposed: a card that is not yet
/// activated is simply waiting for its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicCardStatus {
    PendingActivation,
    Active,
    Lost,
    Disabled,
    Revoked,
}

impl PublicCardStatus {
    /// Stable lowercase value of the public API.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingActivation => "pending_activation",
            Self::Active => "active",
            Self::Lost => "lost",
            Self::Disabled => "disabled",
            Self::Revoked => "revoked",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [CardStatus; 7] = [
        CardStatus::Created,
        CardStatus::Provisioned,
        CardStatus::Ready,
        CardStatus::Active,
        CardStatus::Lost,
        CardStatus::Disabled,
        CardStatus::Revoked,
    ];

    #[test]
    fn database_values_round_trip() {
        for status in ALL {
            assert_eq!(CardStatus::from_database(status.as_str()), Some(status));
        }

        assert_eq!(CardStatus::from_database("created"), None);
        assert_eq!(CardStatus::from_database(""), None);
    }

    #[test]
    fn only_revocation_is_terminal() {
        for status in ALL {
            assert_eq!(status.is_terminal(), status == CardStatus::Revoked);
        }
    }

    #[test]
    fn production_states_are_not_public() {
        for status in [
            CardStatus::Created,
            CardStatus::Provisioned,
            CardStatus::Ready,
        ] {
            assert_eq!(status.public_status(), PublicCardStatus::PendingActivation);
        }

        assert_eq!(CardStatus::Revoked.public_status().as_str(), "revoked");
        assert_eq!(
            PublicCardStatus::PendingActivation.as_str(),
            "pending_activation"
        );
    }
}
