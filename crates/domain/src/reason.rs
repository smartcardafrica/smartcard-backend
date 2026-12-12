//! Reasons given by staff for sensitive actions.
//!
//! A reason is recorded in the audit log with the action. It must say
//! why, not only what: a minimum length rejects empty formalities.

/// Shortest accepted reason, in Unicode scalar values.
pub const MIN_REASON_CHARS: usize = 10;

/// Longest accepted reason (`VARCHAR(500)` columns).
pub const MAX_REASON_CHARS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonError {
    TooShort,
    TooLong,
    InvalidCharacters,
}

/// The justification of a sensitive staff action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionReason(String);

impl ActionReason {
    /// Trims and validates a reason.
    ///
    /// Control characters are rejected so the value can never inject
    /// line breaks into logs or exports.
    pub fn parse(input: &str) -> Result<Self, ReasonError> {
        let trimmed = input.trim();
        let length = trimmed.chars().count();

        if length < MIN_REASON_CHARS {
            return Err(ReasonError::TooShort);
        }

        if length > MAX_REASON_CHARS {
            return Err(ReasonError::TooLong);
        }

        if trimmed.chars().any(char::is_control) {
            return Err(ReasonError::InvalidCharacters);
        }

        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_valid_reasons() {
        assert_eq!(
            ActionReason::parse("  Nouvelle responsable finance ")
                .unwrap()
                .as_str(),
            "Nouvelle responsable finance"
        );
    }

    #[test]
    fn rejects_short_reasons() {
        assert_eq!(ActionReason::parse("   ok   "), Err(ReasonError::TooShort));
        assert_eq!(ActionReason::parse(""), Err(ReasonError::TooShort));
    }

    #[test]
    fn counts_characters_not_bytes() {
        assert!(ActionReason::parse("éééééééééé").is_ok());
        assert!(ActionReason::parse(&"é".repeat(500)).is_ok());
        assert_eq!(
            ActionReason::parse(&"é".repeat(501)),
            Err(ReasonError::TooLong)
        );
    }

    #[test]
    fn rejects_control_characters() {
        assert_eq!(
            ActionReason::parse("Départ de l'employé\nINJECTED"),
            Err(ReasonError::InvalidCharacters)
        );
    }
}
