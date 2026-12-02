/// Maximum display name length in Unicode scalar values.
pub const MAX_DISPLAY_NAME_CHARS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayNameError {
    Empty,
    TooLong,
    InvalidCharacters,
}

/// The name shown to the account owner and in transactional emails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayName(String);

impl DisplayName {
    /// Trims and validates a user-provided display name.
    ///
    /// Control characters are rejected so the value can never inject
    /// line breaks into emails or logs.
    pub fn parse(input: &str) -> Result<Self, DisplayNameError> {
        let trimmed = input.trim();

        if trimmed.is_empty() {
            return Err(DisplayNameError::Empty);
        }

        if trimmed.chars().count() > MAX_DISPLAY_NAME_CHARS {
            return Err(DisplayNameError::TooLong);
        }

        if trimmed.chars().any(char::is_control) {
            return Err(DisplayNameError::InvalidCharacters);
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
    fn trims_valid_names() {
        assert_eq!(
            DisplayName::parse("  Afi Dossou ").unwrap().as_str(),
            "Afi Dossou"
        );
    }

    #[test]
    fn rejects_empty_names() {
        assert_eq!(DisplayName::parse(" \t "), Err(DisplayNameError::Empty));
    }

    #[test]
    fn rejects_long_names() {
        assert_eq!(
            DisplayName::parse(&"a".repeat(101)),
            Err(DisplayNameError::TooLong)
        );
    }

    #[test]
    fn rejects_control_characters() {
        assert_eq!(
            DisplayName::parse("Afi\r\nBcc: attacker"),
            Err(DisplayNameError::InvalidCharacters)
        );
    }
}
