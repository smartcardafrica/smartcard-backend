use std::fmt;

/// Maximum length of a forward-path address (RFC 5321).
pub const MAX_EMAIL_LENGTH: usize = 254;

const MAX_LOCAL_PART_LENGTH: usize = 64;
const MAX_DOMAIN_LENGTH: usize = 253;
const MAX_LABEL_LENGTH: usize = 63;

/// Special characters allowed in an unquoted local part (RFC 5322 atext).
const LOCAL_PART_SPECIALS: &str = "!#$%&'*+-/=?^_`{|}~";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailAddressError {
    Empty,
    TooLong,
    UnsupportedCharacters,
    InvalidFormat,
}

/// A normalized email address used as the account login identifier.
///
/// Normalization policy (stable, documented in LOT-04.1):
/// - surrounding whitespace is removed;
/// - the whole address is converted to ASCII lowercase;
/// - dots and `+` aliases are preserved: `a.b+x@example.org` and
///   `ab@example.org` are different accounts;
/// - only ASCII addresses with an unquoted local part are accepted;
/// - IP literal domains are rejected.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EmailAddress(String);

impl EmailAddress {
    /// Validates and normalizes a user-provided email address.
    pub fn parse(input: &str) -> Result<Self, EmailAddressError> {
        let trimmed = input.trim();

        if trimmed.is_empty() {
            return Err(EmailAddressError::Empty);
        }

        if trimmed.len() > MAX_EMAIL_LENGTH {
            return Err(EmailAddressError::TooLong);
        }

        if !trimmed.is_ascii() {
            return Err(EmailAddressError::UnsupportedCharacters);
        }

        let normalized = trimmed.to_ascii_lowercase();

        let (local_part, domain) = normalized
            .split_once('@')
            .ok_or(EmailAddressError::InvalidFormat)?;

        if domain.contains('@') {
            return Err(EmailAddressError::InvalidFormat);
        }

        validate_local_part(local_part)?;
        validate_domain(domain)?;

        Ok(Self(normalized))
    }

    /// Returns the normalized address.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the normalized local part (before `@`).
    pub fn local_part(&self) -> &str {
        self.0.split_once('@').map_or("", |(local, _)| local)
    }

    /// Returns the normalized domain (after `@`).
    pub fn domain(&self) -> &str {
        self.0.split_once('@').map_or("", |(_, domain)| domain)
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

/// Email addresses are personal data: never print them by accident.
impl fmt::Debug for EmailAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EmailAddress(<redacted>)")
    }
}

fn validate_local_part(local_part: &str) -> Result<(), EmailAddressError> {
    if local_part.is_empty() || local_part.len() > MAX_LOCAL_PART_LENGTH {
        return Err(EmailAddressError::InvalidFormat);
    }

    if local_part.starts_with('.') || local_part.ends_with('.') || local_part.contains("..") {
        return Err(EmailAddressError::InvalidFormat);
    }

    let valid = local_part.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || character == '.'
            || LOCAL_PART_SPECIALS.contains(character)
    });

    if valid {
        Ok(())
    } else {
        Err(EmailAddressError::InvalidFormat)
    }
}

fn validate_domain(domain: &str) -> Result<(), EmailAddressError> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LENGTH || !domain.contains('.') {
        return Err(EmailAddressError::InvalidFormat);
    }

    let labels: Vec<&str> = domain.split('.').collect();

    for label in &labels {
        let valid = !label.is_empty()
            && label.len() <= MAX_LABEL_LENGTH
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-');

        if !valid {
            return Err(EmailAddressError::InvalidFormat);
        }
    }

    // A purely numeric top-level label indicates an IP address, not a domain.
    let top_level_is_numeric = labels
        .last()
        .is_some_and(|label| label.chars().all(|character| character.is_ascii_digit()));

    if top_level_is_numeric {
        return Err(EmailAddressError::InvalidFormat);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_surrounding_whitespace() {
        let email = EmailAddress::parse("  Afi.Dossou@Example.TG ").unwrap();

        assert_eq!(email.as_str(), "afi.dossou@example.tg");
        assert_eq!(email.local_part(), "afi.dossou");
        assert_eq!(email.domain(), "example.tg");
    }

    #[test]
    fn preserves_dots_and_aliases() {
        let dotted = EmailAddress::parse("a.b+promo@gmail.com").unwrap();
        let plain = EmailAddress::parse("ab@gmail.com").unwrap();

        assert_eq!(dotted.as_str(), "a.b+promo@gmail.com");
        assert_ne!(dotted, plain);
    }

    #[test]
    fn accepts_common_valid_addresses() {
        for value in [
            "user@example.org",
            "first_last@sub.example.co",
            "o'neil@example.org",
            "x@a-b.example",
            "user-123@example.test",
        ] {
            assert!(
                EmailAddress::parse(value).is_ok(),
                "{value} should be valid"
            );
        }
    }

    #[test]
    fn rejects_invalid_addresses() {
        for value in [
            "plainaddress",
            "@example.org",
            "user@",
            "user@@example.org",
            "a@b@example.org",
            "user@example",
            ".user@example.org",
            "user.@example.org",
            "us..er@example.org",
            "user@-example.org",
            "user@example-.org",
            "user@exa_mple.org",
            "user@example..org",
            "user@127.0.0.1",
            "user name@example.org",
            "\"quoted\"@example.org",
            "user@[127.0.0.1]",
        ] {
            assert_eq!(
                EmailAddress::parse(value),
                Err(EmailAddressError::InvalidFormat),
                "{value} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_empty_values() {
        assert_eq!(EmailAddress::parse("   "), Err(EmailAddressError::Empty));
    }

    #[test]
    fn rejects_non_ascii_addresses() {
        assert_eq!(
            EmailAddress::parse("élodie@example.org"),
            Err(EmailAddressError::UnsupportedCharacters)
        );
    }

    #[test]
    fn enforces_length_limits() {
        let long_local = format!("{}@example.org", "a".repeat(65));

        assert_eq!(
            EmailAddress::parse(&long_local),
            Err(EmailAddressError::InvalidFormat)
        );

        let too_long = format!("user@{}.org", "a".repeat(260));

        assert_eq!(
            EmailAddress::parse(&too_long),
            Err(EmailAddressError::TooLong)
        );
    }

    #[test]
    fn debug_output_is_redacted() {
        let email = EmailAddress::parse("secret@example.org").unwrap();

        assert!(!format!("{email:?}").contains("secret"));
    }
}
