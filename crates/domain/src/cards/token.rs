//! Public token of a card: the identifier printed in its QR code and
//! written in its NFC chip.
//!
//! The token is public by nature (anyone holding the card can read it)
//! but unguessable: 130 random bits, so nobody can enumerate the cards
//! of other people. It never changes, is never reused and never allows
//! claiming a card on its own (the activation code does).

use std::fmt;

/// Number of characters of a token.
pub const PUBLIC_TOKEN_LENGTH: usize = 26;

/// Random bytes needed to build a token (130 of their 136 bits are used).
pub const PUBLIC_TOKEN_RANDOM_BYTES: usize = 17;

/// RFC 4648 base32 alphabet, lowercase: no `0`, `1`, `8` or `9`, so a
/// token read aloud over the phone cannot be confused with `o` or `l`.
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Public, immutable and unguessable identifier of a card.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicCardToken(String);

impl PublicCardToken {
    /// Builds a token from CSPRNG output (5 bits per character).
    pub fn from_random_bytes(bytes: [u8; PUBLIC_TOKEN_RANDOM_BYTES]) -> Self {
        let mut token = String::with_capacity(PUBLIC_TOKEN_LENGTH);
        let mut buffer: u16 = 0;
        let mut bits = 0;
        let mut bytes = bytes.into_iter();

        while token.len() < PUBLIC_TOKEN_LENGTH {
            if bits < 5 {
                // 17 bytes provide 136 bits for 26 x 5 = 130 bits.
                let byte = bytes.next().unwrap_or_default();

                buffer = (buffer << 8) | u16::from(byte);
                bits += 8;
            }

            bits -= 5;

            let index = usize::from((buffer >> bits) & 0x1f);

            token.push(char::from(ALPHABET[index]));
        }

        Self(token)
    }

    /// Accepts exactly 26 characters of the lowercase base32 alphabet.
    ///
    /// No normalization: a token with an uppercase letter is unknown.
    pub fn parse(value: &str) -> Option<Self> {
        let valid = value.len() == PUBLIC_TOKEN_LENGTH
            && value.bytes().all(|byte| ALPHABET.contains(&byte));

        valid.then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PublicCardToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for PublicCardToken {
    // Public but not useful in logs: only its length is shown.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicCardToken(<26 chars>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_five_bits_per_character() {
        let zero = PublicCardToken::from_random_bytes([0; PUBLIC_TOKEN_RANDOM_BYTES]);
        let ones = PublicCardToken::from_random_bytes([0xff; PUBLIC_TOKEN_RANDOM_BYTES]);

        assert_eq!(zero.as_str(), "a".repeat(PUBLIC_TOKEN_LENGTH));
        assert_eq!(ones.as_str(), "7".repeat(PUBLIC_TOKEN_LENGTH));

        // 0b10000 then zeros: the first 5 bits select the 17th letter.
        let mut bytes = [0; PUBLIC_TOKEN_RANDOM_BYTES];

        bytes[0] = 0b1000_0000;

        assert!(
            PublicCardToken::from_random_bytes(bytes)
                .as_str()
                .starts_with("qa")
        );

        // The 130th bit (second bit of byte 16) is used, the last 6 not.
        let mut last = [0; PUBLIC_TOKEN_RANDOM_BYTES];

        last[16] = 0b0100_0000;

        assert!(
            PublicCardToken::from_random_bytes(last)
                .as_str()
                .ends_with('b')
        );

        last[16] = 0b0011_1111;

        assert_eq!(
            PublicCardToken::from_random_bytes(last).as_str(),
            "a".repeat(PUBLIC_TOKEN_LENGTH)
        );
    }

    #[test]
    fn generated_tokens_parse() {
        let token = PublicCardToken::from_random_bytes([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65,
            0x43, 0x21, 0x99,
        ]);

        assert_eq!(token.as_str().len(), PUBLIC_TOKEN_LENGTH);
        assert_eq!(PublicCardToken::parse(token.as_str()), Some(token));
    }

    #[test]
    fn rejects_malformed_tokens() {
        let valid = "abcdefghijklmnopqrstuvwxyz";

        assert!(PublicCardToken::parse(valid).is_some());

        for value in [
            "",
            "abc",
            "abcdefghijklmnopqrstuvwxy",
            "abcdefghijklmnopqrstuvwxyz2",
            "Abcdefghijklmnopqrstuvwxyz",
            "abcdefghijklmnopqrstuvwxy1",
            "abcdefghijklmnopqrstuvwxy8",
            "abcdefghijklmnopqrstuvwxy-",
            "abcdefghijklmnopqrstuvwxyé",
        ] {
            assert!(PublicCardToken::parse(value).is_none(), "{value}");
        }
    }

    #[test]
    fn debug_output_hides_the_token() {
        let token = PublicCardToken::parse("abcdefghijklmnopqrstuvwxyz").unwrap();

        assert!(!format!("{token:?}").contains("abcdef"));
    }
}
