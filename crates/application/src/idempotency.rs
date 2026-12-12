use serde_json::Value;

/// Shortest accepted `Idempotency-Key` (a UUID has 36 characters).
pub const MIN_IDEMPOTENCY_KEY_CHARS: usize = 16;

/// Longest accepted `Idempotency-Key` (`VARCHAR(128)`).
pub const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;

/// Result of checking an idempotency record.
#[derive(Debug, Clone, PartialEq)]
pub enum IdempotencyDecision {
    /// The current transaction owns the new record.
    New,

    /// A previously committed response can be returned.
    Replay { status: i16, body: Value },

    /// The same key was used for another request.
    Conflict,

    /// The key is outside its supported replay window.
    Expired,

    /// An incomplete record already exists.
    InProgress,
}

/// A client-chosen key identifying one intention (UUID recommended).
///
/// Never an authentication: the key is always scoped to the
/// authenticated principal, the route and its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Accepts 16 to 128 ASCII letters, digits, `-` and `_`.
    pub fn parse(value: &str) -> Option<Self> {
        let valid = (MIN_IDEMPOTENCY_KEY_CHARS..=MAX_IDEMPOTENCY_KEY_CHARS).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');

        valid.then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_uuids_and_random_tokens() {
        for key in [
            "0b0b8e4e-3a5c-4f0e-9a49-5d1c0d6f7a21",
            "Zm9vYmFyYmF6cXV4cXV1eA",
            "abcdefghijklmnop",
        ] {
            assert_eq!(IdempotencyKey::parse(key).unwrap().as_str(), key);
        }

        assert!(IdempotencyKey::parse(&"a".repeat(128)).is_some());
    }

    #[test]
    fn rejects_short_long_and_unsafe_keys() {
        for key in [
            "",
            "short",
            "abcdefghijklmno",
            "with space inside the key",
            "line\nbreak-in-the-key",
            "clé-avec-accents-1234",
            "semi;colon;semi;colon",
        ] {
            assert!(IdempotencyKey::parse(key).is_none(), "{key:?}");
        }

        assert!(IdempotencyKey::parse(&"a".repeat(129)).is_none());
    }
}
