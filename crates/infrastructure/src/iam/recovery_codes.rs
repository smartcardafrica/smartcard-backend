//! Single-use MFA recovery codes.
//!
//! Each code carries 128 random bits, shown once as 32 hexadecimal
//! characters in groups of four (`3f9a-07c2-...`). Only an HMAC of the
//! normalized code is stored, keyed by the lookup key: a database dump
//! alone does not allow testing guesses offline.

use crate::crypto::{CryptoError, LookupKey, random_bytes};

/// Codes issued at enrollment and at each rotation.
pub const RECOVERY_CODE_COUNT: usize = 10;

const RECOVERY_CODE_BYTES: usize = 16;
const RECOVERY_CODE_HEX_LENGTH: usize = RECOVERY_CODE_BYTES * 2;
const RECOVERY_CODE_SCOPE: &str = "iam.mfa.recovery_code";

/// Longest accepted input, separators and spaces included.
const MAX_RECOVERY_CODE_INPUT: usize = 64;

/// Generates a code in its display form.
pub fn generate() -> Result<String, CryptoError> {
    let bytes = random_bytes::<RECOVERY_CODE_BYTES>()?;

    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();

    Ok(hex
        .as_bytes()
        .chunks(4)
        .map(|group| std::str::from_utf8(group).expect("Hexadecimal is ASCII"))
        .collect::<Vec<_>>()
        .join("-"))
}

/// Removes separators and case; `None` when the input cannot be a code.
pub fn normalize(input: &str) -> Option<String> {
    if input.len() > MAX_RECOVERY_CODE_INPUT {
        return None;
    }

    let normalized: String = input
        .chars()
        .filter(|character| !matches!(character, '-' | ' '))
        .map(|character| character.to_ascii_lowercase())
        .collect();

    (normalized.len() == RECOVERY_CODE_HEX_LENGTH
        && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then_some(normalized)
}

/// Digest stored in `iam.mfa_recovery_codes.code_digest`.
pub fn digest(lookup_key: &LookupKey, normalized: &str) -> [u8; 32] {
    lookup_key.digest(RECOVERY_CODE_SCOPE, normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_have_the_display_format() {
        let code = generate().unwrap();

        assert_eq!(code.len(), 39);
        assert_eq!(code.split('-').count(), 8);
        assert_eq!(normalize(&code).unwrap().len(), 32);
        assert_ne!(code, generate().unwrap());
    }

    #[test]
    fn normalization_ignores_case_and_separators() {
        let code = "3F9A-07C2 1b2c-3d4e-5f60-7182-93a4-b5c6";

        assert_eq!(
            normalize(code).as_deref(),
            Some("3f9a07c21b2c3d4e5f60718293a4b5c6")
        );
    }

    #[test]
    fn rejects_malformed_codes() {
        for input in [
            "",
            "3f9a",
            "zz9a07c21b2c3d4e5f60718293a4b5c6",
            &"a".repeat(80),
        ] {
            assert_eq!(normalize(input), None, "{input}");
        }
    }

    #[test]
    fn digests_are_deterministic() {
        let normalized = normalize(&generate().unwrap()).unwrap();

        assert_eq!(
            digest(&LookupKey::for_testing(), &normalized),
            digest(&LookupKey::for_testing(), &normalized)
        );
    }
}
