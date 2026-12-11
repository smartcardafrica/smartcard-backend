//! Time-based one-time passwords (RFC 6238).
//!
//! Parameters: HMAC-SHA-1, 6 digits, 30-second steps, one step of
//! tolerance on each side (clock drift). These are the parameters every
//! authenticator application supports. TOTP is not phishing-resistant:
//! WebAuthn is reserved for a later lot.
//!
//! Verification returns the matched time step so that the caller can
//! persist it and refuse any code from the same or an earlier step
//! (replay protection).

use std::fmt;

use totp_rs::{Algorithm, Builder, Totp};

use crate::crypto::{CryptoError, random_bytes};

/// 160-bit secrets, the size recommended by RFC 4226.
pub const TOTP_SECRET_BYTES: usize = 20;

pub const TOTP_DIGITS: u8 = 6;

pub const TOTP_PERIOD_SECONDS: u64 = 30;

/// Accepted steps around the current one (±30 seconds).
const TOTP_TOLERANCE_STEPS: u16 = 1;

/// Issuer shown by authenticator applications.
const TOTP_ISSUER: &str = "SmartCard";

/// A TOTP shared secret. Never logged, never stored unencrypted.
pub struct TotpSecret([u8; TOTP_SECRET_BYTES]);

impl TotpSecret {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(random_bytes::<TOTP_SECRET_BYTES>()?))
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Secret in base32, for manual entry in an authenticator.
    pub fn base32(&self) -> String {
        self.totp("").secret().to_base32()
    }

    /// `otpauth://totp/...` URI, rendered as a QR code by the frontend.
    ///
    /// Fails only for account names containing `:`, which normalized
    /// email addresses never contain.
    pub fn otpauth_uri(&self, account_name: &str) -> Option<String> {
        self.totp(account_name).to_url().ok()
    }

    /// Code of the step containing `unix_time` (tests and tooling).
    pub fn code_at(&self, unix_time: u64) -> String {
        self.totp("").generate(unix_time).to_string()
    }

    /// Returns the matched time step, or `None` for an invalid code.
    ///
    /// Malformed input is rejected before any computation. Comparisons
    /// are constant-time (`totp-rs`). The caller must still refuse a step
    /// that is not greater than the last accepted one.
    pub fn verify(&self, code: &str, unix_time: u64) -> Option<u64> {
        if code.len() != usize::from(TOTP_DIGITS) || !code.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }

        self.totp("").check(code, unix_time)
    }

    fn totp(&self, account_name: &str) -> Totp {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(TOTP_DIGITS)
            .with_skew(TOTP_TOLERANCE_STEPS)
            .with_step_duration(TOTP_PERIOD_SECONDS)
            .with_secret(self.0)
            .with_issuer(Some(TOTP_ISSUER))
            .with_account_name(account_name)
            .build()
            .expect("Static TOTP parameters and 160-bit secrets are valid")
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TotpSecret(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B secret for SHA-1.
    fn rfc_secret() -> TotpSecret {
        TotpSecret::from_bytes(b"12345678901234567890").unwrap()
    }

    #[test]
    fn matches_rfc_6238_vectors() {
        // RFC values are 8 digits; the last 6 digits are the 6-digit code.
        for (time, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(rfc_secret().code_at(time), expected, "{time}");
        }
    }

    #[test]
    fn returns_the_matched_step() {
        let secret = rfc_secret();
        let now = 1_234_567_890;
        let step = now / TOTP_PERIOD_SECONDS;

        assert_eq!(secret.verify(&secret.code_at(now), now), Some(step));
        assert_eq!(
            secret.verify(&secret.code_at(now - 30), now),
            Some(step - 1)
        );
        assert_eq!(
            secret.verify(&secret.code_at(now + 30), now),
            Some(step + 1)
        );
    }

    #[test]
    fn rejects_codes_outside_the_window() {
        let secret = rfc_secret();
        let now = 1_234_567_890;

        assert_eq!(secret.verify(&secret.code_at(now - 90), now), None);
        assert_eq!(secret.verify(&secret.code_at(now + 90), now), None);
    }

    #[test]
    fn rejects_malformed_codes() {
        let secret = rfc_secret();

        for code in ["", "12345", "1234567", "12345a", " 12345", "１２３４５６"] {
            assert_eq!(secret.verify(code, 59), None, "{code}");
        }
    }

    #[test]
    fn builds_an_otpauth_uri() {
        let uri = rfc_secret().otpauth_uri("staff@example.test").unwrap();

        assert!(uri.starts_with("otpauth://totp/SmartCard:staff%40example.test?"));
        assert!(uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        assert!(uri.contains("issuer=SmartCard"));
        assert_eq!(rfc_secret().base32(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn generated_secrets_are_distinct_and_redacted() {
        let first = TotpSecret::generate().unwrap();
        let second = TotpSecret::generate().unwrap();

        assert_ne!(first.as_bytes(), second.as_bytes());
        assert_eq!(format!("{first:?}"), "TotpSecret(<redacted>)");
    }
}
