//! Cryptographic building blocks for IAM.
//!
//! - one-time tokens: 256-bit CSPRNG values, stored only as SHA-256 digests;
//! - envelopes: XChaCha20-Poly1305 with key identifiers for rotation,
//!   used for email envelopes and, with a dedicated keyring, MFA secrets;
//! - lookup keys: HMAC-SHA-256 pseudonyms for anti-abuse counters.
//! - CSRF keys: HMAC-SHA-256 tokens bound to a session or pre-session.

use std::fmt;

use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Size of a one-time token in bytes (256 bits).
pub const SECRET_TOKEN_BYTES: usize = 32;

/// Length of a base64url-encoded token without padding.
pub const SECRET_TOKEN_LENGTH: usize = 43;

/// Size of a symmetric key in bytes.
pub const SYMMETRIC_KEY_BYTES: usize = 32;

/// Size of an XChaCha20-Poly1305 nonce in bytes.
pub const ENVELOPE_NONCE_BYTES: usize = 24;

const MAX_KEY_ID_LENGTH: usize = 32;
const MAX_ENVELOPE_KEYS: usize = 8;
const ENVELOPE_AAD_CONTEXT: &str = "smartcard/email-envelope/v1";

/// Associated-data context of TOTP secrets (dedicated MFA keyring).
pub const MFA_SECRET_AAD_CONTEXT: &str = "smartcard/mfa-secret/v1";
/// Associated-data context of NFC write passwords (dedicated keyring).
pub const NFC_PASSWORD_AAD_CONTEXT: &str = "smartcard/nfc-password/v1";

const CSRF_CONTEXT: &str = "smartcard/csrf/v1";
const CSRF_NONCE_BYTES: usize = 16;
const CSRF_MAC_BYTES: usize = 32;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("secure random generation failed")]
    Random,

    #[error("encryption key is not configured")]
    UnknownKey,

    #[error("authenticated encryption failed")]
    Encryption,

    #[error("authenticated decryption failed")]
    Decryption,
}

/// Fills an array with bytes from the operating system CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0_u8; N];

    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;

    Ok(bytes)
}

/// Computes a SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A one-time secret delivered to a user, for example in an email link.
///
/// Only its SHA-256 digest is persisted. A digest without a key is
/// sufficient because the token carries 256 bits of entropy.
pub struct SecretToken(String);

impl SecretToken {
    pub fn generate() -> Result<Self, CryptoError> {
        let bytes = random_bytes::<SECRET_TOKEN_BYTES>()?;

        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Accepts only canonical 43-character base64url tokens.
    pub fn parse(value: &str) -> Option<Self> {
        if value.len() != SECRET_TOKEN_LENGTH {
            return None;
        }

        let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;

        // Re-encoding rejects non-canonical trailing bits.
        (decoded.len() == SECRET_TOKEN_BYTES && URL_SAFE_NO_PAD.encode(&decoded) == value)
            .then(|| Self(value.to_owned()))
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns the value stored in the database.
    pub fn digest(&self) -> [u8; 32] {
        sha256(self.0.as_bytes())
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretToken(<redacted>)")
    }
}

/// A 256-bit symmetric key loaded from configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct SymmetricKey([u8; SYMMETRIC_KEY_BYTES]);

impl SymmetricKey {
    pub const fn from_bytes(bytes: [u8; SYMMETRIC_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// Parses a base64url key without padding (43 characters).
    pub fn parse(value: &str) -> Result<Self> {
        let decoded = URL_SAFE_NO_PAD
            .decode(value.trim())
            .map_err(|_| anyhow!("Keys must be base64url-encoded without padding"))?;

        let bytes: [u8; SYMMETRIC_KEY_BYTES] = decoded
            .try_into()
            .map_err(|_| anyhow!("Keys must contain exactly 32 bytes"))?;

        ensure!(
            bytes.iter().any(|byte| *byte != 0),
            "Keys must not be all zeros"
        );

        Ok(Self(bytes))
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SymmetricKey(<redacted>)")
    }
}

/// An envelope encrypted with a configured key.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub key_id: String,
    pub nonce: [u8; ENVELOPE_NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

/// Envelope keys indexed by key identifier.
///
/// New envelopes always use the active key. Older keys stay configured
/// until every envelope encrypted with them has expired.
#[derive(Clone)]
pub struct EnvelopeKeyring {
    keys: Vec<(String, SymmetricKey)>,
    active_key_id: String,

    /// Domain separation: data sealed for one purpose never opens with
    /// a keyring configured for another purpose.
    aad_context: &'static str,
}

impl EnvelopeKeyring {
    pub fn new(keys: Vec<(String, SymmetricKey)>, active_key_id: &str) -> Result<Self> {
        ensure!(!keys.is_empty(), "At least one envelope key is required");

        ensure!(
            keys.len() <= MAX_ENVELOPE_KEYS,
            "Too many envelope keys are configured"
        );

        for (index, (key_id, key)) in keys.iter().enumerate() {
            validate_key_id(key_id)?;

            let duplicated = keys[..index]
                .iter()
                .any(|(other_id, other_key)| other_id == key_id || other_key == key);

            ensure!(
                !duplicated,
                "Envelope key identifiers and keys must be unique"
            );
        }

        ensure!(
            keys.iter().any(|(key_id, _)| key_id == active_key_id),
            "The active envelope key identifier is not configured"
        );

        Ok(Self {
            keys,
            active_key_id: active_key_id.to_owned(),
            aad_context: ENVELOPE_AAD_CONTEXT,
        })
    }
    /// Returns the same keys bound to another associated-data context.
    pub fn with_aad_context(mut self, aad_context: &'static str) -> Self {
        self.aad_context = aad_context;
        self
    }
    /// Returns the associated-data context of this keyring.
    pub fn aad_context(&self) -> &'static str {
        self.aad_context
    }

    /// Parses `key-id:base64url-key` entries separated by commas.
    pub fn parse(keyring: &str, active_key_id: &str) -> Result<Self> {
        let mut keys = Vec::new();

        for entry in keyring.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (key_id, key) = entry
                .split_once(':')
                .ok_or_else(|| anyhow!("Envelope keys must use the key-id:key format"))?;

            keys.push((key_id.trim().to_owned(), SymmetricKey::parse(key)?));
        }

        Self::new(keys, active_key_id.trim())
    }

    /// Returns a deterministic keyring for tests. Never use in deployments.
    pub fn for_testing() -> Self {
        Self::new(
            vec![(
                "test-1".to_owned(),
                SymmetricKey::from_bytes([0x11; SYMMETRIC_KEY_BYTES]),
            )],
            "test-1",
        )
        .expect("Static testing keyring must be valid")
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    pub fn contains_key(&self, key: &SymmetricKey) -> bool {
        self.keys.iter().any(|(_, configured)| configured == key)
    }

    /// Reports whether two keyrings have a key in common.
    pub fn shares_key_with(&self, other: &Self) -> bool {
        self.keys.iter().any(|(_, key)| other.contains_key(key))
    }

    fn cipher(&self, key_id: &str) -> Result<XChaCha20Poly1305, CryptoError> {
        let (_, key) = self
            .keys
            .iter()
            .find(|(configured_id, _)| configured_id == key_id)
            .ok_or(CryptoError::UnknownKey)?;

        Ok(XChaCha20Poly1305::new(&Key::from(key.0)))
    }

    /// Encrypts an envelope bound to its identifier and template.
    pub fn seal(
        &self,
        envelope_id: Uuid,
        template: &str,
        plaintext: &[u8],
    ) -> Result<SealedEnvelope, CryptoError> {
        let key_id = self.active_key_id.clone();
        let cipher = self.cipher(&key_id)?;

        // 192-bit random nonces make collisions negligible.
        let nonce = random_bytes::<ENVELOPE_NONCE_BYTES>()?;
        let aad = envelope_aad(self.aad_context, envelope_id, template, &key_id);

        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Encryption)?;

        Ok(SealedEnvelope {
            key_id,
            nonce,
            ciphertext,
        })
    }

    /// Decrypts an envelope and verifies its binding.
    pub fn open(
        &self,
        envelope_id: Uuid,
        template: &str,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = self.cipher(key_id)?;

        let nonce: [u8; ENVELOPE_NONCE_BYTES] =
            nonce.try_into().map_err(|_| CryptoError::Decryption)?;

        let aad = envelope_aad(self.aad_context, envelope_id, template, key_id);

        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::Decryption)
    }
}

impl fmt::Debug for EnvelopeKeyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<&str> = self.keys.iter().map(|(id, _)| id.as_str()).collect();

        formatter
            .debug_struct("EnvelopeKeyring")
            .field("key_ids", &key_ids)
            .field("active_key_id", &self.active_key_id)
            .field("aad_context", &self.aad_context)
            .finish()
    }
}

/// HMAC key producing stable pseudonyms for anti-abuse counters.
///
/// The database never stores the raw email address of a counter key.
#[derive(Clone)]
pub struct LookupKey(SymmetricKey);

impl LookupKey {
    pub const fn new(key: SymmetricKey) -> Self {
        Self(key)
    }

    pub fn parse(value: &str) -> Result<Self> {
        Ok(Self(SymmetricKey::parse(value)?))
    }

    /// Returns a deterministic key for tests. Never use in deployments.
    pub fn for_testing() -> Self {
        Self(SymmetricKey::from_bytes([0x22; SYMMETRIC_KEY_BYTES]))
    }

    pub fn key(&self) -> &SymmetricKey {
        &self.0
    }

    /// Computes a domain-separated pseudonym for `value` within `scope`.
    pub fn digest(&self, scope: &str, value: &str) -> [u8; 32] {
        let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(&self.0.0)
            .expect("HMAC accepts keys of any length");

        mac.update(scope.as_bytes());
        mac.update(&[0]);
        mac.update(value.as_bytes());

        mac.finalize().into_bytes().into()
    }
}

impl fmt::Debug for LookupKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LookupKey(<redacted>)")
    }
}

/// What a CSRF token is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrfBinding {
    /// Digest of the authenticated session secret.
    Session,

    /// Digest of the anonymous pre-session secret (login, registration).
    PreSession,

    /// Digest of a staff session secret (administration application).
    StaffSession,

    /// Digest of a staff pre-session secret (staff sign-in, enrollment).
    StaffPreSession,
}

impl CsrfBinding {
    const fn label(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::PreSession => "pre-session",
            Self::StaffSession => "staff-session",
            Self::StaffPreSession => "staff-pre-session",
        }
    }
}

/// HMAC key for signed double-submit CSRF tokens.
///
/// A token is `nonce || HMAC(key, context, binding kind, binding digest,
/// nonce)`. It is useless without the HttpOnly cookie it is bound to,
/// and it cannot be forged without the key. No server state is needed.
#[derive(Clone)]
pub struct CsrfKey(SymmetricKey);

impl CsrfKey {
    pub const fn new(key: SymmetricKey) -> Self {
        Self(key)
    }

    pub fn parse(value: &str) -> Result<Self> {
        Ok(Self(SymmetricKey::parse(value)?))
    }

    /// Returns a deterministic key for tests. Never use in deployments.
    pub fn for_testing() -> Self {
        Self(SymmetricKey::from_bytes([0x44; SYMMETRIC_KEY_BYTES]))
    }

    pub fn key(&self) -> &SymmetricKey {
        &self.0
    }

    /// Issues a token bound to the digest of a cookie secret.
    pub fn issue(&self, kind: CsrfBinding, binding: &[u8; 32]) -> Result<String, CryptoError> {
        let nonce = random_bytes::<CSRF_NONCE_BYTES>()?;

        let mut token = Vec::with_capacity(CSRF_NONCE_BYTES + CSRF_MAC_BYTES);
        token.extend_from_slice(&nonce);
        token.extend_from_slice(&self.mac(kind, binding, &nonce).finalize().into_bytes());

        Ok(URL_SAFE_NO_PAD.encode(token))
    }

    /// Verifies a token in constant time.
    pub fn verify(&self, token: &str, kind: CsrfBinding, binding: &[u8; 32]) -> bool {
        if token.len() > 128 {
            return false;
        }

        let Ok(decoded) = URL_SAFE_NO_PAD.decode(token) else {
            return false;
        };

        if decoded.len() != CSRF_NONCE_BYTES + CSRF_MAC_BYTES {
            return false;
        }

        let (nonce, tag) = decoded.split_at(CSRF_NONCE_BYTES);

        self.mac(kind, binding, nonce).verify_slice(tag).is_ok()
    }

    fn mac(&self, kind: CsrfBinding, binding: &[u8; 32], nonce: &[u8]) -> HmacSha256 {
        let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(&self.0.0)
            .expect("HMAC accepts keys of any length");

        mac.update(CSRF_CONTEXT.as_bytes());
        mac.update(&[0]);
        mac.update(kind.label().as_bytes());
        mac.update(&[0]);
        mac.update(binding);
        mac.update(nonce);

        mac
    }
}

impl fmt::Debug for CsrfKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CsrfKey(<redacted>)")
    }
}

fn validate_key_id(key_id: &str) -> Result<()> {
    if key_id.is_empty()
        || key_id.len() > MAX_KEY_ID_LENGTH
        || !key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("Key identifiers must contain 1 to 32 characters [A-Za-z0-9_-]");
    }

    Ok(())
}

fn envelope_aad(context: &str, envelope_id: Uuid, template: &str, key_id: &str) -> String {
    format!("{context}\u{0}{envelope_id}\u{0}{template}\u{0}{key_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(bytes: [u8; 32]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn generates_canonical_tokens() {
        let token = SecretToken::generate().unwrap();

        assert_eq!(token.expose_secret().len(), SECRET_TOKEN_LENGTH);
        assert!(SecretToken::parse(token.expose_secret()).is_some());
    }

    #[test]
    fn generates_distinct_tokens() {
        let first = SecretToken::generate().unwrap();
        let second = SecretToken::generate().unwrap();

        assert_ne!(first.expose_secret(), second.expose_secret());
        assert_ne!(first.digest(), second.digest());
    }

    #[test]
    fn token_digest_is_stable_sha256() {
        let token = SecretToken::parse(&encoded([7; 32])).unwrap();

        assert_eq!(token.digest(), sha256(token.expose_secret().as_bytes()));
        assert_eq!(token.digest(), token.digest());
    }

    #[test]
    fn rejects_malformed_tokens() {
        let valid = encoded([7; 32]);

        // The last character only carries 4 significant bits: '9' sets
        // a trailing bit and must not be accepted as an alias.
        let mut non_canonical = valid.clone();
        non_canonical.pop();
        non_canonical.push('9');

        for value in [
            non_canonical,
            String::new(),
            "short".to_owned(),
            format!("{valid}="),
            valid.replace('B', "+"),
            "!".repeat(SECRET_TOKEN_LENGTH),
        ] {
            assert!(SecretToken::parse(&value).is_none(), "{value} accepted");
        }
    }

    #[test]
    fn token_debug_output_is_redacted() {
        let token = SecretToken::generate().unwrap();

        assert!(!format!("{token:?}").contains(token.expose_secret()));
    }

    #[test]
    fn parses_symmetric_keys() {
        assert!(SymmetricKey::parse(&encoded([3; 32])).is_ok());
        assert!(SymmetricKey::parse(&encoded([0; 32])).is_err());
        assert!(SymmetricKey::parse("too-short").is_err());
        assert!(SymmetricKey::parse(&URL_SAFE_NO_PAD.encode([3_u8; 16])).is_err());
    }

    #[test]
    fn envelope_round_trip() {
        let keyring = EnvelopeKeyring::for_testing();
        let id = Uuid::now_v7();

        let sealed = keyring.seal(id, "EMAIL_VERIFICATION", b"hello").unwrap();

        assert_eq!(sealed.key_id, "test-1");
        assert_ne!(sealed.ciphertext, b"hello");

        let plaintext = keyring
            .open(
                id,
                "EMAIL_VERIFICATION",
                &sealed.key_id,
                &sealed.nonce,
                &sealed.ciphertext,
            )
            .unwrap();

        assert_eq!(plaintext, b"hello");
    }

    #[test]
    fn envelopes_are_bound_to_their_context() {
        let email = EnvelopeKeyring::for_testing();
        let mfa = EnvelopeKeyring::for_testing().with_aad_context(MFA_SECRET_AAD_CONTEXT);
        let id = Uuid::now_v7();

        let sealed = mfa.seal(id, "TOTP", b"secret").unwrap();

        assert!(
            email
                .open(
                    id,
                    "TOTP",
                    &sealed.key_id,
                    &sealed.nonce,
                    &sealed.ciphertext
                )
                .is_err()
        );

        assert_eq!(
            mfa.open(
                id,
                "TOTP",
                &sealed.key_id,
                &sealed.nonce,
                &sealed.ciphertext
            )
            .unwrap(),
            b"secret"
        );
    }

    #[test]
    fn envelope_is_bound_to_identifier_and_template() {
        let keyring = EnvelopeKeyring::for_testing();
        let id = Uuid::now_v7();

        let sealed = keyring.seal(id, "EMAIL_VERIFICATION", b"hello").unwrap();

        let other_id = keyring.open(
            Uuid::now_v7(),
            "EMAIL_VERIFICATION",
            &sealed.key_id,
            &sealed.nonce,
            &sealed.ciphertext,
        );

        let other_template = keyring.open(
            id,
            "ACCOUNT_ALREADY_EXISTS",
            &sealed.key_id,
            &sealed.nonce,
            &sealed.ciphertext,
        );

        assert_eq!(other_id, Err(CryptoError::Decryption));
        assert_eq!(other_template, Err(CryptoError::Decryption));
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let keyring = EnvelopeKeyring::for_testing();
        let id = Uuid::now_v7();

        let mut sealed = keyring.seal(id, "EMAIL_VERIFICATION", b"hello").unwrap();

        sealed.ciphertext[0] ^= 1;

        assert_eq!(
            keyring.open(
                id,
                "EMAIL_VERIFICATION",
                &sealed.key_id,
                &sealed.nonce,
                &sealed.ciphertext
            ),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn rotated_keyring_still_opens_previous_envelopes() {
        let old = EnvelopeKeyring::parse(&format!("k1:{}", encoded([1; 32])), "k1").unwrap();

        let rotated = EnvelopeKeyring::parse(
            &format!("k2:{},k1:{}", encoded([2; 32]), encoded([1; 32])),
            "k2",
        )
        .unwrap();

        let id = Uuid::now_v7();
        let sealed = old.seal(id, "EMAIL_VERIFICATION", b"hello").unwrap();

        assert_eq!(rotated.active_key_id(), "k2");

        assert_eq!(
            rotated
                .open(
                    id,
                    "EMAIL_VERIFICATION",
                    "k1",
                    &sealed.nonce,
                    &sealed.ciphertext
                )
                .unwrap(),
            b"hello"
        );

        assert_eq!(
            rotated.seal(id, "EMAIL_VERIFICATION", b"x").unwrap().key_id,
            "k2"
        );
    }

    #[test]
    fn unknown_key_identifiers_are_rejected() {
        let keyring = EnvelopeKeyring::for_testing();

        assert_eq!(
            keyring.open(
                Uuid::now_v7(),
                "EMAIL_VERIFICATION",
                "missing",
                &[0; 24],
                b""
            ),
            Err(CryptoError::UnknownKey)
        );
    }

    #[test]
    fn rejects_invalid_keyrings() {
        let key = encoded([1; 32]);

        for (keyring, active) in [
            (String::new(), "k1"),
            (format!("k1:{key}"), "k2"),
            (format!("k1:{key},k1:{}", encoded([2; 32])), "k1"),
            (format!("k1:{key},k2:{key}"), "k1"),
            (format!("bad id:{key}"), "bad id"),
            (key.clone(), "k1"),
        ] {
            assert!(EnvelopeKeyring::parse(&keyring, active).is_err());
        }
    }

    #[test]
    fn keyring_debug_output_hides_keys() {
        let keyring = EnvelopeKeyring::for_testing();

        let output = format!("{keyring:?}");

        assert!(output.contains("test-1"));
        assert!(!output.contains("17"));
    }

    #[test]
    fn lookup_digests_are_scoped_and_deterministic() {
        let key = LookupKey::for_testing();

        let first = key.digest("iam.register", "user@example.org");

        assert_eq!(first, key.digest("iam.register", "user@example.org"));
        assert_ne!(first, key.digest("iam.resend", "user@example.org"));
        assert_ne!(first, key.digest("iam.register", "other@example.org"));

        let other_key = LookupKey::new(SymmetricKey::from_bytes([0x33; 32]));

        assert_ne!(first, other_key.digest("iam.register", "user@example.org"));
    }

    #[test]
    fn csrf_tokens_are_bound_to_kind_and_binding() {
        let key = CsrfKey::for_testing();
        let binding = sha256(b"session-secret");

        let token = key.issue(CsrfBinding::Session, &binding).unwrap();

        assert!(key.verify(&token, CsrfBinding::Session, &binding));
        assert!(!key.verify(&token, CsrfBinding::PreSession, &binding));
        assert!(!key.verify(&token, CsrfBinding::StaffSession, &binding));
        assert!(!key.verify(&token, CsrfBinding::Session, &sha256(b"other")));

        let other_key = CsrfKey::new(SymmetricKey::from_bytes([0x55; 32]));

        assert!(!other_key.verify(&token, CsrfBinding::Session, &binding));
    }

    #[test]
    fn csrf_tokens_are_unique_and_reject_garbage() {
        let key = CsrfKey::for_testing();
        let binding = sha256(b"pre-session");

        let first = key.issue(CsrfBinding::PreSession, &binding).unwrap();
        let second = key.issue(CsrfBinding::PreSession, &binding).unwrap();

        assert_ne!(first, second);

        for garbage in [
            "",
            "abc",
            "!!!!",
            &"A".repeat(200),
            &first[..first.len() - 1],
        ] {
            assert!(!key.verify(garbage, CsrfBinding::PreSession, &binding));
        }
    }
}
