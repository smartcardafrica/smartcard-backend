use anyhow::{Result, bail, ensure};

use smartcard_infrastructure::crypto::{EnvelopeKeyring, LookupKey};

use super::settings::read_env;

/// Application-level keys of the API process.
///
/// Keys are generated with `scripts/generate-key.sh` and are never
/// committed. They are distinct from database and SMTP credentials.
#[derive(Debug, Clone)]
pub struct CryptoConfig {
    /// Encrypts email envelopes read by the worker.
    pub envelope_keyring: EnvelopeKeyring,

    /// Pseudonymizes identifiers used as anti-abuse counter keys.
    pub lookup_key: LookupKey,
}

impl CryptoConfig {
    pub fn from_env() -> Result<Self> {
        let keyring = required("CRYPTO_ENVELOPE_KEYS")?;
        let active_key_id = required("CRYPTO_ENVELOPE_ACTIVE_KEY_ID")?;
        let lookup_key = required("CRYPTO_LOOKUP_KEY")?;

        Ok(Self {
            envelope_keyring: EnvelopeKeyring::parse(&keyring, &active_key_id)?,
            lookup_key: LookupKey::parse(&lookup_key)?,
        })
    }

    /// Returns deterministic keys for isolated tests.
    pub fn for_testing() -> Self {
        Self {
            envelope_keyring: EnvelopeKeyring::for_testing(),
            lookup_key: LookupKey::for_testing(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        // One key, one purpose.
        ensure!(
            !self.envelope_keyring.contains_key(self.lookup_key.key()),
            "CRYPTO_LOOKUP_KEY must differ from every envelope key"
        );

        Ok(())
    }
}

fn required(key: &str) -> Result<String> {
    let value = read_env(key, "")?;

    if value.trim().is_empty() {
        bail!("{key} is required (see .env.example)");
    }

    Ok(value)
}

#[cfg(test)]
mod tests {
    use smartcard_infrastructure::crypto::SymmetricKey;

    use super::*;

    #[test]
    fn accepts_testing_configuration() {
        assert!(CryptoConfig::for_testing().validate().is_ok());
    }

    #[test]
    fn rejects_key_reuse() {
        let config = CryptoConfig {
            envelope_keyring: EnvelopeKeyring::new(
                vec![("k1".to_owned(), SymmetricKey::from_bytes([9; 32]))],
                "k1",
            )
            .unwrap(),
            lookup_key: LookupKey::new(SymmetricKey::from_bytes([9; 32])),
        };

        assert!(config.validate().is_err());
    }
}
