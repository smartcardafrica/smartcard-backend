use anyhow::{Result, anyhow, bail, ensure};

use smartcard_domain::cards::PublicBaseUrl;

use super::{environment::Environment, settings::read_env};

/// Top-level domains reserved for tests and documentation (RFC 2606).
const RESERVED_SUFFIXES: [&str; 4] = [".test", ".example", ".invalid", ".localhost"];

/// Card settings of the API process.
#[derive(Debug, Clone)]
pub struct CardsConfig {
    /// Origin of the URLs written in the chips and printed in the QR
    /// codes of new batches, for example
    /// `https://tap.smartcardafrica.online`.
    ///
    /// Each batch keeps the value it was created with: changing it only
    /// affects batches created afterwards.
    pub public_base_url: PublicBaseUrl,
}

impl CardsConfig {
    pub fn from_env() -> Result<Self> {
        let value = read_env("CARDS_PUBLIC_BASE_URL", "")?;

        if value.trim().is_empty() {
            bail!("CARDS_PUBLIC_BASE_URL is required (see .env.example)");
        }

        Ok(Self {
            public_base_url: PublicBaseUrl::parse(value.trim()).ok_or_else(|| {
                anyhow!(
                    "CARDS_PUBLIC_BASE_URL must be an https origin without path, \
                     for example https://tap.smartcardafrica.online"
                )
            })?,
        })
    }

    pub fn for_testing() -> Self {
        Self {
            public_base_url: PublicBaseUrl::parse("https://tap.smartcard.test")
                .expect("Static testing URL must be valid"),
        }
    }

    pub fn validate(&self, environment: Environment) -> Result<()> {
        if environment.is_production() || environment.is_staging() {
            let authority = self.public_base_url.as_str().trim_start_matches("https://");
            let host = authority.split(':').next().unwrap_or_default();

            ensure!(
                !RESERVED_SUFFIXES
                    .iter()
                    .any(|suffix| host.ends_with(suffix)),
                "CARDS_PUBLIC_BASE_URL must use a real domain in public environments"
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(url: &str) -> CardsConfig {
        CardsConfig {
            public_base_url: PublicBaseUrl::parse(url).unwrap(),
        }
    }

    #[test]
    fn accepts_testing_configuration() {
        assert!(
            CardsConfig::for_testing()
                .validate(Environment::Testing)
                .is_ok()
        );
    }

    #[test]
    fn public_environments_reject_reserved_domains() {
        let real = config("https://tap.smartcardafrica.online");

        for environment in [Environment::Staging, Environment::Production] {
            assert!(real.validate(environment).is_ok());

            for url in [
                "https://tap.smartcard.test",
                "https://tap.smartcard.example",
                "https://tap.smartcard.invalid",
                "https://tap.smartcard.test:8443",
            ] {
                assert!(config(url).validate(environment).is_err(), "{url}");
            }
        }

        assert!(
            config("https://tap.smartcard.test")
                .validate(Environment::Development)
                .is_ok()
        );
    }
}
