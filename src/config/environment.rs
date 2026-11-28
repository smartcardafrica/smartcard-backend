use std::{fmt, str::FromStr};

use anyhow::{Result, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Environment {
    #[default]
    Development,
    Testing,
    Staging,
    Production,
}

impl Environment {
    pub fn is_development(self) -> bool {
        matches!(self, Self::Development)
    }

    pub fn is_testing(self) -> bool {
        matches!(self, Self::Testing)
    }

    pub fn is_staging(self) -> bool {
        matches!(self, Self::Staging)
    }

    pub fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

impl FromStr for Environment {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "development" => Ok(Self::Development),
            "testing" => Ok(Self::Testing),
            "staging" => Ok(Self::Staging),
            "production" => Ok(Self::Production),
            _ => bail!(
                "Invalid APP_ENV: expected development, \
                 testing, staging or production"
            ),
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Development => "development",
            Self::Testing => "testing",
            Self::Staging => "staging",
            Self::Production => "production",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_environments() {
        assert_eq!(
            "development".parse::<Environment>().unwrap(),
            Environment::Development
        );

        assert_eq!(
            "testing".parse::<Environment>().unwrap(),
            Environment::Testing
        );

        assert_eq!(
            "staging".parse::<Environment>().unwrap(),
            Environment::Staging
        );

        assert_eq!(
            "production".parse::<Environment>().unwrap(),
            Environment::Production
        );
    }

    #[test]
    fn rejects_invalid_environment() {
        assert!("invalid".parse::<Environment>().is_err());
        assert!("".parse::<Environment>().is_err());
    }

    #[test]
    fn parses_case_insensitive_environment() {
        assert_eq!(
            "PRODUCTION".parse::<Environment>().unwrap(),
            Environment::Production
        );
    }

    #[test]
    fn identifies_production_environment() {
        assert!(Environment::Production.is_production());
        assert!(!Environment::Development.is_production());
    }
}
