//! URLs written in the chip and printed in the QR code of a card.
//!
//! Form decided by 04-NFC-PROTOCOL §6.1: `https://<domain>/c/{token}/{channel}`.
//! These URLs are permanent: once a card is produced, its URL can never
//! change. The base URL is therefore stored with each batch.

use std::fmt;

use super::token::PublicCardToken;

/// Longest accepted base URL.
const MAX_BASE_URL_LENGTH: usize = 200;

/// How the card was read. Only a hint of origin, never a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardChannel {
    /// NDEF URI record of the chip.
    Nfc,
    /// Printed QR code.
    Qr,
}

impl CardChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nfc => "n",
            Self::Qr => "q",
        }
    }
}

/// Origin of the public card pages, for example
/// `https://tap.smartcardafrica.online`.
///
/// HTTPS only, lowercase host with at least one dot, optional port, no
/// path, query, fragment, credentials or trailing slash.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicBaseUrl(String);

impl PublicBaseUrl {
    pub fn parse(value: &str) -> Option<Self> {
        let authority = value.strip_prefix("https://")?;

        if value.len() > MAX_BASE_URL_LENGTH {
            return None;
        }

        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };

        let valid_port = port.is_none_or(|port| {
            !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port > 0)
        });

        let valid_host = host.contains('.')
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            });

        (valid_port && valid_host).then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// URL of a card for one channel.
    pub fn card_url(&self, token: &PublicCardToken, channel: CardChannel) -> String {
        format!("{}/c/{}/{}", self.0, token.as_str(), channel.as_str())
    }
}

impl fmt::Debug for PublicBaseUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PublicBaseUrl")
            .field(&self.0)
            .finish()
    }
}

/// Human-readable serial number of a card, for quality control
/// (`SC-000042`). Not secret, not used to resolve the card.
pub fn serial_label(serial_number: i64) -> String {
    format!("SC-{serial_number:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_origins() {
        for value in [
            "https://tap.smartcardafrica.online",
            "https://tap.smartcard.test",
            "https://tap.smartcard.test:8443",
            "https://a-b.example.tg",
        ] {
            assert!(PublicBaseUrl::parse(value).is_some(), "{value}");
        }
    }

    #[test]
    fn rejects_anything_else() {
        for value in [
            "",
            "http://tap.smartcardafrica.online",
            "https://",
            "https://localhost",
            "https://tap.smartcardafrica.online/",
            "https://tap.smartcardafrica.online/c",
            "https://tap.smartcardafrica.online?x=1",
            "https://tap.smartcardafrica.online#x",
            "https://user@tap.smartcardafrica.online",
            "https://Tap.SmartCardAfrica.online",
            "https://tap..online",
            "https://-tap.online",
            "https://tap.online:",
            "https://tap.online:0",
            "https://tap.online:70000",
            " https://tap.online",
        ] {
            assert!(PublicBaseUrl::parse(value).is_none(), "{value}");
        }

        let long = format!("https://{}.online", "a".repeat(200));

        assert!(PublicBaseUrl::parse(&long).is_none());
    }

    #[test]
    fn builds_card_urls() {
        let base = PublicBaseUrl::parse("https://tap.smartcardafrica.online").unwrap();
        let token = PublicCardToken::parse("abcdefghijklmnopqrstuvwxyz").unwrap();

        assert_eq!(
            base.card_url(&token, CardChannel::Nfc),
            "https://tap.smartcardafrica.online/c/abcdefghijklmnopqrstuvwxyz/n"
        );
        assert_eq!(
            base.card_url(&token, CardChannel::Qr),
            "https://tap.smartcardafrica.online/c/abcdefghijklmnopqrstuvwxyz/q"
        );
    }

    #[test]
    fn serial_labels_are_padded() {
        assert_eq!(serial_label(1), "SC-000001");
        assert_eq!(serial_label(123_456), "SC-123456");
        assert_eq!(serial_label(1_234_567), "SC-1234567");
    }
}
