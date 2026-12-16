//! NTAG216 write password of a card.
//!
//! The chip protects its memory with a 32-bit password (PWD) and answers
//! a correct authentication with a 16-bit acknowledgement (PACK). With
//! `AUTH0 = 04h` and `PROT = 0`, every page from the first user page is
//! write-protected while reading stays free (NXP NTAG213/215/216 data
//! sheet, configuration pages E3h to E6h). The chip never gives them
//! back: PWD and PACK always read as zeros.

use std::fmt;

use crate::crypto::{CryptoError, random_bytes};

/// Associated-data label of encrypted write passwords.
pub(super) const NFC_SECRET_LABEL: &str = "NTAG21X_PWD_PACK";

/// Factory value of PWD: a card still using it is not protected.
const FACTORY_PWD: [u8; 4] = [0xff; 4];

/// PWD and PACK of one card.
#[derive(Clone, PartialEq, Eq)]
pub struct NfcWritePassword {
    pwd: [u8; 4],
    pack: [u8; 2],
}

impl NfcWritePassword {
    /// Draws an independent password for one card.
    ///
    /// The factory PWD and an all-zero PWD are drawn again: they would
    /// look like an unconfigured chip.
    pub fn generate() -> Result<Self, CryptoError> {
        loop {
            let bytes = random_bytes::<6>()?;
            let password = Self::from_bytes(bytes);

            if password.pwd != FACTORY_PWD && password.pwd != [0; 4] {
                return Ok(password);
            }
        }
    }

    pub fn from_bytes(bytes: [u8; 6]) -> Self {
        Self {
            pwd: [bytes[0], bytes[1], bytes[2], bytes[3]],
            pack: [bytes[4], bytes[5]],
        }
    }

    /// Serialized form stored encrypted: PWD then PACK.
    pub fn to_bytes(&self) -> [u8; 6] {
        let [p0, p1, p2, p3] = self.pwd;
        let [k0, k1] = self.pack;

        [p0, p1, p2, p3, k0, k1]
    }

    /// PWD as 8 uppercase hexadecimal digits, as written to page E5h.
    pub fn pwd_hex(&self) -> String {
        hex(&self.pwd)
    }

    /// PACK as 4 uppercase hexadecimal digits, first 2 bytes of page E6h.
    pub fn pack_hex(&self) -> String {
        hex(&self.pack)
    }
}

impl fmt::Debug for NfcWritePassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NfcWritePassword(<redacted>)")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_page_values() {
        let password = NfcWritePassword::from_bytes([0x12, 0xab, 0x00, 0xff, 0x5a, 0x01]);

        assert_eq!(password.pwd_hex(), "12AB00FF");
        assert_eq!(password.pack_hex(), "5A01");
        assert_eq!(NfcWritePassword::from_bytes(password.to_bytes()), password);
    }

    #[test]
    fn generated_passwords_are_distinct_and_not_factory_values() {
        let first = NfcWritePassword::generate().unwrap();
        let second = NfcWritePassword::generate().unwrap();

        assert_ne!(first, second);

        for password in [&first, &second] {
            assert_ne!(password.pwd_hex(), "FFFFFFFF");
            assert_ne!(password.pwd_hex(), "00000000");
        }
    }

    #[test]
    fn debug_output_hides_the_password() {
        let password = NfcWritePassword::from_bytes([0x12, 0xab, 0x00, 0xff, 0x5a, 0x01]);

        assert!(!format!("{password:?}").contains("12"));
    }
}
