//! Supplier file of a batch: one line per card, CSV (RFC 4180).
//!
//! ```text
//! serial_number,nfc_url,qr_url,nfc_pwd,nfc_pack,uid
//! SC-000001,https://tap.../c/<token>/n,https://tap.../c/<token>/q,1A2B3C4D,5E6F,
//! ```
//!
//! The supplier writes `nfc_url` in an NDEF URI record, sets `nfc_pwd`
//! and `nfc_pack`, prints `qr_url` as the QR code and fills `uid` with
//! the chip UID before sending the file back. Values never contain a
//! comma, a quote or a line break, so no field is quoted.

/// Header line of the supplier file.
pub const SUPPLIER_FILE_HEADER: &str = "serial_number,nfc_url,qr_url,nfc_pwd,nfc_pack,uid";

/// One card of the supplier file.
#[derive(Clone, PartialEq, Eq)]
pub struct SupplierRow {
    pub serial: String,
    pub nfc_url: String,
    pub qr_url: String,
    pub nfc_pwd: String,
    pub nfc_pack: String,
}

/// Every card of a batch, in serial order.
#[derive(Clone, PartialEq, Eq)]
pub struct SupplierFile {
    pub batch_reference: String,
    pub rows: Vec<SupplierRow>,
}

impl SupplierFile {
    /// Renders the file with CRLF line endings.
    pub fn to_csv(&self) -> String {
        let mut csv = String::with_capacity(64 + self.rows.len() * 160);

        csv.push_str(SUPPLIER_FILE_HEADER);
        csv.push_str("\r\n");

        for row in &self.rows {
            for (index, field) in [
                row.serial.as_str(),
                row.nfc_url.as_str(),
                row.qr_url.as_str(),
                row.nfc_pwd.as_str(),
                row.nfc_pack.as_str(),
            ]
            .into_iter()
            .enumerate()
            {
                if index > 0 {
                    csv.push(',');
                }

                csv.push_str(field);
            }

            // Empty `uid` column, filled by the supplier.
            csv.push_str(",\r\n");
        }

        csv
    }

    /// Download name, for example `smartcard-B-00001.csv`.
    pub fn file_name(&self) -> String {
        format!("smartcard-{}.csv", self.batch_reference)
    }
}

// Rows contain write passwords: never printed by `{:?}`.
impl std::fmt::Debug for SupplierFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupplierFile")
            .field("batch_reference", &self.batch_reference)
            .field("rows", &self.rows.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> SupplierFile {
        SupplierFile {
            batch_reference: "B-00001".to_owned(),
            rows: vec![SupplierRow {
                serial: "SC-000001".to_owned(),
                nfc_url: "https://tap.smartcard.test/c/abcdefghijklmnopqrstuvwxyz/n".to_owned(),
                qr_url: "https://tap.smartcard.test/c/abcdefghijklmnopqrstuvwxyz/q".to_owned(),
                nfc_pwd: "1A2B3C4D".to_owned(),
                nfc_pack: "5E6F".to_owned(),
            }],
        }
    }

    #[test]
    fn renders_rfc_4180_lines() {
        assert_eq!(
            file().to_csv(),
            "serial_number,nfc_url,qr_url,nfc_pwd,nfc_pack,uid\r\n\
             SC-000001,https://tap.smartcard.test/c/abcdefghijklmnopqrstuvwxyz/n,\
             https://tap.smartcard.test/c/abcdefghijklmnopqrstuvwxyz/q,1A2B3C4D,5E6F,\r\n"
        );
        assert_eq!(file().file_name(), "smartcard-B-00001.csv");
    }

    #[test]
    fn debug_output_hides_the_rows() {
        let output = format!("{:?}", file());

        assert!(output.contains("B-00001"));
        assert!(!output.contains("1A2B3C4D"));
        assert!(!output.contains("abcdefghijklmnop"));
    }
}
