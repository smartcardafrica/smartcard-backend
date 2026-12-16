//! Supplier batches of cards.
//!
//! A batch is a set of cards ordered from a supplier. Its cards get
//! their tokens when they are issued; the supplier writes their chips,
//! sets their write passwords and prints their QR codes.
//!
//! ```text
//! ISSUED -> ORDERED -> RECEIVED (stock lot)
//! ISSUED/ORDERED -> CANCELLED (its cards are revoked)
//! ```

/// Largest batch.
pub const MAX_BATCH_QUANTITY: i32 = 10_000;

/// Largest number of cards issued by one request.
pub const MAX_CARDS_PER_ISSUE: i32 = 1_000;

/// Longest supplier name (`VARCHAR(100)`).
pub const MAX_SUPPLIER_NAME_CHARS: usize = 100;

/// Longest batch note (`VARCHAR(500)`).
pub const MAX_BATCH_NOTES_CHARS: usize = 500;

/// State of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchStatus {
    /// Created; cards are being issued, the supplier file can be exported.
    Issued,
    /// Supplier file sent, cards in production at the supplier.
    Ordered,
    /// Cards delivered (reception and stock arrive with LOT-10).
    Received,
    /// Abandoned: its cards are revoked, their tokens never reused.
    Cancelled,
}

impl BatchStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issued => "ISSUED",
            Self::Ordered => "ORDERED",
            Self::Received => "RECEIVED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn from_database(value: &str) -> Option<Self> {
        Some(match value {
            "ISSUED" => Self::Issued,
            "ORDERED" => Self::Ordered,
            "RECEIVED" => Self::Received,
            "CANCELLED" => Self::Cancelled,
            _ => return None,
        })
    }

    /// Whether the supplier file may be produced (again).
    pub const fn allows_supplier_file(self) -> bool {
        matches!(self, Self::Issued | Self::Ordered)
    }

    /// Whether the batch may still be cancelled.
    pub const fn allows_cancellation(self) -> bool {
        matches!(self, Self::Issued | Self::Ordered)
    }
}

/// NFC chip of the cards of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagType {
    /// NXP NTAG216: 888 bytes of user memory, 32-bit write password.
    Ntag216,
}

impl TagType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ntag216 => "NTAG216",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "NTAG216" => Some(Self::Ntag216),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchFieldError {
    Empty,
    TooLong,
    InvalidCharacters,
}

/// Name of the supplier of a batch (free text until the supplier
/// directory of LOT-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplierName(String);

impl SupplierName {
    pub fn parse(input: &str) -> Result<Self, BatchFieldError> {
        single_line(input, MAX_SUPPLIER_NAME_CHARS).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Internal note of a batch (order reference, delivery terms...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchNotes(String);

impl BatchNotes {
    pub fn parse(input: &str) -> Result<Self, BatchFieldError> {
        single_line(input, MAX_BATCH_NOTES_CHARS).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Trims a value and rejects empty, long or multi-line text: these
/// values end up in logs, exports and CSV files.
fn single_line(input: &str, max_chars: usize) -> Result<String, BatchFieldError> {
    let trimmed = input.trim();

    if trimmed.is_empty() {
        return Err(BatchFieldError::Empty);
    }

    if trimmed.chars().count() > max_chars {
        return Err(BatchFieldError::TooLong);
    }

    if trimmed.chars().any(char::is_control) {
        return Err(BatchFieldError::InvalidCharacters);
    }

    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [BatchStatus; 4] = [
        BatchStatus::Issued,
        BatchStatus::Ordered,
        BatchStatus::Received,
        BatchStatus::Cancelled,
    ];

    #[test]
    fn statuses_round_trip() {
        for status in ALL {
            assert_eq!(BatchStatus::from_database(status.as_str()), Some(status));
        }

        assert_eq!(BatchStatus::from_database("issued"), None);
    }

    #[test]
    fn only_open_batches_export_or_cancel() {
        for status in ALL {
            let open = matches!(status, BatchStatus::Issued | BatchStatus::Ordered);

            assert_eq!(status.allows_supplier_file(), open);
            assert_eq!(status.allows_cancellation(), open);
        }
    }

    #[test]
    fn tag_types_are_exact() {
        assert_eq!(TagType::parse("NTAG216"), Some(TagType::Ntag216));
        assert_eq!(TagType::parse("ntag216"), None);
        assert_eq!(TagType::parse("NTAG215"), None);
    }

    #[test]
    fn supplier_names_are_single_lines() {
        assert_eq!(
            SupplierName::parse("  Shenzhen NFC Co. ").unwrap().as_str(),
            "Shenzhen NFC Co."
        );

        assert_eq!(SupplierName::parse("   "), Err(BatchFieldError::Empty));
        assert_eq!(
            SupplierName::parse("Fournisseur\nInjecté"),
            Err(BatchFieldError::InvalidCharacters)
        );
        assert_eq!(
            SupplierName::parse(&"a".repeat(101)),
            Err(BatchFieldError::TooLong)
        );
        assert!(SupplierName::parse(&"é".repeat(100)).is_ok());
        assert!(BatchNotes::parse(&"n".repeat(500)).is_ok());
        assert!(BatchNotes::parse(&"n".repeat(501)).is_err());
    }
}
