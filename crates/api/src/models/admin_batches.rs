//! DTOs of card batches (administration) and public card resolution.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use smartcard_domain::inventory::{
    BatchFieldError, BatchNotes, MAX_BATCH_QUANTITY, MAX_CARDS_PER_ISSUE, SupplierName, TagType,
};
use smartcard_infrastructure::cards::{
    BatchPage, BatchSummary, CardPage, CardSummary, MAX_PAGE, NewBatch,
};

use crate::{error::AppError, extractors::Validate};

/// Default page size of `GET /admin/batches`.
const DEFAULT_BATCH_PAGE: u16 = 20;

/// Default page size of `GET /admin/batches/{id}/cards`.
const DEFAULT_CARD_PAGE: u16 = 50;

/// Creates a batch.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateBatchRequest {
    /// 1 to 100 characters, single line.
    #[schema(example = "Shenzhen NFC Cards Co.")]
    pub supplier_name: String,

    /// Number of cards ordered, 1 to 10000.
    #[schema(example = 100)]
    pub quantity: i32,

    /// Only `NTAG216` today (default).
    #[schema(example = "NTAG216")]
    pub tag_type: Option<String>,

    /// Internal note, 1 to 500 characters, single line.
    #[schema(example = "Lot pilote, commande WeChat du 13 décembre")]
    pub notes: Option<String>,
}

impl CreateBatchRequest {
    /// Converts a request already accepted by `Validate`.
    pub fn into_new_batch(self) -> Result<NewBatch, AppError> {
        Ok(NewBatch {
            supplier_name: SupplierName::parse(&self.supplier_name)
                .map_err(|error| field_error("supplier_name", error))?,
            tag_type: parse_tag_type(self.tag_type.as_deref())?,
            quantity: self.quantity,
            notes: self
                .notes
                .as_deref()
                .map(BatchNotes::parse)
                .transpose()
                .map_err(|error| field_error("notes", error))?,
        })
    }
}

impl Validate for CreateBatchRequest {
    fn validate(&self) -> Result<(), AppError> {
        SupplierName::parse(&self.supplier_name)
            .map_err(|error| field_error("supplier_name", error))?;

        if !(1..=MAX_BATCH_QUANTITY).contains(&self.quantity) {
            return Err(AppError::validation(
                "The quantity must be between 1 and 10000",
            ));
        }

        parse_tag_type(self.tag_type.as_deref())?;

        if let Some(notes) = &self.notes {
            BatchNotes::parse(notes).map_err(|error| field_error("notes", error))?;
        }

        Ok(())
    }
}

/// Issues cards of a batch.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IssueCardsRequest {
    /// 1 to 1000, within the ordered quantity.
    #[schema(example = 100)]
    pub quantity: i32,
}

impl Validate for IssueCardsRequest {
    fn validate(&self) -> Result<(), AppError> {
        if (1..=MAX_CARDS_PER_ISSUE).contains(&self.quantity) {
            Ok(())
        } else {
            Err(AppError::validation(
                "The quantity must be between 1 and 1000",
            ))
        }
    }
}

/// A supplier batch of cards.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct BatchResponse {
    pub id: Uuid,

    #[schema(example = "B-00001")]
    pub reference: String,

    pub supplier_name: String,

    #[schema(example = "NTAG216")]
    pub tag_type: String,

    pub ordered_quantity: i32,

    /// Cards whose token and write password are generated.
    pub issued_cards: i64,

    /// `ISSUED`, `ORDERED`, `RECEIVED` or `CANCELLED`.
    #[schema(example = "ISSUED")]
    pub status: String,

    /// Origin of the URLs of the cards of this batch.
    #[schema(example = "https://tap.smartcardafrica.online")]
    pub public_base_url: String,

    pub notes: Option<String>,

    /// Staff member who created the batch; null for the operator CLI.
    pub created_by: Option<Uuid>,

    pub created_at: DateTime<Utc>,
    pub ordered_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub version: i64,
}

impl From<BatchSummary> for BatchResponse {
    fn from(batch: BatchSummary) -> Self {
        Self {
            id: batch.id,
            reference: batch.reference,
            supplier_name: batch.supplier_name,
            tag_type: batch.tag_type,
            ordered_quantity: batch.ordered_quantity,
            issued_cards: batch.issued_cards,
            status: batch.status,
            public_base_url: batch.public_base_url,
            notes: batch.notes,
            created_by: batch.created_by,
            created_at: batch.created_at,
            ordered_at: batch.ordered_at,
            cancelled_at: batch.cancelled_at,
            version: batch.version,
        }
    }
}

/// One page of batches, newest first.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct BatchListResponse {
    pub batches: Vec<BatchResponse>,

    /// Cursor of the next page; absent on the last page.
    pub next_cursor: Option<Uuid>,
}

impl From<BatchPage> for BatchListResponse {
    fn from(page: BatchPage) -> Self {
        Self {
            batches: page.batches.into_iter().map(BatchResponse::from).collect(),
            next_cursor: page.next_cursor,
        }
    }
}

/// Pagination of `GET /admin/batches`.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct BatchListQuery {
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,

    /// Page size, 1 to 100 (default 20).
    pub limit: Option<u16>,
}

impl BatchListQuery {
    pub fn into_page(self) -> Result<(Option<Uuid>, u16), AppError> {
        let cursor = self
            .cursor
            .map(|cursor| Uuid::parse_str(&cursor).map_err(|_| AppError::invalid_cursor()))
            .transpose()?;

        Ok((cursor, page_size(self.limit, DEFAULT_BATCH_PAGE)?))
    }
}

/// A card of a batch. Never its write password.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CardResponse {
    pub id: Uuid,

    /// Quality-control number printed on request (SC-000001).
    #[schema(example = "SC-000001")]
    pub serial: String,

    pub serial_number: i64,

    /// Public by nature: printed in the QR code.
    #[schema(example = "k7m2qbx4hd3wrpz5aeyc6tnvfg")]
    pub public_token: String,

    #[schema(example = "CREATED")]
    pub status: String,

    pub nfc_url: String,
    pub qr_url: String,
    pub created_at: DateTime<Utc>,
}

impl From<CardSummary> for CardResponse {
    fn from(card: CardSummary) -> Self {
        Self {
            id: card.id,
            serial: smartcard_domain::cards::serial_label(card.serial_number),
            serial_number: card.serial_number,
            public_token: card.public_token,
            status: card.status.as_str().to_owned(),
            nfc_url: card.nfc_url,
            qr_url: card.qr_url,
            created_at: card.created_at,
        }
    }
}

/// One page of the cards of a batch, in serial order.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CardListResponse {
    pub cards: Vec<CardResponse>,

    /// Cursor of the next page; absent on the last page.
    pub next_cursor: Option<String>,
}

impl From<CardPage> for CardListResponse {
    fn from(page: CardPage) -> Self {
        Self {
            cards: page.cards.into_iter().map(CardResponse::from).collect(),
            next_cursor: page.next_cursor.map(|serial| serial.to_string()),
        }
    }
}

/// Pagination of `GET /admin/batches/{id}/cards`.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CardListQuery {
    /// `next_cursor` of the previous page.
    pub cursor: Option<String>,

    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u16>,
}

impl CardListQuery {
    pub fn into_page(self) -> Result<(Option<i64>, u16), AppError> {
        let cursor = self
            .cursor
            .map(|cursor| match cursor.parse::<i64>() {
                Ok(serial) if serial > 0 => Ok(serial),
                _ => Err(AppError::invalid_cursor()),
            })
            .transpose()?;

        Ok((cursor, page_size(self.limit, DEFAULT_CARD_PAGE)?))
    }
}

/// What anyone scanning a card may know about it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PublicCardResponse {
    /// `pending_activation`, `active`, `lost`, `disabled` or `revoked`.
    #[schema(example = "pending_activation")]
    pub status: String,
}

fn page_size(limit: Option<u16>, default: u16) -> Result<u16, AppError> {
    let limit = limit.unwrap_or(default);

    if (1..=MAX_PAGE).contains(&limit) {
        Ok(limit)
    } else {
        Err(AppError::validation("The limit must be between 1 and 100"))
    }
}

fn parse_tag_type(value: Option<&str>) -> Result<TagType, AppError> {
    match value {
        None => Ok(TagType::Ntag216),
        Some(value) => TagType::parse(value)
            .ok_or_else(|| AppError::validation("The tag type must be NTAG216")),
    }
}

fn field_error(field: &'static str, error: BatchFieldError) -> AppError {
    AppError::validation(match (field, error) {
        ("supplier_name", BatchFieldError::Empty) => "The supplier name is required",
        ("supplier_name", BatchFieldError::TooLong) => {
            "The supplier name must not exceed 100 characters"
        }
        ("supplier_name", BatchFieldError::InvalidCharacters) => {
            "The supplier name must be a single line"
        }
        (_, BatchFieldError::Empty) => "The notes must not be empty",
        (_, BatchFieldError::TooLong) => "The notes must not exceed 500 characters",
        (_, BatchFieldError::InvalidCharacters) => "The notes must be a single line",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(supplier: &str, quantity: i32, tag: Option<&str>) -> CreateBatchRequest {
        CreateBatchRequest {
            supplier_name: supplier.to_owned(),
            quantity,
            tag_type: tag.map(str::to_owned),
            notes: None,
        }
    }

    #[test]
    fn batch_requests_are_bounded() {
        assert!(create("Fournisseur", 100, None).validate().is_ok());
        assert!(create("Fournisseur", 1, Some("NTAG216")).validate().is_ok());
        assert!(create("Fournisseur", 10_000, None).validate().is_ok());

        assert!(create("", 100, None).validate().is_err());
        assert!(create("Ligne\nDeux", 100, None).validate().is_err());
        assert!(create("Fournisseur", 0, None).validate().is_err());
        assert!(create("Fournisseur", 10_001, None).validate().is_err());
        assert!(
            create("Fournisseur", 100, Some("NTAG215"))
                .validate()
                .is_err()
        );

        let mut request = create("Fournisseur", 100, None);

        request.notes = Some(" ".to_owned());

        assert!(request.validate().is_err());

        let batch = create("  Fournisseur ", 50, None).into_new_batch().unwrap();

        assert_eq!(batch.supplier_name.as_str(), "Fournisseur");
        assert_eq!(batch.tag_type, TagType::Ntag216);
    }

    #[test]
    fn issue_requests_are_bounded() {
        for (quantity, valid) in [(0, false), (1, true), (1000, true), (1001, false)] {
            assert_eq!(
                IssueCardsRequest { quantity }.validate().is_ok(),
                valid,
                "{quantity}"
            );
        }
    }

    #[test]
    fn pages_are_bounded() {
        let cards = |cursor: Option<&str>, limit| {
            CardListQuery {
                cursor: cursor.map(str::to_owned),
                limit,
            }
            .into_page()
        };

        assert_eq!(cards(None, None).unwrap(), (None, 50));
        assert_eq!(cards(Some("42"), Some(10)).unwrap(), (Some(42), 10));

        for cursor in ["0", "-1", "abc", "1.5"] {
            assert!(cards(Some(cursor), None).is_err(), "{cursor}");
        }

        assert!(cards(None, Some(0)).is_err());
        assert!(cards(None, Some(101)).is_err());

        let batches = BatchListQuery {
            cursor: None,
            limit: None,
        };

        assert_eq!(batches.into_page().unwrap(), (None, 20));
        assert!(
            BatchListQuery {
                cursor: Some("not-a-uuid".to_owned()),
                limit: None
            }
            .into_page()
            .is_err()
        );
    }
}
