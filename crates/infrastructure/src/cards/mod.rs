//! Card batches: creation, issuance of cards (public tokens and NFC
//! write passwords), supplier file, ordering and cancellation; public
//! resolution of a card.
//!
//! Every staff command checks its permission from PostgreSQL, writes
//! its change, its audit event and its idempotency record in one
//! transaction. The operator CLI runs the same use cases without a
//! staff session (audited as `SYSTEM`).

mod batches;
pub mod secrets;
pub mod supplier_file;

use std::sync::Arc;

use anyhow::ensure;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use smartcard_domain::{
    cards::{CardStatus, PublicBaseUrl},
    inventory::{BatchNotes, SupplierName, TagType},
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    crypto::{CryptoError, EnvelopeKeyring, NFC_PASSWORD_AAD_CONTEXT},
    iam::{AccountError, ActorContext, IamAccounts},
};

pub use secrets::NfcWritePassword;
pub use supplier_file::{SUPPLIER_FILE_HEADER, SupplierFile, SupplierRow};

/// Largest page of batches or cards.
pub const MAX_PAGE: u16 = 100;

/// Who runs a command.
#[derive(Debug, Clone, Copy)]
pub enum Initiator<'a> {
    /// A staff member with an MFA session: permissions are checked.
    Staff(&'a ActorContext),

    /// The operator CLI on the server (database credentials of the API).
    Operator,
}

/// A batch to create.
#[derive(Debug, Clone)]
pub struct NewBatch {
    pub supplier_name: SupplierName,
    pub tag_type: TagType,
    pub quantity: i32,
    pub notes: Option<BatchNotes>,
}

/// A batch as shown to staff (also the stored idempotent response).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSummary {
    pub id: Uuid,
    pub reference: String,
    pub supplier_name: String,
    pub tag_type: String,
    pub ordered_quantity: i32,

    /// Cards already issued (tokens generated).
    pub issued_cards: i64,

    pub status: String,
    pub public_base_url: String,
    pub notes: Option<String>,

    /// `None` when created by the operator CLI.
    pub created_by: Option<Uuid>,

    pub created_at: DateTime<Utc>,
    pub ordered_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub version: i64,
}

/// One page of batches, newest first.
#[derive(Debug, Clone)]
pub struct BatchPage {
    pub batches: Vec<BatchSummary>,

    /// Pass as `cursor` to read the next page; `None` on the last page.
    pub next_cursor: Option<Uuid>,
}

/// A card as shown to staff: never its write password.
#[derive(Debug, Clone)]
pub struct CardSummary {
    pub id: Uuid,
    pub serial_number: i64,

    /// Printed on the card: public, not secret.
    pub public_token: String,

    pub status: CardStatus,
    pub nfc_url: String,
    pub qr_url: String,
    pub created_at: DateTime<Utc>,
}

/// One page of the cards of a batch, in serial order.
#[derive(Debug, Clone)]
pub struct CardPage {
    pub cards: Vec<CardSummary>,

    /// Serial number to pass as `cursor`; `None` on the last page.
    pub next_cursor: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum CardError {
    #[error("the permission is missing")]
    Forbidden,

    #[error("a second factor proven recently is required")]
    ReauthenticationRequired,

    #[error("the resource was not found")]
    NotFound,

    #[error("the current state does not allow this change: {0}")]
    InvalidState(&'static str),

    #[error("the request is invalid: {0}")]
    Invalid(&'static str),

    #[error("the idempotency key was used for another request")]
    IdempotencyConflict,

    #[error("a request with the same idempotency key is in progress")]
    RequestInProgress,

    #[error(transparent)]
    Database(#[from] sqlx::Error),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("an internal error occurred")]
    Internal,
}

impl From<AccountError> for CardError {
    fn from(error: AccountError) -> Self {
        match error {
            AccountError::Forbidden => Self::Forbidden,
            AccountError::ReauthenticationRequired => Self::ReauthenticationRequired,
            AccountError::IdempotencyConflict => Self::IdempotencyConflict,
            AccountError::RequestInProgress => Self::RequestInProgress,
            AccountError::Database(error) => Self::Database(error),
            AccountError::Crypto(error) => Self::Crypto(error),
            _ => Self::Internal,
        }
    }
}

/// Card batch use cases.
#[derive(Clone)]
pub struct CardBatches {
    inner: Arc<CardBatchesInner>,
}

struct CardBatchesInner {
    pool: PgPool,
    iam: IamAccounts,
    nfc_keyring: EnvelopeKeyring,

    /// Origin of the URLs of new batches.
    public_base_url: PublicBaseUrl,
}

impl CardBatches {
    /// Builds the service.
    ///
    /// Refuses a keyring that is not the dedicated NFC one: write
    /// passwords sealed with another context would not open after a
    /// configuration mistake is fixed.
    pub fn new(
        pool: PgPool,
        iam: IamAccounts,
        nfc_keyring: EnvelopeKeyring,
        public_base_url: PublicBaseUrl,
    ) -> anyhow::Result<Self> {
        ensure!(
            nfc_keyring.aad_context() == NFC_PASSWORD_AAD_CONTEXT,
            "Card batches need the dedicated NFC keyring"
        );

        Ok(Self {
            inner: Arc::new(CardBatchesInner {
                pool,
                iam,
                nfc_keyring,
                public_base_url,
            }),
        })
    }

    /// Origin of the URLs of the batches created from now on.
    pub fn public_base_url(&self) -> &PublicBaseUrl {
        &self.inner.public_base_url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_errors_keep_their_meaning() {
        assert!(matches!(
            CardError::from(AccountError::Forbidden),
            CardError::Forbidden
        ));
        assert!(matches!(
            CardError::from(AccountError::ReauthenticationRequired),
            CardError::ReauthenticationRequired
        ));
        assert!(matches!(
            CardError::from(AccountError::IdempotencyConflict),
            CardError::IdempotencyConflict
        ));
        assert!(matches!(
            CardError::from(AccountError::InvalidCredentials),
            CardError::Internal
        ));
    }
}
