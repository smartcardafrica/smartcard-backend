//! Use cases of card batches and public card resolution.

use serde_json::{Value, json};
use smartcard_application::{
    audit::{ActorKind, AuditEvent, AuditOutcome},
    cards::{
        AUDIT_BATCH_CANCELLED, AUDIT_BATCH_CREATED, AUDIT_BATCH_ORDERED, AUDIT_CARDS_ISSUED,
        AUDIT_RESOURCE_BATCH, AUDIT_SUPPLIER_FILE_EXPORTED,
    },
    idempotency::IdempotencyKey,
};
use smartcard_domain::{
    cards::{
        CardChannel, CardStatus, PUBLIC_TOKEN_RANDOM_BYTES, PublicBaseUrl, PublicCardStatus,
        PublicCardToken, serial_label,
    },
    iam::Permission,
    identifiers::{BatchId, CardId, EventId},
    inventory::{BatchStatus, MAX_CARDS_PER_ISSUE},
    reason::ActionReason,
};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::{
    BatchPage, BatchSummary, CardBatches, CardError, CardPage, CardSummary, Initiator, MAX_PAGE,
    NewBatch,
    secrets::{NFC_SECRET_LABEL, NfcWritePassword},
    supplier_file::{SupplierFile, SupplierRow},
};
use crate::{
    audit,
    crypto::random_bytes,
    iam::{
        Idempotent, RequestMeta,
        roles::{complete, idempotency_scope, reserve},
    },
};

/// Columns of `BatchSummary`, in order (`batch` is `inventory.batches`).
const BATCH_COLUMNS: &str = r#"
    batch.id,
    batch.reference,
    batch.supplier_name,
    batch.tag_type,
    batch.ordered_quantity,
    (SELECT count(*) FROM identity.cards card WHERE card.batch_id = batch.id),
    batch.status,
    batch.public_base_url,
    batch.notes,
    batch.created_by,
    batch.created_at,
    batch.ordered_at,
    batch.cancelled_at,
    batch.version
"#;

type BatchRow = (
    Uuid,
    String,
    String,
    String,
    i32,
    i64,
    String,
    String,
    Option<String>,
    Option<Uuid>,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
    i64,
);

type CardRow = (Uuid, i64, String, String, chrono::DateTime<chrono::Utc>);

type SecretRow = (Uuid, i64, String, String, Vec<u8>, Vec<u8>);

/// A batch row locked for a command.
struct LockedBatch {
    status: BatchStatus,
    ordered_quantity: i32,
}

impl CardBatches {
    /// Creates a batch. Its cards are issued separately.
    pub async fn create_batch(
        &self,
        initiator: Initiator<'_>,
        batch: NewBatch,
        idempotency_key: Option<&IdempotencyKey>,
        meta: &RequestMeta,
    ) -> Result<Idempotent<BatchSummary>, CardError> {
        self.authorize(initiator, Permission::INVENTORY_BATCHES_CREATE, meta)
            .await?;

        if !(1..=smartcard_domain::inventory::MAX_BATCH_QUANTITY).contains(&batch.quantity) {
            return Err(CardError::Invalid(
                "The quantity must be between 1 and 10000",
            ));
        }

        let mut transaction = self.inner.pool.begin().await?;

        let request = format!(
            "{}\u{0}{}\u{0}{}\u{0}{}",
            batch.supplier_name.as_str(),
            batch.tag_type.as_str(),
            batch.quantity,
            batch.notes.as_ref().map_or("", |notes| notes.as_str()),
        );

        let scope = command_scope(initiator, "POST /admin/batches");

        if let Some(replayed) =
            reserve_key(&mut transaction, &scope, idempotency_key, &request).await?
        {
            return Ok(replayed);
        }

        let id = BatchId::generate();

        sqlx::query(
            r#"
            INSERT INTO inventory.batches (
                id,
                supplier_name,
                tag_type,
                ordered_quantity,
                public_base_url,
                notes,
                created_by
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(id.as_uuid())
        .bind(batch.supplier_name.as_str())
        .bind(batch.tag_type.as_str())
        .bind(batch.quantity)
        .bind(self.inner.public_base_url.as_str())
        .bind(batch.notes.as_ref().map(|notes| notes.as_str()))
        .bind(actor_id(initiator))
        .execute(&mut *transaction)
        .await?;

        let summary = load_batch(&mut transaction, id).await?;

        let event = batch_event(
            initiator,
            AUDIT_BATCH_CREATED,
            id,
            None,
            json!({
                "reference": summary.reference,
                "quantity": batch.quantity,
                "tag_type": batch.tag_type.as_str(),
                "public_base_url": summary.public_base_url,
            }),
            meta,
        );

        audit::append(&mut transaction, &event).await?;

        complete_key(&mut transaction, &scope, idempotency_key, &summary).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: summary,
            replayed: false,
        })
    }

    /// Issues `quantity` cards: a public token and an NFC write
    /// password each, the password encrypted with the NFC keyring.
    pub async fn issue_cards(
        &self,
        initiator: Initiator<'_>,
        batch: BatchId,
        quantity: i32,
        idempotency_key: Option<&IdempotencyKey>,
        meta: &RequestMeta,
    ) -> Result<Idempotent<BatchSummary>, CardError> {
        self.authorize(initiator, Permission::CARDS_PROVISION, meta)
            .await?;

        if !(1..=MAX_CARDS_PER_ISSUE).contains(&quantity) {
            return Err(CardError::Invalid(
                "The quantity must be between 1 and 1000",
            ));
        }

        let mut transaction = self.inner.pool.begin().await?;

        let scope = command_scope(initiator, &format!("POST /admin/batches/{batch}/cards"));

        if let Some(replayed) = reserve_key(
            &mut transaction,
            &scope,
            idempotency_key,
            &quantity.to_string(),
        )
        .await?
        {
            return Ok(replayed);
        }

        let locked = lock_batch(&mut transaction, batch).await?;

        if locked.status != BatchStatus::Issued {
            return Err(CardError::InvalidState(
                "Cards can only be issued while the batch is open",
            ));
        }

        let issued = issued_cards(&mut transaction, batch).await?;

        if issued + i64::from(quantity) > i64::from(locked.ordered_quantity) {
            return Err(CardError::InvalidState(
                "The batch would exceed its ordered quantity",
            ));
        }

        let capacity = usize::try_from(quantity).map_err(|_| CardError::Internal)?;
        let mut ids = Vec::with_capacity(capacity);
        let mut tokens = Vec::with_capacity(capacity);
        let mut key_ids = Vec::with_capacity(capacity);
        let mut nonces = Vec::with_capacity(capacity);
        let mut ciphertexts = Vec::with_capacity(capacity);

        for _ in 0..quantity {
            let id = CardId::generate().as_uuid();
            let token =
                PublicCardToken::from_random_bytes(random_bytes::<PUBLIC_TOKEN_RANDOM_BYTES>()?);
            let password = NfcWritePassword::generate()?;

            let sealed = self
                .inner
                .nfc_keyring
                .seal(id, NFC_SECRET_LABEL, &password.to_bytes())?;

            ids.push(id);
            tokens.push(token.as_str().to_owned());
            key_ids.push(sealed.key_id);
            nonces.push(sealed.nonce.to_vec());
            ciphertexts.push(sealed.ciphertext);
        }

        // Serial numbers follow the order of the array.
        sqlx::query(
            r#"
            INSERT INTO identity.cards (id, public_token, batch_id)
            SELECT card.id, card.token, $3
            FROM unnest($1::uuid[], $2::text[])
                WITH ORDINALITY AS card(id, token, position)
            ORDER BY card.position
            "#,
        )
        .bind(&ids)
        .bind(&tokens)
        .bind(batch.as_uuid())
        .execute(&mut *transaction)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO identity.card_secrets (card_id, key_id, nonce, ciphertext)
            SELECT *
            FROM unnest($1::uuid[], $2::text[], $3::bytea[], $4::bytea[])
            "#,
        )
        .bind(&ids)
        .bind(&key_ids)
        .bind(&nonces)
        .bind(&ciphertexts)
        .execute(&mut *transaction)
        .await?;

        touch_batch(&mut transaction, batch).await?;

        let summary = load_batch(&mut transaction, batch).await?;

        let event = batch_event(
            initiator,
            AUDIT_CARDS_ISSUED,
            batch,
            None,
            json!({ "quantity": quantity, "issued_cards": summary.issued_cards }),
            meta,
        );

        audit::append(&mut transaction, &event).await?;

        complete_key(&mut transaction, &scope, idempotency_key, &summary).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: summary,
            replayed: false,
        })
    }

    /// Builds the supplier file of a complete batch, with the write
    /// passwords in clear. Requires a reason and, for staff, a second
    /// factor proven recently; every export is audited.
    pub async fn supplier_file(
        &self,
        initiator: Initiator<'_>,
        batch: BatchId,
        reason: &ActionReason,
        meta: &RequestMeta,
    ) -> Result<SupplierFile, CardError> {
        self.authorize(initiator, Permission::CARDS_SUPPLIER_FILE_EXPORT, meta)
            .await?;

        self.require_recent_authentication(initiator)?;

        let mut transaction = self.inner.pool.begin().await?;

        // Shared lock: no cancellation or issuance while exporting.
        let row = sqlx::query_as::<_, (String, String, i32)>(
            r#"
            SELECT reference, status, ordered_quantity
            FROM inventory.batches
            WHERE id = $1
            FOR SHARE
            "#,
        )
        .bind(batch.as_uuid())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(CardError::NotFound)?;

        let (reference, status, ordered_quantity) = row;

        let status = BatchStatus::from_database(&status).ok_or(CardError::Internal)?;

        if !status.allows_supplier_file() {
            return Err(CardError::InvalidState(
                "The supplier file of a closed batch cannot be exported",
            ));
        }

        let rows = sqlx::query_as::<_, SecretRow>(
            r#"
            SELECT
                card.id,
                card.serial_number,
                card.public_token,
                secret.key_id,
                secret.nonce,
                secret.ciphertext
            FROM identity.cards card
            JOIN identity.card_secrets secret ON secret.card_id = card.id
            WHERE card.batch_id = $1
            ORDER BY card.serial_number
            "#,
        )
        .bind(batch.as_uuid())
        .fetch_all(&mut *transaction)
        .await?;

        if i64::try_from(rows.len()).ok() != Some(i64::from(ordered_quantity)) {
            return Err(CardError::InvalidState(
                "Every card of the batch must be issued first",
            ));
        }

        let base_url = batch_base_url(&mut transaction, batch).await?;

        let mut file = SupplierFile {
            batch_reference: reference,
            rows: Vec::with_capacity(rows.len()),
        };

        for (id, serial_number, token, key_id, nonce, ciphertext) in rows {
            let token = PublicCardToken::parse(token.trim()).ok_or(CardError::Internal)?;

            let plaintext =
                self.inner
                    .nfc_keyring
                    .open(id, NFC_SECRET_LABEL, &key_id, &nonce, &ciphertext)?;

            let bytes: [u8; 6] = plaintext.try_into().map_err(|_| CardError::Internal)?;
            let password = NfcWritePassword::from_bytes(bytes);

            file.rows.push(SupplierRow {
                serial: serial_label(serial_number),
                nfc_url: base_url.card_url(&token, CardChannel::Nfc),
                qr_url: base_url.card_url(&token, CardChannel::Qr),
                nfc_pwd: password.pwd_hex(),
                nfc_pack: password.pack_hex(),
            });
        }

        let event = batch_event(
            initiator,
            AUDIT_SUPPLIER_FILE_EXPORTED,
            batch,
            Some(reason),
            json!({ "cards": file.rows.len() }),
            meta,
        );

        audit::append(&mut transaction, &event).await?;

        transaction.commit().await?;

        Ok(file)
    }

    /// Marks a complete batch as ordered from its supplier.
    pub async fn mark_ordered(
        &self,
        initiator: Initiator<'_>,
        batch: BatchId,
        idempotency_key: Option<&IdempotencyKey>,
        meta: &RequestMeta,
    ) -> Result<Idempotent<BatchSummary>, CardError> {
        self.authorize(initiator, Permission::INVENTORY_BATCHES_CREATE, meta)
            .await?;

        let mut transaction = self.inner.pool.begin().await?;

        let scope = command_scope(
            initiator,
            &format!("POST /admin/batches/{batch}/mark-ordered"),
        );

        if let Some(replayed) = reserve_key(&mut transaction, &scope, idempotency_key, "").await? {
            return Ok(replayed);
        }

        let locked = lock_batch(&mut transaction, batch).await?;

        if locked.status != BatchStatus::Issued {
            return Err(CardError::InvalidState("Only an open batch can be ordered"));
        }

        if issued_cards(&mut transaction, batch).await? != i64::from(locked.ordered_quantity) {
            return Err(CardError::InvalidState(
                "Every card of the batch must be issued first",
            ));
        }

        sqlx::query(
            r#"
            UPDATE inventory.batches
            SET status = 'ORDERED',
                ordered_at = clock_timestamp(),
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE id = $1
            "#,
        )
        .bind(batch.as_uuid())
        .execute(&mut *transaction)
        .await?;

        let summary = load_batch(&mut transaction, batch).await?;

        let event = batch_event(initiator, AUDIT_BATCH_ORDERED, batch, None, json!({}), meta);

        audit::append(&mut transaction, &event).await?;

        complete_key(&mut transaction, &scope, idempotency_key, &summary).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: summary,
            replayed: false,
        })
    }

    /// Cancels a batch whose cards were never put into service: every
    /// card is revoked, its token is never reused.
    pub async fn cancel_batch(
        &self,
        initiator: Initiator<'_>,
        batch: BatchId,
        reason: &ActionReason,
        idempotency_key: Option<&IdempotencyKey>,
        meta: &RequestMeta,
    ) -> Result<Idempotent<BatchSummary>, CardError> {
        self.authorize(initiator, Permission::INVENTORY_BATCHES_CREATE, meta)
            .await?;

        self.require_recent_authentication(initiator)?;

        let mut transaction = self.inner.pool.begin().await?;

        let scope = command_scope(initiator, &format!("POST /admin/batches/{batch}/cancel"));

        if let Some(replayed) =
            reserve_key(&mut transaction, &scope, idempotency_key, reason.as_str()).await?
        {
            return Ok(replayed);
        }

        let locked = lock_batch(&mut transaction, batch).await?;

        if !locked.status.allows_cancellation() {
            return Err(CardError::InvalidState("The batch is already closed"));
        }

        let in_service = sqlx::query_scalar::<_, i64>(
            r#"
            SELECT count(*)
            FROM identity.cards
            WHERE batch_id = $1
                AND status <> $2
            "#,
        )
        .bind(batch.as_uuid())
        .bind(CardStatus::Created.as_str())
        .fetch_one(&mut *transaction)
        .await?;

        if in_service > 0 {
            return Err(CardError::InvalidState(
                "Some cards of the batch are already in service",
            ));
        }

        let revoked = sqlx::query(
            r#"
            UPDATE identity.cards
            SET status = 'REVOKED',
                revoked_at = clock_timestamp(),
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE batch_id = $1
                AND status = 'CREATED'
            "#,
        )
        .bind(batch.as_uuid())
        .execute(&mut *transaction)
        .await?
        .rows_affected();

        sqlx::query(
            r#"
            UPDATE inventory.batches
            SET status = 'CANCELLED',
                cancelled_at = clock_timestamp(),
                version = version + 1,
                updated_at = clock_timestamp()
            WHERE id = $1
            "#,
        )
        .bind(batch.as_uuid())
        .execute(&mut *transaction)
        .await?;

        let summary = load_batch(&mut transaction, batch).await?;

        let event = batch_event(
            initiator,
            AUDIT_BATCH_CANCELLED,
            batch,
            Some(reason),
            json!({ "revoked_cards": revoked }),
            meta,
        );

        audit::append(&mut transaction, &event).await?;

        complete_key(&mut transaction, &scope, idempotency_key, &summary).await?;

        transaction.commit().await?;

        Ok(Idempotent {
            value: summary,
            replayed: false,
        })
    }

    /// Lists batches, newest first (keyset pagination).
    pub async fn batches(
        &self,
        initiator: Initiator<'_>,
        cursor: Option<BatchId>,
        limit: u16,
        meta: &RequestMeta,
    ) -> Result<BatchPage, CardError> {
        self.authorize(initiator, Permission::INVENTORY_READ, meta)
            .await?;

        let limit = limit.clamp(1, MAX_PAGE);

        let rows = sqlx::query_as::<_, BatchRow>(&format!(
            r#"
            SELECT {BATCH_COLUMNS}
            FROM inventory.batches batch
            WHERE ($1::uuid IS NULL OR batch.id < $1)
            ORDER BY batch.id DESC
            LIMIT $2
            "#
        ))
        .bind(cursor.map(BatchId::as_uuid))
        // One more row tells whether another page exists.
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.inner.pool)
        .await?;

        let mut batches: Vec<BatchSummary> = rows.into_iter().map(summary_from_row).collect();

        let next_cursor = if batches.len() > usize::from(limit) {
            batches.truncate(usize::from(limit));
            batches.last().map(|batch| batch.id)
        } else {
            None
        };

        Ok(BatchPage {
            batches,
            next_cursor,
        })
    }

    /// Returns one batch.
    pub async fn batch(
        &self,
        initiator: Initiator<'_>,
        batch: BatchId,
        meta: &RequestMeta,
    ) -> Result<BatchSummary, CardError> {
        self.authorize(initiator, Permission::INVENTORY_READ, meta)
            .await?;

        let mut connection = self.inner.pool.acquire().await?;

        load_batch(&mut connection, batch).await
    }

    /// Finds a batch by its reference (`B-00001`).
    pub async fn batch_by_reference(
        &self,
        initiator: Initiator<'_>,
        reference: &str,
        meta: &RequestMeta,
    ) -> Result<BatchSummary, CardError> {
        self.authorize(initiator, Permission::INVENTORY_READ, meta)
            .await?;

        let mut connection = self.inner.pool.acquire().await?;

        let id =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM inventory.batches WHERE reference = $1")
                .bind(reference)
                .fetch_optional(&mut *connection)
                .await?
                .ok_or(CardError::NotFound)?;

        load_batch(&mut connection, BatchId::from_uuid(id)).await
    }

    /// Lists the cards of a batch in serial order, without secrets.
    pub async fn cards(
        &self,
        initiator: Initiator<'_>,
        batch: BatchId,
        cursor: Option<i64>,
        limit: u16,
        meta: &RequestMeta,
    ) -> Result<CardPage, CardError> {
        self.authorize(initiator, Permission::CARDS_READ_STAFF, meta)
            .await?;

        let limit = limit.clamp(1, MAX_PAGE);

        let mut connection = self.inner.pool.acquire().await?;

        let base_url = batch_base_url(&mut connection, batch).await?;

        let rows = sqlx::query_as::<_, CardRow>(
            r#"
            SELECT id, serial_number, public_token, status, created_at
            FROM identity.cards
            WHERE batch_id = $1
                AND ($2::bigint IS NULL OR serial_number > $2)
            ORDER BY serial_number
            LIMIT $3
            "#,
        )
        .bind(batch.as_uuid())
        .bind(cursor)
        .bind(i64::from(limit) + 1)
        .fetch_all(&mut *connection)
        .await?;

        let mut cards = rows
            .into_iter()
            .map(|(id, serial_number, token, status, created_at)| {
                let token = PublicCardToken::parse(token.trim()).ok_or(CardError::Internal)?;

                Ok(CardSummary {
                    id,
                    serial_number,
                    nfc_url: base_url.card_url(&token, CardChannel::Nfc),
                    qr_url: base_url.card_url(&token, CardChannel::Qr),
                    public_token: token.as_str().to_owned(),
                    status: CardStatus::from_database(&status).ok_or(CardError::Internal)?,
                    created_at,
                })
            })
            .collect::<Result<Vec<_>, CardError>>()?;

        let next_cursor = if cards.len() > usize::from(limit) {
            cards.truncate(usize::from(limit));
            cards.last().map(|card| card.serial_number)
        } else {
            None
        };

        Ok(CardPage { cards, next_cursor })
    }

    /// Public state of a card; `None` for an unknown token.
    pub async fn resolve(
        &self,
        token: &PublicCardToken,
    ) -> Result<Option<PublicCardStatus>, CardError> {
        let status = sqlx::query_scalar::<_, String>(
            r#"
            SELECT status
            FROM identity.cards
            WHERE public_token = $1
            "#,
        )
        .bind(token.as_str())
        .fetch_optional(&self.inner.pool)
        .await?;

        status
            .map(|status| {
                CardStatus::from_database(&status)
                    .map(CardStatus::public_status)
                    .ok_or(CardError::Internal)
            })
            .transpose()
    }

    async fn authorize(
        &self,
        initiator: Initiator<'_>,
        permission: Permission,
        meta: &RequestMeta,
    ) -> Result<(), CardError> {
        match initiator {
            Initiator::Staff(actor) => {
                Ok(self.inner.iam.authorize(actor, permission, meta).await?)
            }

            Initiator::Operator => Ok(()),
        }
    }

    fn require_recent_authentication(&self, initiator: Initiator<'_>) -> Result<(), CardError> {
        match initiator {
            Initiator::Staff(actor) => Ok(self.inner.iam.require_recent_authentication(actor)?),
            Initiator::Operator => Ok(()),
        }
    }
}

fn actor_id(initiator: Initiator<'_>) -> Option<Uuid> {
    match initiator {
        Initiator::Staff(actor) => Some(actor.user_id().as_uuid()),
        Initiator::Operator => None,
    }
}

/// Scope of an idempotency key: principal, method and route.
fn command_scope(initiator: Initiator<'_>, route: &str) -> String {
    match initiator {
        Initiator::Staff(actor) => idempotency_scope(actor, route),
        Initiator::Operator => format!("operator:{route}"),
    }
}

/// Reserves the key when one is given (staff commands always give one).
async fn reserve_key(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: Option<&IdempotencyKey>,
    request: &str,
) -> Result<Option<Idempotent<BatchSummary>>, CardError> {
    match key {
        Some(key) => Ok(reserve(transaction, scope, key, request).await?),
        None => Ok(None),
    }
}

async fn complete_key(
    transaction: &mut Transaction<'_, Postgres>,
    scope: &str,
    key: Option<&IdempotencyKey>,
    response: &BatchSummary,
) -> Result<(), CardError> {
    match key {
        Some(key) => Ok(complete(transaction, scope, key, response).await?),
        None => Ok(()),
    }
}

fn batch_event(
    initiator: Initiator<'_>,
    action: &str,
    batch: BatchId,
    reason: Option<&ActionReason>,
    changes: Value,
    meta: &RequestMeta,
) -> AuditEvent {
    AuditEvent {
        id: EventId::generate(),
        actor_id: actor_id(initiator),
        actor_kind: match initiator {
            Initiator::Staff(_) => ActorKind::Staff,
            Initiator::Operator => ActorKind::System,
        },
        action: action.to_owned(),
        resource_type: AUDIT_RESOURCE_BATCH.to_owned(),
        resource_id: Some(batch.as_uuid()),
        outcome: AuditOutcome::Success,
        reason: reason.map(|reason| reason.as_str().to_owned()),
        request_id: meta.request_id.clone(),
        changes_redacted: Some(changes),
    }
}

async fn lock_batch(
    transaction: &mut Transaction<'_, Postgres>,
    batch: BatchId,
) -> Result<LockedBatch, CardError> {
    let (status, ordered_quantity) = sqlx::query_as::<_, (String, i32)>(
        r#"
        SELECT status, ordered_quantity
        FROM inventory.batches
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(batch.as_uuid())
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(CardError::NotFound)?;

    Ok(LockedBatch {
        status: BatchStatus::from_database(&status).ok_or(CardError::Internal)?,
        ordered_quantity,
    })
}

async fn issued_cards(
    transaction: &mut Transaction<'_, Postgres>,
    batch: BatchId,
) -> Result<i64, CardError> {
    Ok(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM identity.cards WHERE batch_id = $1")
            .bind(batch.as_uuid())
            .fetch_one(&mut **transaction)
            .await?,
    )
}

async fn touch_batch(
    transaction: &mut Transaction<'_, Postgres>,
    batch: BatchId,
) -> Result<(), CardError> {
    sqlx::query(
        r#"
        UPDATE inventory.batches
        SET version = version + 1,
            updated_at = clock_timestamp()
        WHERE id = $1
        "#,
    )
    .bind(batch.as_uuid())
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

/// Origin stored with the batch (`NotFound` for an unknown batch).
async fn batch_base_url(
    connection: &mut PgConnection,
    batch: BatchId,
) -> Result<PublicBaseUrl, CardError> {
    let url = sqlx::query_scalar::<_, String>(
        "SELECT public_base_url FROM inventory.batches WHERE id = $1",
    )
    .bind(batch.as_uuid())
    .fetch_optional(&mut *connection)
    .await?
    .ok_or(CardError::NotFound)?;

    PublicBaseUrl::parse(&url).ok_or(CardError::Internal)
}

async fn load_batch(
    connection: &mut PgConnection,
    batch: BatchId,
) -> Result<BatchSummary, CardError> {
    let row = sqlx::query_as::<_, BatchRow>(&format!(
        r#"
        SELECT {BATCH_COLUMNS}
        FROM inventory.batches batch
        WHERE batch.id = $1
        "#
    ))
    .bind(batch.as_uuid())
    .fetch_optional(&mut *connection)
    .await?
    .ok_or(CardError::NotFound)?;

    Ok(summary_from_row(row))
}

fn summary_from_row(row: BatchRow) -> BatchSummary {
    let (
        id,
        reference,
        supplier_name,
        tag_type,
        ordered_quantity,
        issued_cards,
        status,
        public_base_url,
        notes,
        created_by,
        created_at,
        ordered_at,
        cancelled_at,
        version,
    ) = row;

    BatchSummary {
        id,
        reference,
        supplier_name,
        tag_type,
        ordered_quantity,
        issued_cards,
        status,
        public_base_url,
        notes,
        created_by,
        created_at,
        ordered_at,
        cancelled_at,
        version,
    }
}
