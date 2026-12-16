//! PostgreSQL contract tests of LOT-05.0 (card batches).
//!
//! Batch lifecycle with real staff sessions, permissions, idempotency,
//! issuance limits, encrypted write passwords, supplier file, public
//! resolution, cancellation, concurrency, the operator CLI path and the
//! database privileges.
//! Run by `scripts/test-database.sh` against a disposable database.

use std::{
    collections::HashSet,
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use uuid::Uuid;

use smartcard_application::idempotency::IdempotencyKey;
use smartcard_backend::{config::settings::Config, context::AppContext};
use smartcard_domain::{
    cards::{PublicCardStatus, PublicCardToken},
    iam::{DisplayName, EmailAddress, Permission, SessionAudience},
    identifiers::BatchId,
    inventory::{SupplierName, TagType},
    reason::ActionReason,
};
use smartcard_infrastructure::{
    cards::{CardBatches, CardError, Initiator, NewBatch, SUPPLIER_FILE_HEADER},
    crypto::SecretToken,
    database::{self, DatabaseConfig},
    iam::{ActorContext, IamAccounts, NewStaff, RequestMeta, staff::MfaProof, totp::TotpSecret},
};
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgQueryResult},
};

const PASSWORD: &str = "correct horse battery staple";

// ---------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------

struct Harness {
    api: PgPool,
    worker: PgPool,
    migrator: PgPool,
    context: AppContext,
}

/// An enrolled staff account.
struct Staff {
    id: Uuid,
    email: EmailAddress,
    secret: TotpSecret,
}

impl Harness {
    async fn new() -> Self {
        let api_config = DatabaseConfig::from_url(&env::var("TEST_DATABASE_URL").unwrap()).unwrap();

        check_options(&options("TEST_DATABASE_URL"), "smartcard_api");

        let api = database::connect(&api_config).await.unwrap();
        let worker = test_pool("TEST_WORKER_DATABASE_URL", "smartcard_worker").await;
        let migrator = test_pool("TEST_MIGRATION_DATABASE_URL", "smartcard_migrator").await;

        let context = AppContext::with_database(Config::for_testing(), api.clone()).unwrap();

        Self {
            api,
            worker,
            migrator,
            context,
        }
    }

    fn iam(&self) -> &IamAccounts {
        self.context.iam().unwrap()
    }

    fn cards(&self) -> &CardBatches {
        self.context.cards().unwrap()
    }

    /// Creates and enrolls a staff account through the use cases.
    async fn enrolled(&self, roles: &[&str]) -> Staff {
        let email = EmailAddress::parse(&format!("stock-{}@example.test", Uuid::now_v7().simple()))
            .unwrap();

        let link = self
            .iam()
            .create_staff(
                NewStaff {
                    email: email.clone(),
                    display_name: DisplayName::parse("Ama Stock").unwrap(),
                    roles: roles.iter().map(|role| (*role).to_owned()).collect(),
                },
                &meta(),
            )
            .await
            .unwrap();

        let token = SecretToken::parse(link.url.split_once("#token=").unwrap().1).unwrap();
        let enrollment = self.iam().start_staff_enrollment(&token).await.unwrap();
        let secret = decode_base32(&enrollment.secret_base32);

        self.iam()
            .confirm_staff_enrollment(&token, PASSWORD.to_owned(), &secret.code_at(now()), &meta())
            .await
            .unwrap();

        Staff {
            id: link.user_id.as_uuid(),
            email,
            secret,
        }
    }

    /// Signs a staff member in; returns the session token and the actor.
    async fn sign_in(&self, staff: &Staff) -> (SecretToken, ActorContext) {
        // Allows the current TOTP step again (tests only).
        sqlx::query("UPDATE iam.mfa_credentials SET last_used_step = NULL WHERE user_id = $1")
            .bind(staff.id)
            .execute(&self.migrator)
            .await
            .unwrap();

        let challenge = self
            .iam()
            .staff_login(&staff.email, PASSWORD, &meta())
            .await
            .unwrap();

        let signed_in = self
            .iam()
            .verify_staff_mfa(
                &challenge.token,
                MfaProof::Totp(staff.secret.code_at(now())),
                None,
                &meta(),
            )
            .await
            .unwrap();

        (signed_in.token, signed_in.actor)
    }

    /// Same session, second factor proven 10 minutes ago.
    async fn stale(&self, token: &SecretToken) -> ActorContext {
        sqlx::query(
            r#"
            UPDATE iam.sessions
            SET created_at = created_at - INTERVAL '10 minutes',
                auth_time = auth_time - INTERVAL '10 minutes'
            WHERE token_digest = $1
            "#,
        )
        .bind(&token.digest()[..])
        .execute(&self.migrator)
        .await
        .unwrap();

        self.iam()
            .authenticate(token, SessionAudience::StaffWeb)
            .await
            .unwrap()
    }

    async fn scalar(&self, sql: &str, id: Uuid) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(id)
            .fetch_one(&self.migrator)
            .await
            .unwrap()
    }
}

fn options(variable: &str) -> PgConnectOptions {
    env::var(variable)
        .expect("Dedicated test database URL is required")
        .parse::<PgConnectOptions>()
        .expect("Invalid test database URL")
        .disable_statement_logging()
}

/// Rejects any database outside the dedicated local test instance.
fn check_options(options: &PgConnectOptions, role: &str) {
    assert_eq!(options.get_database(), Some("smartcard_test"));
    assert_eq!(options.get_username(), role);
    assert_eq!(options.get_port(), 55432);
    assert!(matches!(options.get_host(), "localhost" | "127.0.0.1"));
}

async fn test_pool(variable: &str, role: &str) -> PgPool {
    let options = options(variable);

    check_options(&options, role);

    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .expect("Failed to connect to dedicated test database")
}

fn meta() -> RequestMeta {
    RequestMeta {
        request_id: "request-card-batches-test".to_owned(),
        user_agent: Some("card-batches-test".to_owned()),
        client_ip: None,
    }
}

fn key() -> IdempotencyKey {
    IdempotencyKey::parse(&Uuid::now_v7().to_string()).unwrap()
}

fn reason(text: &str) -> ActionReason {
    ActionReason::parse(text).unwrap()
}

fn new_batch(quantity: i32) -> NewBatch {
    NewBatch {
        supplier_name: SupplierName::parse("Fournisseur NFC Test").unwrap(),
        tag_type: TagType::Ntag216,
        quantity,
        notes: None,
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Decodes an RFC 4648 base32 TOTP secret.
fn decode_base32(encoded: &str) -> TotpSecret {
    let mut bits = 0_u64;
    let mut count = 0;
    let mut bytes = Vec::new();

    for character in encoded.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'2'..=b'7' => character - b'2' + 26,
            _ => panic!("Unexpected base32 character"),
        };

        bits = (bits << 5) | u64::from(value);
        count += 5;

        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }

    TotpSecret::from_bytes(&bytes).unwrap()
}

fn denied(result: Result<PgQueryResult, sqlx::Error>) -> bool {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().as_deref() == Some("42501"),
        _ => false,
    }
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

async fn assert_permissions_exist(harness: &Harness) {
    for permission in Permission::CHECKED {
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM iam.permissions WHERE key = $1)",
        )
        .bind(permission.as_str())
        .fetch_one(&harness.migrator)
        .await
        .unwrap();

        assert!(exists, "{}", permission.as_str());
    }
}

async fn assert_permissions_are_required(harness: &Harness) {
    let support = harness.enrolled(&["SUPPORT"]).await;
    let (_, actor) = harness.sign_in(&support).await;
    let cards = harness.cards();
    let staff = Initiator::Staff(&actor);

    assert!(matches!(
        cards
            .create_batch(staff, new_batch(1), Some(&key()), &meta())
            .await,
        Err(CardError::Forbidden)
    ));
    assert!(matches!(
        cards.batches(staff, None, 10, &meta()).await,
        Err(CardError::Forbidden)
    ));

    // Refusals are audited with the permission only.
    let denials = harness
        .scalar(
            "SELECT count(*) FROM operations.audit_events \
             WHERE action = 'iam.authorization.denied' AND actor_id = $1",
            support.id,
        )
        .await;

    assert_eq!(denials, 2);
}

/// Full lifecycle; returns the cancelled batch.
async fn assert_batch_lifecycle(harness: &Harness) -> BatchId {
    let manager = harness.enrolled(&["INVENTORY_MANAGER"]).await;
    let (token, actor) = harness.sign_in(&manager).await;
    let cards = harness.cards();
    let staff = Initiator::Staff(&actor);

    // Creation, replay, key reuse for another body.
    let creation = key();

    let created = cards
        .create_batch(staff, new_batch(5), Some(&creation), &meta())
        .await
        .unwrap();

    assert!(!created.replayed);

    let batch = created.value;

    assert!(batch.reference.starts_with("B-"));
    assert_eq!(batch.status, "ISSUED");
    assert_eq!(batch.ordered_quantity, 5);
    assert_eq!(batch.issued_cards, 0);
    assert_eq!(batch.public_base_url, "https://tap.smartcard.test");
    assert_eq!(batch.created_by, Some(manager.id));

    let replay = cards
        .create_batch(staff, new_batch(5), Some(&creation), &meta())
        .await
        .unwrap();

    assert!(replay.replayed);
    assert_eq!(replay.value, batch);

    assert!(matches!(
        cards
            .create_batch(staff, new_batch(6), Some(&creation), &meta())
            .await,
        Err(CardError::IdempotencyConflict)
    ));

    let id = BatchId::from_uuid(batch.id);

    // Issuance within the ordered quantity only.
    assert_eq!(
        cards
            .issue_cards(staff, id, 3, Some(&key()), &meta())
            .await
            .unwrap()
            .value
            .issued_cards,
        3
    );
    assert!(matches!(
        cards.issue_cards(staff, id, 3, Some(&key()), &meta()).await,
        Err(CardError::InvalidState(_))
    ));
    assert!(matches!(
        cards.issue_cards(staff, id, 0, Some(&key()), &meta()).await,
        Err(CardError::Invalid(_))
    ));

    // Not ordered before every card is issued.
    assert!(matches!(
        cards.mark_ordered(staff, id, Some(&key()), &meta()).await,
        Err(CardError::InvalidState(_))
    ));

    cards
        .issue_cards(staff, id, 2, Some(&key()), &meta())
        .await
        .unwrap();

    // Cards: consecutive serials, distinct tokens, URLs of the batch.
    let first_page = cards.cards(staff, id, None, 2, &meta()).await.unwrap();

    assert_eq!(first_page.cards.len(), 2);

    let second_page = cards
        .cards(staff, id, first_page.next_cursor, 100, &meta())
        .await
        .unwrap();

    assert_eq!(second_page.cards.len(), 3);
    assert_eq!(second_page.next_cursor, None);

    let all: Vec<_> = first_page
        .cards
        .into_iter()
        .chain(second_page.cards)
        .collect();
    let serials: Vec<i64> = all.iter().map(|card| card.serial_number).collect();

    assert!(serials.windows(2).all(|pair| pair[1] == pair[0] + 1));

    let tokens: HashSet<&str> = all.iter().map(|card| card.public_token.as_str()).collect();

    assert_eq!(tokens.len(), 5);

    for card in &all {
        assert!(PublicCardToken::parse(&card.public_token).is_some());
        assert_eq!(
            card.nfc_url,
            format!("https://tap.smartcard.test/c/{}/n", card.public_token)
        );
        assert_eq!(card.status.as_str(), "CREATED");
    }

    // Secrets: encrypted, 22 bytes each, distinct nonces.
    let (rows, nonces, sizes) = sqlx::query_as::<_, (i64, i64, i64)>(
        r#"
        SELECT count(*), count(DISTINCT secret.nonce), count(*) FILTER (WHERE octet_length(secret.ciphertext) = 22)
        FROM identity.card_secrets secret
        JOIN identity.cards card ON card.id = secret.card_id
        WHERE card.batch_id = $1
        "#,
    )
    .bind(batch.id)
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!((rows, nonces, sizes), (5, 5, 5));

    // Supplier file: fresh second factor required.
    let stale = harness.stale(&token).await;

    assert!(matches!(
        cards
            .supplier_file(
                Initiator::Staff(&stale),
                id,
                &reason("Envoi du fichier au fournisseur"),
                &meta()
            )
            .await,
        Err(CardError::ReauthenticationRequired)
    ));

    let (_, fresh) = harness.sign_in(&manager).await;
    let staff = Initiator::Staff(&fresh);

    let file = cards
        .supplier_file(
            staff,
            id,
            &reason("Envoi du fichier au fournisseur"),
            &meta(),
        )
        .await
        .unwrap();

    assert_eq!(file.rows.len(), 5);

    let csv = file.to_csv();
    let lines: Vec<&str> = csv.split("\r\n").collect();

    assert_eq!(lines[0], SUPPLIER_FILE_HEADER);
    assert_eq!(lines.len(), 7);
    assert_eq!(lines[6], "");

    let passwords: HashSet<&str> = file.rows.iter().map(|row| row.nfc_pwd.as_str()).collect();

    assert_eq!(passwords.len(), 5);

    for (row, card) in file.rows.iter().zip(&all) {
        assert_eq!(row.serial, format!("SC-{:06}", card.serial_number));
        assert_eq!(row.nfc_url, card.nfc_url);
        assert_eq!(row.qr_url, card.qr_url);
        assert_eq!(row.nfc_pwd.len(), 8);
        assert_eq!(row.nfc_pack.len(), 4);
        assert_ne!(row.nfc_pwd, "FFFFFFFF");
        assert!(
            row.nfc_pwd
                .bytes()
                .chain(row.nfc_pack.bytes())
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
        );
    }

    // Public resolution.
    let token = PublicCardToken::parse(&all[0].public_token).unwrap();

    assert_eq!(
        cards.resolve(&token).await.unwrap(),
        Some(PublicCardStatus::PendingActivation)
    );
    assert_eq!(
        cards
            .resolve(&PublicCardToken::parse("aaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap())
            .await
            .unwrap(),
        None
    );

    // Ordered: no more issuance, the file can be exported again.
    let ordered = cards
        .mark_ordered(staff, id, Some(&key()), &meta())
        .await
        .unwrap()
        .value;

    assert_eq!(ordered.status, "ORDERED");
    assert!(ordered.ordered_at.is_some());

    assert!(matches!(
        cards.issue_cards(staff, id, 1, Some(&key()), &meta()).await,
        Err(CardError::InvalidState(_))
    ));
    assert!(
        cards
            .supplier_file(staff, id, &reason("Renvoi du fichier corrigé"), &meta())
            .await
            .is_ok()
    );

    // Cancellation: fresh factor, cards revoked, tokens kept.
    let cancel = key();
    let session = token_of(harness, &manager).await;
    let stale = harness.stale(&session).await;

    assert!(matches!(
        cards
            .cancel_batch(
                Initiator::Staff(&stale),
                id,
                &reason("Commande annulée par le fournisseur"),
                Some(&cancel),
                &meta()
            )
            .await,
        Err(CardError::ReauthenticationRequired)
    ));

    let cancelled = cards
        .cancel_batch(
            staff,
            id,
            &reason("Commande annulée par le fournisseur"),
            Some(&cancel),
            &meta(),
        )
        .await
        .unwrap()
        .value;

    assert_eq!(cancelled.status, "CANCELLED");
    assert_eq!(cancelled.issued_cards, 5);
    assert_eq!(
        cards.resolve(&token).await.unwrap(),
        Some(PublicCardStatus::Revoked)
    );
    assert_eq!(
        harness
            .scalar(
                "SELECT count(*) FROM identity.cards WHERE batch_id = $1 AND status = 'REVOKED'",
                batch.id
            )
            .await,
        5
    );

    assert!(matches!(
        cards
            .supplier_file(staff, id, &reason("Fichier après annulation"), &meta())
            .await,
        Err(CardError::InvalidState(_))
    ));
    assert!(matches!(
        cards
            .cancel_batch(
                staff,
                id,
                &reason("Deuxième annulation du lot"),
                Some(&key()),
                &meta()
            )
            .await,
        Err(CardError::InvalidState(_))
    ));

    // Audit trail: every command, with reasons where required.
    let actions = sqlx::query_as::<_, (String, Option<String>)>(
        r#"
        SELECT action, reason
        FROM operations.audit_events
        WHERE resource_type = 'inventory.batch'
            AND resource_id = $1
        ORDER BY occurred_at, id
        "#,
    )
    .bind(batch.id)
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    let names: Vec<&str> = actions.iter().map(|(action, _)| action.as_str()).collect();

    assert_eq!(
        names,
        [
            "inventory.batch.created",
            "cards.issued",
            "cards.issued",
            "cards.supplier_file.exported",
            "inventory.batch.ordered",
            "cards.supplier_file.exported",
            "inventory.batch.cancelled",
        ]
    );
    assert_eq!(
        actions[3].1.as_deref(),
        Some("Envoi du fichier au fournisseur")
    );

    // No secret ever lands in the audit log.
    let leaked = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT count(*)
        FROM operations.audit_events
        WHERE resource_id = $1
            AND changes_redacted::text LIKE ANY ($2)
        "#,
    )
    .bind(batch.id)
    .bind(
        file.rows
            .iter()
            .map(|row| format!("%{}%", row.nfc_pwd))
            .chain(all.iter().map(|card| format!("%{}%", card.public_token)))
            .collect::<Vec<_>>(),
    )
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(leaked, 0);

    id
}

/// A fresh session token of `staff` (for `Harness::stale`).
async fn token_of(harness: &Harness, staff: &Staff) -> SecretToken {
    harness.sign_in(staff).await.0
}

async fn assert_concurrent_issuance(harness: &Harness) {
    let manager = harness.enrolled(&["INVENTORY_MANAGER"]).await;
    let (_, actor) = harness.sign_in(&manager).await;
    let cards = harness.cards();
    let staff = Initiator::Staff(&actor);

    let batch = cards
        .create_batch(staff, new_batch(5), Some(&key()), &meta())
        .await
        .unwrap()
        .value;

    let id = BatchId::from_uuid(batch.id);
    let (first_key, second_key) = (key(), key());
    let request = meta();

    // Two requests of 3 cards on a batch of 5: the batch lock lets only
    // one of them through.
    let (first, second) = tokio::join!(
        cards.issue_cards(staff, id, 3, Some(&first_key), &request),
        cards.issue_cards(staff, id, 3, Some(&second_key), &request),
    );

    let successes = [first.is_ok(), second.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();

    assert_eq!(successes, 1);
    assert!(matches!(
        first.err().or(second.err()),
        Some(CardError::InvalidState(_))
    ));
    assert_eq!(
        cards.batch(staff, id, &meta()).await.unwrap().issued_cards,
        3
    );
}

async fn assert_operator_flow(harness: &Harness) {
    let cards = harness.cards();

    let batch = cards
        .create_batch(Initiator::Operator, new_batch(1_200), None, &meta())
        .await
        .unwrap()
        .value;

    let id = BatchId::from_uuid(batch.id);

    assert_eq!(batch.created_by, None);

    // More than one request: the CLI issues by chunks of 1000.
    assert!(matches!(
        cards
            .issue_cards(Initiator::Operator, id, 1_001, None, &meta())
            .await,
        Err(CardError::Invalid(_))
    ));

    cards
        .issue_cards(Initiator::Operator, id, 1_000, None, &meta())
        .await
        .unwrap();
    cards
        .issue_cards(Initiator::Operator, id, 200, None, &meta())
        .await
        .unwrap();

    let file = cards
        .supplier_file(
            Initiator::Operator,
            id,
            &reason("Initial supplier file written by smartcard-admin"),
            &meta(),
        )
        .await
        .unwrap();

    assert_eq!(file.rows.len(), 1_200);

    let found = cards
        .batch_by_reference(Initiator::Operator, &batch.reference, &meta())
        .await
        .unwrap();

    assert_eq!(found.id, batch.id);
    assert!(matches!(
        cards
            .batch_by_reference(Initiator::Operator, "B-99999999", &meta())
            .await,
        Err(CardError::NotFound)
    ));

    let system_events = harness
        .scalar(
            "SELECT count(*) FROM operations.audit_events \
             WHERE resource_id = $1 AND actor_kind = 'SYSTEM' AND actor_id IS NULL",
            batch.id,
        )
        .await;

    assert_eq!(system_events, 4);
}

async fn assert_least_privilege(harness: &Harness, cancelled: BatchId) {
    let id = Uuid::now_v7();

    // The API never rewrites a token or a secret, never deletes.
    for sql in [
        "UPDATE identity.cards SET public_token = 'aaaaaaaaaaaaaaaaaaaaaaaaaa' WHERE id = $1",
        "UPDATE identity.cards SET batch_id = $1 WHERE id = $1",
        "UPDATE identity.card_secrets SET key_id = 'x' WHERE card_id = $1",
        "UPDATE inventory.batches SET public_base_url = 'https://evil.example' WHERE id = $1",
        "DELETE FROM identity.cards WHERE id = $1",
        "DELETE FROM identity.card_secrets WHERE card_id = $1",
        "DELETE FROM inventory.batches WHERE id = $1",
    ] {
        assert!(
            denied(sqlx::query(sql).bind(id).execute(&harness.api).await),
            "{sql}"
        );
    }

    // The worker never reads cards or their secrets.
    for sql in [
        "SELECT public_token FROM identity.cards WHERE id = $1",
        "SELECT ciphertext FROM identity.card_secrets WHERE card_id = $1",
        "SELECT supplier_name FROM inventory.batches WHERE id = $1",
    ] {
        assert!(
            denied(sqlx::query(sql).bind(id).execute(&harness.worker).await),
            "{sql}"
        );
    }

    // Revocation is irreversible, even for the schema owner.
    let restored = sqlx::query(
        "UPDATE identity.cards SET status = 'CREATED', revoked_at = NULL WHERE batch_id = $1",
    )
    .bind(cancelled.as_uuid())
    .execute(&harness.migrator)
    .await;

    match restored {
        Err(sqlx::Error::Database(error)) => assert_eq!(error.code().as_deref(), Some("23514")),
        other => panic!("revocation was reversed: {other:?}"),
    }

    // Tokens and serials stay unique; the base URL stays https.
    let duplicate = sqlx::query(
        r#"
        INSERT INTO identity.cards (id, public_token, batch_id)
        SELECT $1, public_token, batch_id
        FROM identity.cards
        WHERE batch_id = $2
        LIMIT 1
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(cancelled.as_uuid())
    .execute(&harness.api)
    .await;

    assert!(matches!(
        duplicate,
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23505")
    ));

    let insecure = sqlx::query(
        r#"
        INSERT INTO inventory.batches (id, supplier_name, tag_type, ordered_quantity, public_base_url)
        VALUES ($1, 'Test', 'NTAG216', 1, 'http://tap.smartcard.test')
        "#,
    )
    .bind(Uuid::now_v7())
    .execute(&harness.api)
    .await;

    assert!(matches!(
        insecure,
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23514")
    ));
}

#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn card_batch_contracts() {
    let harness = Harness::new().await;

    assert_permissions_exist(&harness).await;
    assert_permissions_are_required(&harness).await;
    let cancelled = assert_batch_lifecycle(&harness).await;
    assert_concurrent_issuance(&harness).await;
    assert_operator_flow(&harness).await;
    assert_least_privilege(&harness, cancelled).await;

    harness.worker.close().await;
    harness.migrator.close().await;
    harness.api.close().await;
}
