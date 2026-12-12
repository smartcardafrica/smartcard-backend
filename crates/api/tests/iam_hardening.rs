//! PostgreSQL contract tests of LOT-04.4 (hardening).
//!
//! Purge of expired data with the worker role, worker privileges, the
//! worker loop, re-encryption of TOTP secrets with the schema owner
//! role, and suspended staff accounts.
//! Run by `scripts/test-database.sh` against a disposable database.

use std::{
    env,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::Value;
use uuid::Uuid;

use smartcard_backend::{config::settings::Config, context::AppContext};
use smartcard_domain::iam::{DisplayName, EmailAddress, Password, Permission, SessionAudience};
use smartcard_infrastructure::{
    crypto::{EnvelopeKeyring, MFA_SECRET_AAD_CONTEXT, SecretToken, SymmetricKey},
    database::{self, DatabaseConfig},
    iam::{
        AccountError, ActorContext, IamAccounts, NewStaff, RegisterUser, RequestMeta,
        mfa_keys::{self, MfaKeyUsage, MfaReencryptionError},
        staff::MfaProof,
        totp::TotpSecret,
    },
    retention::{self, PurgeTarget, RetentionPolicy},
};
use smartcard_worker::{
    config::PurgeConfig,
    dispatcher::Dispatcher,
    email::{EmailSender, OutgoingEmail, SendError},
    metrics::WorkerMetrics,
    runtime::{self, LoopSettings},
};
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgQueryResult},
};

const PASSWORD: &str = "correct horse battery staple";

// ---------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------

#[derive(Default)]
struct RecordingSender {
    sent: Mutex<Vec<OutgoingEmail>>,
}

impl EmailSender for RecordingSender {
    async fn send(&self, email: OutgoingEmail) -> Result<(), SendError> {
        self.sent.lock().unwrap().push(email);

        Ok(())
    }
}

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

    /// Creates and enrolls a staff account through the use cases.
    async fn enrolled(&self, roles: &[&str]) -> Staff {
        let email = unique_email("staff");

        let link = self
            .iam()
            .create_staff(
                NewStaff {
                    email: email.clone(),
                    display_name: DisplayName::parse("Edem Staff").unwrap(),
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

    /// Signs a staff member in with `iam` (password, then TOTP).
    async fn sign_in(
        &self,
        iam: &IamAccounts,
        staff: &Staff,
    ) -> Result<ActorContext, AccountError> {
        self.forget_totp_steps(staff.id).await;

        let challenge = iam.staff_login(&staff.email, PASSWORD, &meta()).await?;

        let signed_in = iam
            .verify_staff_mfa(
                &challenge.token,
                MfaProof::Totp(staff.secret.code_at(now())),
                None,
                &meta(),
            )
            .await?;

        iam.authenticate(&signed_in.token, SessionAudience::StaffWeb)
            .await
            .inspect(|actor| assert_eq!(actor.user_id().as_uuid(), staff.id))?;

        Ok(signed_in.actor)
    }

    /// Allows the current TOTP step again (tests only).
    async fn forget_totp_steps(&self, user_id: Uuid) {
        sqlx::query("UPDATE iam.mfa_credentials SET last_used_step = NULL WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.migrator)
            .await
            .unwrap();
    }

    async fn customer_id(&self) -> Uuid {
        let email = unique_email("customer");

        self.iam()
            .register(
                RegisterUser {
                    email: email.clone(),
                    password: Password::new(PASSWORD.to_owned(), &email).unwrap(),
                    display_name: DisplayName::parse("Client").unwrap(),
                },
                "request-hardening-test",
            )
            .await
            .unwrap();

        sqlx::query_scalar::<_, Uuid>("SELECT id FROM iam.users WHERE email_normalized = $1")
            .bind(email.as_str())
            .fetch_one(&self.migrator)
            .await
            .unwrap()
    }

    async fn execute(&self, sql: &str, marker: Uuid) {
        sqlx::query(sql)
            .bind(marker)
            .execute(&self.migrator)
            .await
            .unwrap();
    }

    async fn count(&self, sql: &str, marker: Uuid) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(marker)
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
        request_id: "request-hardening-test".to_owned(),
        user_agent: Some("hardening-test".to_owned()),
        client_ip: None,
    }
}

fn unique_email(prefix: &str) -> EmailAddress {
    EmailAddress::parse(&format!(
        "{prefix}-{}@example.test",
        Uuid::now_v7().simple()
    ))
    .unwrap()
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

fn mfa_keyring(keys: &[(&str, u8)], active: &str) -> EnvelopeKeyring {
    EnvelopeKeyring::new(
        keys.iter()
            .map(|(id, byte)| ((*id).to_owned(), SymmetricKey::from_bytes([*byte; 32])))
            .collect(),
        active,
    )
    .unwrap()
    .with_aad_context(MFA_SECRET_AAD_CONTEXT)
}

fn denied(result: Result<PgQueryResult, sqlx::Error>) -> bool {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().as_deref() == Some("42501"),
        _ => false,
    }
}

// ---------------------------------------------------------------------
// Fixtures: expired and live rows marked with a UUID
// ---------------------------------------------------------------------

/// Inserts, for `user`, rows on both sides of every retention limit.
/// Each row carries `marker` (in an identifier, scope or event type).
async fn seed_retention_fixtures(harness: &Harness, user: Uuid, marker: Uuid) {
    // Challenges: expired 44 days ago (purged), 19 days ago (kept).
    harness
        .execute(
            &format!(
                "INSERT INTO iam.auth_challenges \
                 (id, user_id, purpose, token_digest, created_at, expires_at, consumed_at) VALUES \
                 (gen_random_uuid(), '{user}', 'PASSWORD_RESET', \
                  sha256(convert_to($1::text || 'c-old', 'UTF8')), \
                  now() - INTERVAL '45 days', now() - INTERVAL '44 days', now() - INTERVAL '45 days'), \
                 (gen_random_uuid(), '{user}', 'PASSWORD_RESET', \
                  sha256(convert_to($1::text || 'c-recent', 'UTF8')), \
                  now() - INTERVAL '20 days', now() - INTERVAL '19 days', now() - INTERVAL '20 days')"
            ),
            marker,
        )
        .await;

    // Sessions: idle-expired 40 days ago and revoked 31 days ago
    // (purged); ended 10 days ago and active (kept).
    harness
        .execute(
            &format!(
                "INSERT INTO iam.sessions \
                 (id, user_id, token_digest, audience, auth_level, auth_time, created_at, \
                  last_seen_at, idle_expires_at, absolute_expires_at, user_agent, revoked_at, \
                  revocation_reason) VALUES \
                 (gen_random_uuid(), '{user}', sha256(convert_to($1::text || 's-idle', 'UTF8')), \
                  'CUSTOMER_WEB', 'PASSWORD', now() - INTERVAL '50 days', now() - INTERVAL '50 days', \
                  now() - INTERVAL '50 days', now() - INTERVAL '40 days', now() - INTERVAL '20 days', \
                  'purge-' || $1::text, NULL, NULL), \
                 (gen_random_uuid(), '{user}', sha256(convert_to($1::text || 's-revoked', 'UTF8')), \
                  'CUSTOMER_WEB', 'PASSWORD', now() - INTERVAL '35 days', now() - INTERVAL '35 days', \
                  now() - INTERVAL '35 days', now() + INTERVAL '1 day', now() + INTERVAL '5 days', \
                  'purge-' || $1::text, now() - INTERVAL '31 days', 'LOGOUT'), \
                 (gen_random_uuid(), '{user}', sha256(convert_to($1::text || 's-recent', 'UTF8')), \
                  'CUSTOMER_WEB', 'PASSWORD', now() - INTERVAL '12 days', now() - INTERVAL '12 days', \
                  now() - INTERVAL '12 days', now() - INTERVAL '10 days', now() + INTERVAL '1 day', \
                  'keep-' || $1::text, NULL, NULL), \
                 (gen_random_uuid(), '{user}', sha256(convert_to($1::text || 's-active', 'UTF8')), \
                  'CUSTOMER_WEB', 'PASSWORD', now() - INTERVAL '1 hour', now() - INTERVAL '1 hour', \
                  now() - INTERVAL '1 hour', now() + INTERVAL '1 hour', now() + INTERVAL '1 day', \
                  'keep-' || $1::text, NULL, NULL)"
            ),
            marker,
        )
        .await;

    // Anti-abuse counters, idempotency records and envelopes: deleted
    // as soon as they expire.
    harness
        .execute(
            "INSERT INTO iam.rate_limit_buckets \
             (scope, key_digest, window_started_at, hits, expires_at) VALUES \
             ('test.purge', sha256(convert_to($1::text || 'b-old', 'UTF8')), \
              now() - INTERVAL '2 hours', 3, now() - INTERVAL '1 minute'), \
             ('test.purge', sha256(convert_to($1::text || 'b-live', 'UTF8')), \
              now(), 1, now() + INTERVAL '1 hour')",
            marker,
        )
        .await;

    harness
        .execute(
            "INSERT INTO operations.idempotency_records \
             (scope, key, request_hash, created_at, expires_at) VALUES \
             ('test.purge:' || $1::text, 'expired-key-0001', sha256('x'::bytea), \
              now() - INTERVAL '2 days', now() - INTERVAL '1 day'), \
             ('test.purge:' || $1::text, 'live-key-00000001', sha256('x'::bytea), \
              now(), now() + INTERVAL '1 day')",
            marker,
        )
        .await;

    harness
        .execute(
            "INSERT INTO iam.email_envelopes \
             (id, template, key_id, nonce, ciphertext, created_at, expires_at) VALUES \
             ($1, 'EMAIL_VERIFICATION', 'test', decode(repeat('00', 24), 'hex'), \
              decode(repeat('00', 17), 'hex'), now() - INTERVAL '2 hours', now() - INTERVAL '1 hour'), \
             (gen_random_uuid(), 'EMAIL_VERIFICATION', 't-' || right(replace($1::text, '-', ''), 24), \
              decode(repeat('00', 24), 'hex'), decode(repeat('00', 17), 'hex'), \
              now(), now() + INTERVAL '1 hour')",
            marker,
        )
        .await;

    // Outbox: published 31 days ago (purged), 29 days ago (kept),
    // dead 60 days ago (always kept).
    harness
        .execute(
            "INSERT INTO operations.outbox \
             (id, event_type, payload, status, attempts, published_at, created_at, updated_at) VALUES \
             (gen_random_uuid(), 'test.purge.' || $1::text, '{}', 'PUBLISHED', 1, \
              now() - INTERVAL '31 days', now() - INTERVAL '31 days', now() - INTERVAL '31 days'), \
             (gen_random_uuid(), 'test.purge.' || $1::text, '{}', 'PUBLISHED', 1, \
              now() - INTERVAL '29 days', now() - INTERVAL '29 days', now() - INTERVAL '29 days'), \
             (gen_random_uuid(), 'test.purge.' || $1::text, '{}', 'DEAD', 8, \
              NULL, now() - INTERVAL '60 days', now() - INTERVAL '60 days')",
            marker,
        )
        .await;
}

/// Remaining fixture rows per target.
async fn remaining_fixtures(harness: &Harness, user: Uuid, marker: Uuid) -> [i64; 6] {
    [
        harness
            .count(
                "SELECT count(*) FROM iam.email_envelopes \
                 WHERE id = $1 OR key_id = 't-' || right(replace($1::text, '-', ''), 24)",
                marker,
            )
            .await,
        harness
            .count(
                "SELECT count(*) FROM iam.rate_limit_buckets WHERE scope = 'test.purge' \
                 AND key_digest IN (sha256(convert_to($1::text || 'b-old', 'UTF8')), \
                                    sha256(convert_to($1::text || 'b-live', 'UTF8')))",
                marker,
            )
            .await,
        harness
            .count(
                "SELECT count(*) FROM operations.idempotency_records \
                 WHERE scope = 'test.purge:' || $1::text",
                marker,
            )
            .await,
        harness
            .count(
                &format!(
                    "SELECT count(*) FROM iam.auth_challenges \
                     WHERE user_id = '{user}' AND purpose = 'PASSWORD_RESET' \
                     AND $1::uuid IS NOT NULL"
                ),
                marker,
            )
            .await,
        harness
            .count(
                "SELECT count(*) FROM iam.sessions WHERE user_agent LIKE '%' || $1::text",
                marker,
            )
            .await,
        harness
            .count(
                "SELECT count(*) FROM operations.outbox WHERE event_type = 'test.purge.' || $1::text",
                marker,
            )
            .await,
    ]
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

async fn assert_purge_keeps_live_data(harness: &Harness) {
    let user = harness.customer_id().await;
    let marker = Uuid::now_v7();

    seed_retention_fixtures(harness, user, marker).await;

    assert_eq!(
        remaining_fixtures(harness, user, marker).await,
        [2, 2, 2, 2, 4, 3]
    );

    let report = retention::purge_expired(&harness.worker, &RetentionPolicy::reference())
        .await
        .unwrap();

    assert_eq!(
        report
            .iter()
            .map(|purged| purged.target)
            .collect::<Vec<_>>(),
        PurgeTarget::ALL
    );
    assert!(report.iter().all(|purged| !purged.truncated));

    // Only live rows are left: one per target, except sessions (the
    // recent and the active one) and the outbox (the event published
    // 29 days ago and the dead event).
    assert_eq!(
        remaining_fixtures(harness, user, marker).await,
        [1, 1, 1, 1, 2, 2]
    );

    let kept_sessions = sqlx::query_scalar::<_, String>(
        "SELECT user_agent FROM iam.sessions WHERE user_agent LIKE '%' || $1::text",
    )
    .bind(marker)
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert!(kept_sessions.iter().all(|agent| agent.starts_with("keep-")));

    let kept_events = sqlx::query_as::<_, (String, Option<i64>)>(
        "SELECT status, (EXTRACT(DAY FROM now() - published_at))::bigint \
         FROM operations.outbox WHERE event_type = 'test.purge.' || $1::text ORDER BY status",
    )
    .bind(marker)
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(
        kept_events,
        [
            ("DEAD".to_owned(), None),
            ("PUBLISHED".to_owned(), Some(29))
        ]
    );

    // A second run finds nothing more for these fixtures.
    retention::purge_expired(&harness.worker, &RetentionPolicy::reference())
        .await
        .unwrap();

    assert_eq!(
        remaining_fixtures(harness, user, marker).await,
        [1, 1, 1, 1, 2, 2]
    );

    // A shorter grace period removes the rows ended 10 and 19 days ago.
    let short = RetentionPolicy {
        grace: Duration::from_secs(5 * 24 * 3600),
        batch_size: 100,
    };

    retention::purge_expired(&harness.worker, &short)
        .await
        .unwrap();

    assert_eq!(
        remaining_fixtures(harness, user, marker).await,
        [1, 1, 1, 0, 1, 1]
    );
}

async fn assert_worker_privileges(harness: &Harness) {
    let id = Uuid::now_v7();

    // The worker finds and deletes rows, never reads secrets or
    // personal data, never rewrites anything.
    for sql in [
        "SELECT token_digest FROM iam.sessions WHERE id = $1",
        "SELECT user_agent FROM iam.sessions WHERE id = $1",
        "SELECT user_id FROM iam.sessions WHERE id = $1",
        "SELECT token_digest FROM iam.auth_challenges WHERE id = $1",
        "SELECT request_hash, response_safe FROM operations.idempotency_records \
         WHERE $1::uuid IS NOT NULL",
        "SELECT hits FROM iam.rate_limit_buckets WHERE $1::uuid IS NOT NULL",
        "UPDATE iam.sessions SET revoked_at = now() WHERE id = $1",
        "UPDATE iam.auth_challenges SET expires_at = now() WHERE id = $1",
        "DELETE FROM iam.users WHERE id = $1",
        "DELETE FROM iam.mfa_credentials WHERE id = $1",
        "DELETE FROM operations.audit_events WHERE id = $1",
    ] {
        assert!(
            denied(sqlx::query(sql).bind(id).execute(&harness.worker).await),
            "{sql}"
        );
    }

    for sql in [
        "SELECT id, idle_expires_at, absolute_expires_at, revoked_at FROM iam.sessions \
         WHERE id = $1",
        "SELECT id, expires_at FROM iam.auth_challenges WHERE id = $1",
    ] {
        assert!(
            sqlx::query(sql)
                .bind(id)
                .execute(&harness.worker)
                .await
                .is_ok(),
            "{sql}"
        );
    }

    // Only the worker purges: the API role cannot delete these rows.
    for sql in [
        "DELETE FROM iam.sessions WHERE id = $1",
        "DELETE FROM iam.auth_challenges WHERE id = $1",
        "DELETE FROM operations.outbox WHERE id = $1",
        "DELETE FROM operations.idempotency_records WHERE $1::uuid IS NOT NULL",
        "DELETE FROM iam.rate_limit_buckets WHERE $1::uuid IS NOT NULL",
    ] {
        assert!(
            denied(sqlx::query(sql).bind(id).execute(&harness.api).await),
            "{sql}"
        );
    }
}

async fn assert_worker_loop_purges_at_startup(harness: &Harness) {
    let envelope = Uuid::now_v7();

    harness
        .execute(
            "INSERT INTO iam.email_envelopes \
             (id, template, key_id, nonce, ciphertext, created_at, expires_at) VALUES \
             ($1, 'EMAIL_VERIFICATION', 'test', decode(repeat('00', 24), 'hex'), \
              decode(repeat('00', 17), 'hex'), now() - INTERVAL '2 hours', now() - INTERVAL '1 hour')",
            envelope,
        )
        .await;

    let dispatcher = Dispatcher::new(
        harness.worker.clone(),
        Config::for_testing().crypto.envelope_keyring.clone(),
        RecordingSender::default(),
    );

    let metrics = WorkerMetrics::new().unwrap();

    // Shutdown already requested: the loop purges, handles at most one
    // event, then stops.
    runtime::run_until(
        &harness.worker,
        &dispatcher,
        LoopSettings {
            poll_interval: Duration::from_millis(100),
            purge: PurgeConfig {
                enabled: true,
                interval: Duration::from_secs(600),
                policy: RetentionPolicy::reference(),
            },
        },
        &metrics,
        async {},
    )
    .await;

    assert_eq!(
        harness
            .count(
                "SELECT count(*) FROM iam.email_envelopes WHERE id = $1",
                envelope
            )
            .await,
        0
    );

    let output = metrics.render().unwrap();

    assert!(output.contains("smartcard_worker_purge_runs_total{outcome=\"success\"} 1"));
    assert!(output.contains("smartcard_worker_outbox_events{status=\"pending\"}"));
    assert!(!output.contains(&envelope.to_string()));
}

async fn assert_mfa_secrets_are_reencrypted(harness: &Harness) {
    let staff = harness.enrolled(&["SUPPORT"]).await;

    let old_only = mfa_keyring(&[("mfa-test-1", 0x66)], "mfa-test-1");
    let rotating = mfa_keyring(&[("mfa-test-1", 0x66), ("mfa-test-2", 0x77)], "mfa-test-2");
    let new_only = mfa_keyring(&[("mfa-test-2", 0x77)], "mfa-test-2");
    let back = mfa_keyring(&[("mfa-test-2", 0x77), ("mfa-test-1", 0x66)], "mfa-test-1");

    // Wrong keyring, missing old key: nothing is changed.
    assert!(matches!(
        mfa_keys::reencrypt_mfa_secrets(&harness.migrator, &EnvelopeKeyring::for_testing()).await,
        Err(MfaReencryptionError::WrongKeyring)
    ));
    assert!(matches!(
        mfa_keys::reencrypt_mfa_secrets(&harness.migrator, &new_only).await,
        Err(MfaReencryptionError::MissingKey(key)) if key == "mfa-test-1"
    ));

    let before = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT secret_key_id, secret_ciphertext FROM iam.mfa_credentials \
         WHERE user_id = $1 AND status = 'ACTIVE'",
    )
    .bind(staff.id)
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(before.0, "mfa-test-1");

    let total: i64 = mfa_keys::mfa_key_usage(&harness.migrator)
        .await
        .unwrap()
        .iter()
        .map(|usage| usage.secrets)
        .sum();

    let reencrypted = mfa_keys::reencrypt_mfa_secrets(&harness.migrator, &rotating)
        .await
        .unwrap();

    assert_eq!(i64::try_from(reencrypted).unwrap(), total);
    assert_eq!(
        mfa_keys::mfa_key_usage(&harness.migrator).await.unwrap(),
        [MfaKeyUsage {
            key_id: "mfa-test-2".to_owned(),
            secrets: total,
        }]
    );

    let after = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT secret_key_id, secret_ciphertext FROM iam.mfa_credentials \
         WHERE user_id = $1 AND status = 'ACTIVE'",
    )
    .bind(staff.id)
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(after.0, "mfa-test-2");
    assert_ne!(after.1, before.1);

    // Nothing left to do.
    assert_eq!(
        mfa_keys::reencrypt_mfa_secrets(&harness.migrator, &rotating)
            .await
            .unwrap(),
        0
    );

    // The old key can now be removed: an API with the new key only
    // still verifies the authenticator of the staff member.
    let mut config = Config::for_testing();

    config.crypto.mfa_keyring = new_only;

    let rotated = AppContext::with_database(config, harness.api.clone()).unwrap();

    harness
        .sign_in(rotated.iam().unwrap(), &staff)
        .await
        .unwrap();

    // The API role still cannot rewrite a secret.
    assert!(denied(
        sqlx::query("UPDATE iam.mfa_credentials SET secret_key_id = 'x' WHERE user_id = $1")
            .bind(staff.id)
            .execute(&harness.api)
            .await
    ));

    // Rotate back so later runs on this database use the testing key.
    mfa_keys::reencrypt_mfa_secrets(&harness.migrator, &back)
        .await
        .unwrap();

    assert!(
        mfa_keys::mfa_key_usage(&harness.migrator)
            .await
            .unwrap()
            .iter()
            .all(|usage| usage.key_id == "mfa-test-1")
    );

    let mut config = Config::for_testing();

    config.crypto.mfa_keyring = old_only;

    let restored = AppContext::with_database(config, harness.api.clone()).unwrap();

    harness
        .sign_in(restored.iam().unwrap(), &staff)
        .await
        .unwrap();
}

async fn assert_suspended_staff_lose_access(harness: &Harness) {
    let staff = harness.enrolled(&["SECURITY_ADMIN"]).await;
    let actor = harness.sign_in(harness.iam(), &staff).await.unwrap();

    harness
        .iam()
        .authorize(&actor, Permission::IAM_ROLES_ASSIGN, &meta())
        .await
        .unwrap();

    harness
        .execute(
            "UPDATE iam.users SET status = 'SUSPENDED' WHERE id = $1",
            staff.id,
        )
        .await;

    // The open session and its permissions stop at the next request.
    assert!(matches!(
        harness
            .iam()
            .authorize(&actor, Permission::IAM_ROLES_ASSIGN, &meta())
            .await,
        Err(AccountError::Forbidden)
    ));

    let denial = sqlx::query_scalar::<_, Value>(
        "SELECT changes_redacted FROM operations.audit_events \
         WHERE action = 'iam.authorization.denied' AND actor_id = $1",
    )
    .bind(staff.id)
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(denial.len(), 1);

    // No new session either.
    assert!(harness.sign_in(harness.iam(), &staff).await.is_err());
}

#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn iam_hardening_contracts() {
    let harness = Harness::new().await;

    assert_purge_keeps_live_data(&harness).await;
    assert_worker_privileges(&harness).await;
    assert_worker_loop_purges_at_startup(&harness).await;
    assert_mfa_secrets_are_reencrypted(&harness).await;
    assert_suspended_staff_lose_access(&harness).await;

    harness.worker.close().await;
    harness.migrator.close().await;
    harness.api.close().await;
}
