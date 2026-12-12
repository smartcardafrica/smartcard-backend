//! PostgreSQL contract tests of LOT-04.1 (accounts and emails).
//!
//! Run by `scripts/test-database.sh` against a disposable database.

use std::{env, sync::Mutex};

use axum::{
    body::Body,
    http::{
        Method, Request, StatusCode,
        header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE},
    },
};
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

use smartcard_application::iam::EMAIL_REQUESTED_EVENT;
use smartcard_backend::{
    config::settings::Config, context::AppContext, router::build_with_context,
};
use smartcard_domain::iam::{DisplayName, EmailAddress, Password};
use smartcard_infrastructure::{
    crypto::SecretToken,
    database::{self, DatabaseConfig},
    iam::{AccountError, AccountSettings, IamAccounts, RegisterUser},
    password::{Argon2idHasher, PasswordHashingConfig},
};
use smartcard_worker::{
    dispatcher::Dispatcher,
    email::{EmailSender, OutgoingEmail, SendError},
    processor::{RunOutcome, run_once},
};
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgQueryResult},
};

const PASSWORD: &str = "correct horse battery staple";

/// Records emails instead of sending them.
#[derive(Default)]
struct RecordingSender {
    sent: Mutex<Vec<OutgoingEmail>>,
}

impl RecordingSender {
    fn take(&self) -> Vec<OutgoingEmail> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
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
    accounts: IamAccounts,
    dispatcher: Dispatcher<RecordingSender>,
}

impl Harness {
    async fn new() -> Self {
        let api_config = DatabaseConfig::from_url(&env::var("TEST_DATABASE_URL").unwrap()).unwrap();

        check_options(&api_config_options("TEST_DATABASE_URL"), "smartcard_api");

        let api = database::connect(&api_config).await.unwrap();

        let worker = test_pool("TEST_WORKER_DATABASE_URL", "smartcard_worker").await;
        let migrator = test_pool("TEST_MIGRATION_DATABASE_URL", "smartcard_migrator").await;

        let config = Config::for_testing();

        let accounts = IamAccounts::new(
            api.clone(),
            Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap(),
            config.crypto.envelope_keyring.clone(),
            config.crypto.mfa_keyring.clone(),
            config.crypto.lookup_key.clone(),
            AccountSettings::for_testing(),
        )
        .unwrap();

        let dispatcher = Dispatcher::new(
            worker.clone(),
            config.crypto.envelope_keyring.clone(),
            RecordingSender::default(),
        );

        Self {
            api,
            worker,
            migrator,
            accounts,
            dispatcher,
        }
    }

    /// Processes every pending outbox event and returns sent emails.
    async fn drain(&self) -> Vec<OutgoingEmail> {
        loop {
            let outcome = run_once(&self.worker, |event| self.dispatcher.dispatch(event))
                .await
                .unwrap();

            if outcome == RunOutcome::Idle {
                break;
            }
        }

        self.dispatcher_sender().take()
    }

    fn dispatcher_sender(&self) -> &RecordingSender {
        self.dispatcher.email_sender()
    }

    async fn register(&self, email: &EmailAddress, password: &str) -> Result<(), AccountError> {
        self.accounts
            .register(
                RegisterUser {
                    email: email.clone(),
                    password: Password::new(password.to_owned(), email).unwrap(),
                    display_name: DisplayName::parse("Afi Dossou").unwrap(),
                },
                "request-iam-test",
            )
            .await
    }

    async fn user_status(&self, email: &EmailAddress) -> Option<String> {
        sqlx::query_scalar::<_, String>("SELECT status FROM iam.users WHERE email_normalized = $1")
            .bind(email.as_str())
            .fetch_optional(&self.migrator)
            .await
            .unwrap()
    }

    async fn count(&self, sql: &str, email: &EmailAddress) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(email.as_str())
            .fetch_one(&self.migrator)
            .await
            .unwrap()
    }
}

fn api_config_options(variable: &str) -> PgConnectOptions {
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
    let options = api_config_options(variable);

    check_options(&options, role);

    PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .expect("Failed to connect to dedicated test database")
}

fn unique_email() -> EmailAddress {
    EmailAddress::parse(&format!("user-{}@example.test", Uuid::now_v7().simple())).unwrap()
}

/// Extracts the one-time token from a verification email.
fn token_from(email: &OutgoingEmail) -> SecretToken {
    let (_, rest) = email
        .text_body
        .split_once("/verify-email#token=")
        .expect("Verification link is missing");

    let token: String = rest
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || "-_".contains(*character))
        .collect();

    SecretToken::parse(&token).expect("Verification token is malformed")
}

fn sent_to<'a>(emails: &'a [OutgoingEmail], address: &EmailAddress) -> Vec<&'a OutgoingEmail> {
    emails
        .iter()
        .filter(|email| email.to == address.as_str())
        .collect()
}

async fn assert_registration_is_atomic_and_encrypted(harness: &Harness) {
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();

    assert_eq!(
        harness.user_status(&email).await.as_deref(),
        Some("PENDING_VERIFICATION")
    );

    let hash = sqlx::query_scalar::<_, String>(
        "SELECT password_hash FROM iam.users WHERE email_normalized = $1",
    )
    .bind(email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));

    let open_challenges = harness
        .count(
            r#"
            SELECT count(*)
            FROM iam.auth_challenges challenge
            JOIN iam.users account ON account.id = challenge.user_id
            WHERE account.email_normalized = $1
                AND challenge.consumed_at IS NULL
                AND challenge.revoked_at IS NULL
            "#,
            &email,
        )
        .await;

    assert_eq!(open_challenges, 1);

    // Neither the outbox nor the envelope table contains the address.
    let leaked = harness
        .count(
            r#"
            SELECT
                (SELECT count(*) FROM operations.outbox
                    WHERE payload::text LIKE '%' || $1 || '%')
                + (SELECT count(*) FROM iam.email_envelopes
                    WHERE position(convert_to($1, 'UTF8') IN ciphertext) > 0)
            "#,
            &email,
        )
        .await;

    assert_eq!(leaked, 0);

    let pending_events = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM operations.outbox WHERE event_type = $1 AND status = 'PENDING'",
    )
    .bind(EMAIL_REQUESTED_EVENT)
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert!(pending_events >= 1);

    let emails = harness.drain().await;
    let mine = sent_to(&emails, &email);

    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].subject, "Confirmez votre adresse email SmartCard");

    // Delivered envelopes are deleted.
    let remaining = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM iam.email_envelopes")
        .fetch_one(&harness.migrator)
        .await
        .unwrap();

    assert_eq!(remaining, 0);
}

async fn assert_verification_is_single_use(harness: &Harness) {
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();

    let emails = harness.drain().await;
    let token = token_from(sent_to(&emails, &email)[0]);

    harness
        .accounts
        .verify_email(&token, "request-verify")
        .await
        .unwrap();

    assert_eq!(harness.user_status(&email).await.as_deref(), Some("ACTIVE"));

    let replay = harness
        .accounts
        .verify_email(&token, "request-replay")
        .await;

    assert!(matches!(replay, Err(AccountError::InvalidChallenge)));

    let audited = harness
        .count(
            r#"
            SELECT count(*)
            FROM operations.audit_events event
            JOIN iam.users account ON account.id = event.resource_id
            WHERE account.email_normalized = $1
                AND event.action = 'iam.email.verified'
                AND event.request_id = 'request-verify'
            "#,
            &email,
        )
        .await;

    assert_eq!(audited, 1);
}

async fn assert_concurrent_verification(harness: &Harness) {
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();

    let emails = harness.drain().await;
    let token = token_from(sent_to(&emails, &email)[0]);

    let (first, second) = tokio::join!(
        harness.accounts.verify_email(&token, "request-a"),
        harness.accounts.verify_email(&token, "request-b"),
    );

    assert_eq!(
        [first.is_ok(), second.is_ok()]
            .iter()
            .filter(|ok| **ok)
            .count(),
        1
    );
}

async fn assert_expired_tokens_are_rejected(harness: &Harness) {
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();

    let emails = harness.drain().await;
    let token = token_from(sent_to(&emails, &email)[0]);

    sqlx::query(
        r#"
        UPDATE iam.auth_challenges
        SET created_at = clock_timestamp() - INTERVAL '2 days',
            expires_at = clock_timestamp() - INTERVAL '1 second'
        WHERE token_digest = $1
        "#,
    )
    .bind(&token.digest()[..])
    .execute(&harness.migrator)
    .await
    .unwrap();

    let result = harness
        .accounts
        .verify_email(&token, "request-expired")
        .await;

    assert!(matches!(result, Err(AccountError::InvalidChallenge)));

    assert_eq!(
        harness.user_status(&email).await.as_deref(),
        Some("PENDING_VERIFICATION")
    );
}

async fn assert_latest_pending_registration_wins(harness: &Harness) {
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();
    let first = token_from(sent_to(&harness.drain().await, &email)[0]);

    harness
        .register(&email, "another long passphrase here")
        .await
        .unwrap();
    let second = token_from(sent_to(&harness.drain().await, &email)[0]);

    let users = harness
        .count(
            "SELECT count(*) FROM iam.users WHERE email_normalized = $1",
            &email,
        )
        .await;

    assert_eq!(users, 1);

    assert!(matches!(
        harness.accounts.verify_email(&first, "request-old").await,
        Err(AccountError::InvalidChallenge)
    ));

    harness
        .accounts
        .verify_email(&second, "request-new")
        .await
        .unwrap();

    // The verified password is the one of the latest registration.
    let hash = sqlx::query_scalar::<_, String>(
        "SELECT password_hash FROM iam.users WHERE email_normalized = $1",
    )
    .bind(email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    let hasher = Argon2idHasher::new(&PasswordHashingConfig::owasp_minimum()).unwrap();

    assert!(
        hasher
            .verify("another long passphrase here", &hash)
            .await
            .unwrap()
    );
    assert!(!hasher.verify(PASSWORD, &hash).await.unwrap());
}

async fn assert_existing_account_is_notified_not_changed(harness: &Harness) {
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();
    let token = token_from(sent_to(&harness.drain().await, &email)[0]);

    harness
        .accounts
        .verify_email(&token, "request-verify")
        .await
        .unwrap();

    let version_before = harness
        .count(
            "SELECT version FROM iam.users WHERE email_normalized = $1",
            &email,
        )
        .await;

    harness
        .register(&email, "attacker chosen passphrase")
        .await
        .unwrap();

    let emails = harness.drain().await;
    let mine = sent_to(&emails, &email);

    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].subject, "Tentative d'inscription sur SmartCard");
    assert!(!mine[0].text_body.contains("token="));

    let version_after = harness
        .count(
            "SELECT version FROM iam.users WHERE email_normalized = $1",
            &email,
        )
        .await;

    assert_eq!(version_before, version_after);
}

async fn assert_resend_rules(harness: &Harness) {
    // Unknown addresses are silently accepted and send nothing.
    let unknown = unique_email();

    harness
        .accounts
        .resend_verification(&unknown, "request-unknown")
        .await
        .unwrap();

    assert!(sent_to(&harness.drain().await, &unknown).is_empty());

    // Pending accounts receive a new link; the previous one is revoked.
    let email = unique_email();

    harness.register(&email, PASSWORD).await.unwrap();
    let first = token_from(sent_to(&harness.drain().await, &email)[0]);

    harness
        .accounts
        .resend_verification(&email, "request-resend")
        .await
        .unwrap();

    let second = token_from(sent_to(&harness.drain().await, &email)[0]);

    assert!(matches!(
        harness.accounts.verify_email(&first, "request-old").await,
        Err(AccountError::InvalidChallenge)
    ));

    harness
        .accounts
        .verify_email(&second, "request-new")
        .await
        .unwrap();

    // The limit applies per address (3 per hour in testing settings).
    let limited = unique_email();

    for _ in 0..3 {
        harness
            .accounts
            .resend_verification(&limited, "request-limit")
            .await
            .unwrap();
    }

    let rejected = harness
        .accounts
        .resend_verification(&limited, "request-limit")
        .await;

    match rejected {
        Err(AccountError::RateLimited { retry_after }) => {
            assert!(retry_after.as_secs() >= 1);
            assert!(retry_after.as_secs() <= 3600);
        }
        other => panic!("Expected rate limiting, got {other:?}"),
    }

    // Counter keys are pseudonymized.
    let raw_keys = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT count(*)
        FROM iam.rate_limit_buckets
        WHERE position(convert_to($1, 'UTF8') IN key_digest) > 0
        "#,
    )
    .bind(limited.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(raw_keys, 0);
}

fn denied(result: Result<PgQueryResult, sqlx::Error>) -> bool {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().as_deref() == Some("42501"),
        _ => false,
    }
}

async fn assert_least_privilege(harness: &Harness) {
    // The API cannot read envelopes, delete accounts or edit the catalog.
    assert!(denied(
        sqlx::query("SELECT 1 FROM iam.email_envelopes")
            .execute(&harness.api)
            .await
    ));

    assert!(denied(
        sqlx::query("DELETE FROM iam.users WHERE id = $1")
            .bind(Uuid::now_v7())
            .execute(&harness.api)
            .await
    ));

    assert!(denied(
        sqlx::query("UPDATE iam.users SET email_normalized = 'x@example.test' WHERE id = $1")
            .bind(Uuid::now_v7())
            .execute(&harness.api)
            .await
    ));

    assert!(denied(
        sqlx::query("INSERT INTO iam.roles VALUES ('ROOT', 'Root', 'x', TRUE, TRUE)")
            .execute(&harness.api)
            .await
    ));

    // The worker cannot read accounts or challenges.
    assert!(denied(
        sqlx::query("SELECT 1 FROM iam.users")
            .execute(&harness.worker)
            .await
    ));

    // assert!(denied(
    //     sqlx::query("SELECT 1 FROM iam.auth_challenges")
    //         .execute(&harness.worker)
    //         .await
    // ));

    // Since LOT-04.4 the worker may read `id` and `expires_at` to purge
    // expired challenges, never their content.
    assert!(denied(
        sqlx::query("SELECT token_digest, user_id, purpose FROM iam.auth_challenges")
            .execute(&harness.worker)
            .await
    ));
}

async fn assert_rbac_seed(harness: &Harness) {
    let roles = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM iam.roles")
        .fetch_one(&harness.api)
        .await
        .unwrap();

    assert_eq!(roles, 10);

    let security_admin_can_assign = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM iam.role_permissions
            WHERE role_key = 'SECURITY_ADMIN'
                AND permission_key = 'iam.roles.assign'
        )
        "#,
    )
    .fetch_one(&harness.api)
    .await
    .unwrap();

    assert!(security_admin_can_assign);
}

async fn assert_http_contract(harness: &Harness) {
    let context = AppContext::with_database(Config::for_testing(), harness.api.clone()).unwrap();

    context.set_ready(true);

    // Browser flow: pre-session cookie and CSRF token first.
    let csrf = build_with_context(&context)
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/csrf")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let cookie = csrf.headers()[SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let body = csrf.into_body().collect().await.unwrap().to_bytes();
    let csrf_token = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let send = |uri: &'static str, body: serde_json::Value| {
        let router = build_with_context(&context);
        let cookie = cookie.clone();
        let csrf_token = csrf_token.clone();

        async move {
            router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header(CONTENT_TYPE, "application/json")
                        .header(ORIGIN, "http://localhost:3000")
                        .header(COOKIE, cookie)
                        .header("x-csrf-token", csrf_token)
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };

    let email = unique_email();

    let registration = json!({
        "email": email.as_str(),
        "password": PASSWORD,
        "display_name": "Afi Dossou"
    });

    // New and existing addresses get the same response.
    assert_eq!(
        send("/api/v1/auth/register", registration.clone()).await,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        send("/api/v1/auth/register", registration).await,
        StatusCode::ACCEPTED
    );

    // The second registration of a pending account revoked the first
    // link: only the latest email carries a valid token.
    let emails = harness.drain().await;
    let mine = sent_to(&emails, &email);

    assert_eq!(mine.len(), 2);

    let token = token_from(mine[1]);

    assert_eq!(
        send(
            "/api/v1/auth/email/verify",
            json!({ "token": token.expose_secret() })
        )
        .await,
        StatusCode::NO_CONTENT
    );

    assert_eq!(
        send(
            "/api/v1/auth/email/verify",
            json!({ "token": token.expose_secret() })
        )
        .await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn iam_account_contracts() {
    let harness = Harness::new().await;

    // Start from an empty outbox so draining only sees this suite.
    harness.drain().await;

    assert_registration_is_atomic_and_encrypted(&harness).await;
    assert_verification_is_single_use(&harness).await;
    assert_concurrent_verification(&harness).await;
    assert_expired_tokens_are_rejected(&harness).await;
    assert_latest_pending_registration_wins(&harness).await;
    assert_existing_account_is_notified_not_changed(&harness).await;
    assert_resend_rules(&harness).await;
    assert_least_privilege(&harness).await;
    assert_rbac_seed(&harness).await;
    assert_http_contract(&harness).await;

    harness.worker.close().await;
    harness.migrator.close().await;
    harness.api.close().await;
}
