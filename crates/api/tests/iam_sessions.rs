//! PostgreSQL contract tests of LOT-04.2 (sessions, CSRF, password reset).
//!
//! Every scenario goes through the real router: cookies, CSRF, Origin,
//! extractors, use cases and SQL privileges are exercised together.
//! Run by `scripts/test-database.sh` against a disposable database.

use std::{collections::BTreeMap, env, sync::Mutex};

use axum::{
    body::Body,
    http::{
        HeaderMap, Method, Request, StatusCode,
        header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE, USER_AGENT},
    },
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use smartcard_backend::{
    config::settings::Config, context::AppContext, router::build_with_context,
};
use smartcard_domain::iam::{DisplayName, EmailAddress, Password};
use smartcard_infrastructure::{
    crypto::SecretToken,
    database::{self, DatabaseConfig},
    iam::RegisterUser,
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
const NEW_PASSWORD: &str = "a brand new long passphrase";
const WEB_ORIGIN: &str = "http://localhost:3000";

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
    dispatcher: Dispatcher<RecordingSender>,
}

impl Harness {
    async fn new() -> Self {
        let api_config = DatabaseConfig::from_url(&env::var("TEST_DATABASE_URL").unwrap()).unwrap();

        check_options(&options("TEST_DATABASE_URL"), "smartcard_api");

        let api = database::connect(&api_config).await.unwrap();
        let worker = test_pool("TEST_WORKER_DATABASE_URL", "smartcard_worker").await;
        let migrator = test_pool("TEST_MIGRATION_DATABASE_URL", "smartcard_migrator").await;

        let config = Config::for_testing();

        let dispatcher = Dispatcher::new(
            worker.clone(),
            config.crypto.envelope_keyring.clone(),
            RecordingSender::default(),
        );

        let context = AppContext::with_database(config, api.clone()).unwrap();

        context.set_ready(true);

        Self {
            api,
            worker,
            migrator,
            context,
            dispatcher,
        }
    }

    /// Processes pending outbox events and returns the sent emails.
    async fn drain(&self) -> Vec<OutgoingEmail> {
        while run_once(&self.worker, |event| self.dispatcher.dispatch(event))
            .await
            .unwrap()
            != RunOutcome::Idle
        {}

        std::mem::take(&mut *self.dispatcher.email_sender().sent.lock().unwrap())
    }

    /// Creates an active (verified) account.
    async fn active_account(&self) -> EmailAddress {
        let email = unique_email();
        let iam = self.context.iam().unwrap();

        iam.register(
            RegisterUser {
                email: email.clone(),
                password: Password::new(PASSWORD.to_owned(), &email).unwrap(),
                display_name: DisplayName::parse("Afi Dossou").unwrap(),
            },
            "request-sessions-test",
        )
        .await
        .unwrap();

        let emails = self.drain().await;
        let token = token_after(&emails, &email, "/verify-email#token=");

        iam.verify_email(&token, "request-sessions-test")
            .await
            .unwrap();

        email
    }

    async fn scalar_i64(&self, sql: &str, bind: Uuid) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(bind)
            .fetch_one(&self.migrator)
            .await
            .unwrap()
    }

    async fn user_id(&self, email: &EmailAddress) -> Uuid {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM iam.users WHERE email_normalized = $1")
            .bind(email.as_str())
            .fetch_one(&self.migrator)
            .await
            .unwrap()
    }

    async fn active_sessions(&self, email: &EmailAddress) -> i64 {
        let user_id = self.user_id(email).await;

        self.scalar_i64(
            "SELECT count(*) FROM iam.sessions WHERE user_id = $1 AND revoked_at IS NULL",
            user_id,
        )
        .await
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

fn unique_email() -> EmailAddress {
    EmailAddress::parse(&format!("session-{}@example.test", Uuid::now_v7().simple())).unwrap()
}

/// Extracts the one-time token of the last email sent to `email`.
fn token_after(emails: &[OutgoingEmail], email: &EmailAddress, marker: &str) -> SecretToken {
    let body = &emails
        .iter()
        .rev()
        .find(|sent| sent.to == email.as_str() && sent.text_body.contains(marker))
        .expect("Expected email was not sent")
        .text_body;

    let (_, rest) = body.split_once(marker).unwrap();

    let token: String = rest
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || "-_".contains(*character))
        .collect();

    SecretToken::parse(&token).unwrap()
}

fn subjects_for(emails: &[OutgoingEmail], email: &EmailAddress) -> Vec<String> {
    emails
        .iter()
        .filter(|sent| sent.to == email.as_str())
        .map(|sent| sent.subject.clone())
        .collect()
}

// ---------------------------------------------------------------------
// Browser simulation: cookie jar, Origin and CSRF token
// ---------------------------------------------------------------------

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

#[derive(Default)]
struct Browser {
    cookies: BTreeMap<String, String>,
    csrf_token: String,
    user_agent: String,
}

impl Browser {
    fn new(user_agent: &str) -> Self {
        Self {
            user_agent: user_agent.to_owned(),
            ..Self::default()
        }
    }

    fn session_cookie(&self) -> Option<&String> {
        self.cookies.get("__Host-sc_session")
    }

    async fn refresh_csrf(&mut self, harness: &Harness) {
        let reply = self
            .send(harness, Method::GET, "/api/v1/auth/csrf", None)
            .await;

        assert_eq!(reply.status, StatusCode::OK);

        self.csrf_token = reply.body["csrf_token"].as_str().unwrap().to_owned();
    }

    async fn login(&mut self, harness: &Harness, email: &EmailAddress, password: &str) -> Reply {
        self.refresh_csrf(harness).await;

        let reply = self
            .post(
                harness,
                "/api/v1/auth/login",
                json!({"email": email.as_str(), "password": password}),
            )
            .await;

        if reply.status == StatusCode::OK {
            self.csrf_token = reply.body["csrf_token"].as_str().unwrap().to_owned();
        }

        reply
    }

    async fn post(&mut self, harness: &Harness, uri: &str, body: Value) -> Reply {
        self.send(harness, Method::POST, uri, Some(body)).await
    }

    async fn get(&mut self, harness: &Harness, uri: &str) -> Reply {
        self.send(harness, Method::GET, uri, None).await
    }

    async fn delete(&mut self, harness: &Harness, uri: &str) -> Reply {
        self.send(harness, Method::DELETE, uri, None).await
    }

    async fn send(
        &mut self,
        harness: &Harness,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(USER_AGENT, &self.user_agent);

        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");

            builder = builder.header(COOKIE, cookie);
        }

        if method != Method::GET {
            builder = builder
                .header(ORIGIN, WEB_ORIGIN)
                .header("x-csrf-token", &self.csrf_token);
        }

        let body = match body {
            Some(body) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };

        let response = build_with_context(&harness.context)
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();

        let status = response.status();
        let headers = response.headers().clone();

        self.store_cookies(&headers);

        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);

        Reply {
            status,
            headers,
            body,
        }
    }

    fn store_cookies(&mut self, headers: &HeaderMap) {
        for value in headers.get_all(SET_COOKIE) {
            let value = value.to_str().unwrap();
            let (pair, attributes) = value.split_once(';').unwrap_or((value, ""));
            let (name, cookie) = pair.split_once('=').unwrap();

            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), cookie.to_owned());
            }
        }
    }
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

async fn assert_login_creates_a_session(harness: &Harness) {
    let email = harness.active_account().await;
    let mut browser = Browser::new("Mozilla/5.0 (Test) Firefox/140.0");

    browser.refresh_csrf(harness).await;
    assert!(browser.cookies.contains_key("__Host-sc_presession"));

    let reply = browser.login(harness, &email, PASSWORD).await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["status"], "AUTHENTICATED");
    assert_eq!(reply.body["user"]["display_name"], "Afi Dossou");

    // The secret is only in the cookie; the pre-session is dropped.
    assert!(
        !reply
            .body
            .to_string()
            .contains(browser.session_cookie().unwrap())
    );
    assert!(!browser.cookies.contains_key("__Host-sc_presession"));

    let cookie = reply.headers[SET_COOKIE].to_str().unwrap();

    for attribute in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=604800",
    ] {
        assert!(cookie.contains(attribute), "{attribute}");
    }

    let me = browser.get(harness, "/api/v1/me").await;

    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["email"], email.as_str());
    assert_eq!(me.body["status"], "ACTIVE");
    assert!(me.body.get("password_hash").is_none());

    // Only the digest is stored.
    let stored =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM iam.sessions WHERE token_digest = $1")
            .bind(
                &SecretToken::parse(browser.session_cookie().unwrap())
                    .unwrap()
                    .digest()[..],
            )
            .fetch_one(&harness.migrator)
            .await
            .unwrap();

    assert_eq!(stored, 1);

    let audited = harness
        .scalar_i64(
            "SELECT count(*) FROM operations.audit_events \
             WHERE actor_id = $1 AND action = 'iam.login.succeeded'",
            harness.user_id(&email).await,
        )
        .await;

    assert_eq!(audited, 1);
}

async fn assert_login_failures_are_generic(harness: &Harness) {
    let email = harness.active_account().await;
    let mut browser = Browser::new("test");

    let wrong = browser
        .login(harness, &email, "definitely the wrong password")
        .await;
    let unknown = browser
        .login(harness, &unique_email(), "definitely the wrong password")
        .await;

    for reply in [&wrong, &unknown] {
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["code"], "INVALID_CREDENTIALS");
        assert_eq!(
            reply.body["detail"],
            "The email address or password is incorrect"
        );
    }

    // A pending account with the right password learns it must verify.
    let pending = unique_email();
    let iam = harness.context.iam().unwrap();

    iam.register(
        RegisterUser {
            email: pending.clone(),
            password: Password::new(PASSWORD.to_owned(), &pending).unwrap(),
            display_name: DisplayName::parse("Pending").unwrap(),
        },
        "request-pending",
    )
    .await
    .unwrap();

    harness.drain().await;

    let reply = browser.login(harness, &pending, PASSWORD).await;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.body["code"], "EMAIL_NOT_VERIFIED");

    let wrong_pending = browser
        .login(harness, &pending, "wrong but long password")
        .await;

    assert_eq!(wrong_pending.status, StatusCode::UNAUTHORIZED);
}

async fn assert_failed_logins_are_limited(harness: &Harness) {
    let email = harness.active_account().await;
    let mut browser = Browser::new("test");

    for _ in 0..5 {
        let reply = browser
            .login(harness, &email, "wrong password attempt")
            .await;

        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }

    // Even the right password is refused once the limit is reached.
    let reply = browser.login(harness, &email, PASSWORD).await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.body["code"], "RATE_LIMITED");

    let retry_after: u64 = reply.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();

    assert!((1..=900).contains(&retry_after));
}

async fn assert_login_rotates_the_presented_session(harness: &Harness) {
    let email = harness.active_account().await;
    let mut browser = Browser::new("test");

    browser.login(harness, &email, PASSWORD).await;
    let first = browser.session_cookie().unwrap().clone();

    browser.login(harness, &email, PASSWORD).await;
    let second = browser.session_cookie().unwrap().clone();

    assert_ne!(first, second);

    let reason = sqlx::query_scalar::<_, Option<String>>(
        "SELECT revocation_reason FROM iam.sessions WHERE token_digest = $1",
    )
    .bind(&SecretToken::parse(&first).unwrap().digest()[..])
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(reason.as_deref(), Some("ROTATED"));
    assert_eq!(harness.active_sessions(&email).await, 1);
}

async fn assert_invalid_sessions_are_rejected(harness: &Harness) {
    let email = harness.active_account().await;

    // Logout revokes the server session; the old cookie is useless.
    let mut browser = Browser::new("test");
    browser.login(harness, &email, PASSWORD).await;
    let stolen = browser.session_cookie().unwrap().clone();

    let logout = browser
        .post(harness, "/api/v1/auth/logout", json!({}))
        .await;

    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(browser.session_cookie().is_none());

    let mut replay = Browser::new("attacker");
    replay
        .cookies
        .insert("__Host-sc_session".to_owned(), stolen);

    let reply = replay.get(harness, "/api/v1/me").await;

    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body["code"], "SESSION_EXPIRED");

    // Idle expiry is enforced server-side, whatever the cookie says.
    let mut idle = Browser::new("test");
    idle.login(harness, &email, PASSWORD).await;

    sqlx::query(
        "UPDATE iam.sessions SET idle_expires_at = clock_timestamp() - INTERVAL '1 second' \
         WHERE token_digest = $1",
    )
    .bind(
        &SecretToken::parse(idle.session_cookie().unwrap())
            .unwrap()
            .digest()[..],
    )
    .execute(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(
        idle.get(harness, "/api/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );

    // Suspending the account invalidates its sessions immediately.
    let mut suspended = Browser::new("test");
    suspended.login(harness, &email, PASSWORD).await;

    sqlx::query("UPDATE iam.users SET status = 'SUSPENDED' WHERE email_normalized = $1")
        .bind(email.as_str())
        .execute(&harness.migrator)
        .await
        .unwrap();

    assert_eq!(
        suspended.get(harness, "/api/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );

    // A suspended account cannot sign in either, with the generic error.
    let reply = suspended.login(harness, &email, PASSWORD).await;

    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.body["code"], "INVALID_CREDENTIALS");
}

async fn assert_session_management(harness: &Harness) {
    let email = harness.active_account().await;

    let mut laptop = Browser::new("Laptop Firefox");
    let mut phone = Browser::new("Phone Chrome");

    laptop.login(harness, &email, PASSWORD).await;
    phone.login(harness, &email, PASSWORD).await;

    let list = laptop.get(harness, "/api/v1/me/sessions").await;

    assert_eq!(list.status, StatusCode::OK);

    let sessions = list.body["sessions"].as_array().unwrap();

    assert_eq!(sessions.len(), 2);
    assert_eq!(
        sessions
            .iter()
            .filter(|session| session["current"] == true)
            .count(),
        1
    );
    assert!(!list.body.to_string().contains("digest"));

    let phone_session = sessions
        .iter()
        .find(|session| session["user_agent"] == "Phone Chrome")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Another account cannot revoke it: same answer as an unknown id.
    let other = harness.active_account().await;
    let mut intruder = Browser::new("test");
    intruder.login(harness, &other, PASSWORD).await;

    let bola = intruder
        .delete(harness, &format!("/api/v1/me/sessions/{phone_session}"))
        .await;

    assert_eq!(bola.status, StatusCode::NOT_FOUND);

    let unknown = laptop
        .delete(harness, &format!("/api/v1/me/sessions/{}", Uuid::now_v7()))
        .await;

    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    // DELETE also requires the CSRF token bound to the session.
    let mut forged = Browser::new("test");
    forged.cookies = laptop.cookies.clone();
    forged.csrf_token = intruder.csrf_token.clone();

    let csrf = forged
        .delete(harness, &format!("/api/v1/me/sessions/{phone_session}"))
        .await;

    assert_eq!(csrf.status, StatusCode::FORBIDDEN);

    let revoked = laptop
        .delete(harness, &format!("/api/v1/me/sessions/{phone_session}"))
        .await;

    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(
        phone.get(harness, "/api/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        laptop.get(harness, "/api/v1/me").await.status,
        StatusCode::OK
    );
}

async fn assert_revoke_all_requires_the_password(harness: &Harness) {
    let email = harness.active_account().await;

    let mut first = Browser::new("first");
    let mut second = Browser::new("second");

    first.login(harness, &email, PASSWORD).await;
    second.login(harness, &email, PASSWORD).await;

    let wrong = first
        .post(
            harness,
            "/api/v1/me/sessions/revoke-all",
            json!({"current_password": "not my password at all"}),
        )
        .await;

    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong.body["code"], "REAUTH_REQUIRED");
    assert_eq!(harness.active_sessions(&email).await, 2);

    let reply = first
        .post(
            harness,
            "/api/v1/me/sessions/revoke-all",
            json!({"current_password": PASSWORD}),
        )
        .await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(harness.active_sessions(&email).await, 0);
    assert!(first.session_cookie().is_none());
    assert_eq!(
        second.get(harness, "/api/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
}

async fn assert_password_change(harness: &Harness) {
    let email = harness.active_account().await;

    let mut current = Browser::new("current");
    let mut other = Browser::new("other");

    current.login(harness, &email, PASSWORD).await;
    other.login(harness, &email, PASSWORD).await;

    let old_cookie = current.session_cookie().unwrap().clone();

    let weak = current
        .post(
            harness,
            "/api/v1/me/password/change",
            json!({"current_password": PASSWORD, "new_password": "short"}),
        )
        .await;

    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);

    let wrong = current
        .post(
            harness,
            "/api/v1/me/password/change",
            json!({"current_password": "not my password at all", "new_password": NEW_PASSWORD}),
        )
        .await;

    assert_eq!(wrong.status, StatusCode::FORBIDDEN);

    let reply = current
        .post(
            harness,
            "/api/v1/me/password/change",
            json!({"current_password": PASSWORD, "new_password": NEW_PASSWORD}),
        )
        .await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT);

    // The caller received a new session; every other session is gone.
    assert_ne!(current.session_cookie().unwrap(), &old_cookie);
    assert_eq!(
        current.get(harness, "/api/v1/me").await.status,
        StatusCode::OK
    );
    assert_eq!(
        other.get(harness, "/api/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(harness.active_sessions(&email).await, 1);

    // The old CSRF token is bound to the old session.
    let stale = current
        .post(harness, "/api/v1/auth/logout", json!({}))
        .await;

    assert_eq!(stale.status, StatusCode::FORBIDDEN);

    let emails = harness.drain().await;

    assert!(
        subjects_for(&emails, &email)
            .contains(&"Votre mot de passe SmartCard a été modifié".to_owned())
    );

    let mut fresh = Browser::new("fresh");

    assert_eq!(
        fresh.login(harness, &email, PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fresh.login(harness, &email, NEW_PASSWORD).await.status,
        StatusCode::OK
    );
}

async fn assert_password_reset(harness: &Harness) {
    let email = harness.active_account().await;

    let mut signed_in = Browser::new("signed-in");
    signed_in.login(harness, &email, PASSWORD).await;

    let mut anonymous = Browser::new("anonymous");
    anonymous.refresh_csrf(harness).await;

    // Unknown addresses get the same answer and no email.
    let unknown = unique_email();

    for address in [&email, &unknown] {
        let reply = anonymous
            .post(
                harness,
                "/api/v1/auth/password/reset/request",
                json!({"email": address.as_str()}),
            )
            .await;

        assert_eq!(reply.status, StatusCode::ACCEPTED);
        assert_eq!(reply.body, json!({"status": "ACCEPTED"}));
    }

    let emails = harness.drain().await;

    assert!(subjects_for(&emails, &unknown).is_empty());

    let token = token_after(&emails, &email, "/reset-password#token=");

    // A weak password does not consume the token.
    let weak = anonymous
        .post(
            harness,
            "/api/v1/auth/password/reset/confirm",
            json!({"token": token.expose_secret(), "new_password": "passwordpassword"}),
        )
        .await;

    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);

    let reply = anonymous
        .post(
            harness,
            "/api/v1/auth/password/reset/confirm",
            json!({"token": token.expose_secret(), "new_password": NEW_PASSWORD}),
        )
        .await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT);

    // No automatic sign-in, every session revoked.
    assert!(anonymous.session_cookie().is_none());
    assert_eq!(harness.active_sessions(&email).await, 0);
    assert_eq!(
        signed_in.get(harness, "/api/v1/me").await.status,
        StatusCode::UNAUTHORIZED
    );

    let replay = anonymous
        .post(
            harness,
            "/api/v1/auth/password/reset/confirm",
            json!({"token": token.expose_secret(), "new_password": NEW_PASSWORD}),
        )
        .await;

    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.body["code"], "INVALID_CHALLENGE");

    // A verification token can never be used as a reset token.
    let pending = unique_email();
    let iam = harness.context.iam().unwrap();

    iam.register(
        RegisterUser {
            email: pending.clone(),
            password: Password::new(PASSWORD.to_owned(), &pending).unwrap(),
            display_name: DisplayName::parse("Pending").unwrap(),
        },
        "request-cross-purpose",
    )
    .await
    .unwrap();

    // The drain also delivers the PASSWORD_CHANGED notice of the reset.
    let emails = harness.drain().await;

    assert!(
        subjects_for(&emails, &email)
            .contains(&"Votre mot de passe SmartCard a été modifié".to_owned())
    );

    let verification = token_after(&emails, &pending, "/verify-email#token=");

    let cross = anonymous
        .post(
            harness,
            "/api/v1/auth/password/reset/confirm",
            json!({"token": verification.expose_secret(), "new_password": NEW_PASSWORD}),
        )
        .await;

    assert_eq!(cross.status, StatusCode::BAD_REQUEST);

    let mut fresh = Browser::new("fresh");

    assert_eq!(
        fresh.login(harness, &email, NEW_PASSWORD).await.status,
        StatusCode::OK
    );
}

async fn assert_reset_requests_are_limited(harness: &Harness) {
    let email = harness.active_account().await;
    let mut browser = Browser::new("test");

    browser.refresh_csrf(harness).await;

    for _ in 0..3 {
        let reply = browser
            .post(
                harness,
                "/api/v1/auth/password/reset/request",
                json!({"email": email.as_str()}),
            )
            .await;

        assert_eq!(reply.status, StatusCode::ACCEPTED);
    }

    let reply = browser
        .post(
            harness,
            "/api/v1/auth/password/reset/request",
            json!({"email": email.as_str()}),
        )
        .await;

    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);

    harness.drain().await;
}

async fn assert_outdated_hashes_are_upgraded(harness: &Harness) {
    let email = harness.active_account().await;

    let weaker = Argon2idHasher::new(&PasswordHashingConfig {
        iterations: 3,
        ..PasswordHashingConfig::owasp_minimum()
    })
    .unwrap();

    let old_hash = weaker
        .hash(&Password::new(PASSWORD.to_owned(), &email).unwrap())
        .await
        .unwrap();

    sqlx::query("UPDATE iam.users SET password_hash = $2 WHERE email_normalized = $1")
        .bind(email.as_str())
        .bind(&old_hash)
        .execute(&harness.migrator)
        .await
        .unwrap();

    let mut browser = Browser::new("test");

    assert_eq!(
        browser.login(harness, &email, PASSWORD).await.status,
        StatusCode::OK
    );

    let hash = sqlx::query_scalar::<_, String>(
        "SELECT password_hash FROM iam.users WHERE email_normalized = $1",
    )
    .bind(email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
}

fn denied(result: Result<PgQueryResult, sqlx::Error>) -> bool {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().as_deref() == Some("42501"),
        _ => false,
    }
}

async fn assert_least_privilege(harness: &Harness) {
    // The API can revoke sessions but never delete or re-key them.
    assert!(denied(
        sqlx::query("DELETE FROM iam.sessions WHERE id = $1")
            .bind(Uuid::now_v7())
            .execute(&harness.api)
            .await
    ));

    assert!(denied(
        sqlx::query("UPDATE iam.sessions SET user_id = $1 WHERE id = $1")
            .bind(Uuid::now_v7())
            .execute(&harness.api)
            .await
    ));

    assert!(denied(
        sqlx::query("UPDATE iam.sessions SET token_digest = token_digest WHERE id = $1")
            .bind(Uuid::now_v7())
            .execute(&harness.api)
            .await
    ));

    // The worker never reads sessions.
    // assert!(denied(
    //     sqlx::query("SELECT 1 FROM iam.sessions")
    //         .execute(&harness.worker)
    //         .await
    // ));

    // The worker never reads session content. Since LOT-04.4 it may
    // read the identifier and end dates to purge ended sessions.
    assert!(denied(
        sqlx::query("SELECT token_digest, user_id, user_agent FROM iam.sessions")
            .execute(&harness.worker)
            .await
    ));
}

#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn iam_session_contracts() {
    let harness = Harness::new().await;

    // Start from an empty outbox so draining only sees this suite.
    harness.drain().await;

    assert_login_creates_a_session(&harness).await;
    assert_login_failures_are_generic(&harness).await;
    assert_failed_logins_are_limited(&harness).await;
    assert_login_rotates_the_presented_session(&harness).await;
    assert_invalid_sessions_are_rejected(&harness).await;
    assert_session_management(&harness).await;
    assert_revoke_all_requires_the_password(&harness).await;
    assert_password_change(&harness).await;
    assert_password_reset(&harness).await;
    assert_reset_requests_are_limited(&harness).await;
    assert_outdated_hashes_are_upgraded(&harness).await;
    assert_least_privilege(&harness).await;

    harness.worker.close().await;
    harness.migrator.close().await;
    harness.api.close().await;
}
