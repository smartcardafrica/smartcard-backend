//! PostgreSQL contract tests of LOT-04.3a (staff accounts and TOTP).
//!
//! Staff accounts are created through the use case called by the
//! `smartcard-admin` CLI; everything else goes through the real router
//! with the administration origin, cookies and CSRF tokens.
//! Run by `scripts/test-database.sh` against a disposable database.

use std::{
    collections::BTreeMap,
    env,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Body,
    http::{
        HeaderMap, Method, Request, StatusCode,
        header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE},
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
    database::{self, DatabaseConfig},
    iam::{AccountError, NewStaff, RegisterUser, RequestMeta, totp::TotpSecret},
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
const WEB_ORIGIN: &str = "http://localhost:3000";
const ADMIN_ORIGIN: &str = "http://localhost:3001";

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

/// A staff account after enrollment.
struct Staff {
    email: EmailAddress,
    secret: TotpSecret,
    recovery_codes: Vec<String>,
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

    async fn drain(&self) -> Vec<OutgoingEmail> {
        while run_once(&self.worker, |event| self.dispatcher.dispatch(event))
            .await
            .unwrap()
            != RunOutcome::Idle
        {}

        std::mem::take(&mut *self.dispatcher.email_sender().sent.lock().unwrap())
    }

    /// Creates a staff account and returns its enrollment token.
    async fn create_staff(&self, roles: &[&str]) -> (EmailAddress, String) {
        let email = unique_email("staff");

        let link = self
            .context
            .iam()
            .unwrap()
            .create_staff(
                NewStaff {
                    email: email.clone(),
                    display_name: DisplayName::parse("Kossi Admin").unwrap(),
                    roles: roles.iter().map(|role| (*role).to_owned()).collect(),
                },
                &meta(),
            )
            .await
            .unwrap();

        assert!(link.url.starts_with("http://localhost:3001/enroll#token="));

        let token = link.url.split_once("#token=").unwrap().1.to_owned();

        (email, token)
    }

    /// Creates and enrolls a staff account.
    async fn enrolled_staff(&self, roles: &[&str]) -> Staff {
        let (email, token) = self.create_staff(roles).await;
        let mut page = Browser::admin();

        let start = page
            .post(
                self,
                "/api/v1/admin/auth/enrollment/start",
                json!({"token": token}),
            )
            .await;

        assert_eq!(start.status, StatusCode::OK);

        let secret = secret_from(&start.body);

        let confirm = page
            .post(
                self,
                "/api/v1/admin/auth/enrollment/confirm",
                json!({"token": token, "password": PASSWORD, "code": secret.code_at(now())}),
            )
            .await;

        assert_eq!(confirm.status, StatusCode::OK);

        let recovery_codes = confirm.body["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code.as_str().unwrap().to_owned())
            .collect();

        Staff {
            email,
            secret,
            recovery_codes,
        }
    }

    /// Allows the current TOTP step again (tests only).
    async fn forget_totp_steps(&self, email: &EmailAddress) {
        sqlx::query(
            "UPDATE iam.mfa_credentials SET last_used_step = NULL \
             WHERE user_id = (SELECT id FROM iam.users WHERE email_normalized = $1)",
        )
        .bind(email.as_str())
        .execute(&self.migrator)
        .await
        .unwrap();
    }

    async fn user_scalar(&self, sql: &str, email: &EmailAddress) -> String {
        sqlx::query_scalar::<_, String>(sql)
            .bind(email.as_str())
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
        request_id: "request-staff-test".to_owned(),
        user_agent: Some("smartcard-admin".to_owned()),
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

/// Decodes the RFC 4648 base32 secret of the enrollment response.
fn secret_from(body: &Value) -> TotpSecret {
    let encoded = body["secret"].as_str().unwrap();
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

// ---------------------------------------------------------------------
// Browser simulation (one zone per browser)
// ---------------------------------------------------------------------

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

struct Browser {
    origin: &'static str,
    csrf_uri: &'static str,
    cookies: BTreeMap<String, String>,
    csrf_token: Option<String>,
}

impl Browser {
    fn admin() -> Self {
        Self {
            origin: ADMIN_ORIGIN,
            csrf_uri: "/api/v1/admin/auth/csrf",
            cookies: BTreeMap::new(),
            csrf_token: None,
        }
    }

    fn customer() -> Self {
        Self {
            origin: WEB_ORIGIN,
            csrf_uri: "/api/v1/auth/csrf",
            ..Self::admin()
        }
    }

    fn session(&self) -> Option<&String> {
        self.cookies.get("__Host-sc_admin_session")
    }

    /// Password step then second factor; returns the final reply.
    async fn sign_in(&mut self, harness: &Harness, email: &EmailAddress, code: String) -> Reply {
        let challenge = self.password_step(harness, email, PASSWORD).await;

        assert_eq!(challenge.status, StatusCode::OK);

        self.verify(harness, &challenge, json!({"code": code}))
            .await
    }

    async fn password_step(
        &mut self,
        harness: &Harness,
        email: &EmailAddress,
        password: &str,
    ) -> Reply {
        self.post(
            harness,
            "/api/v1/admin/auth/login",
            json!({"email": email.as_str(), "password": password}),
        )
        .await
    }

    async fn verify(&mut self, harness: &Harness, challenge: &Reply, mut proof: Value) -> Reply {
        proof["challenge_id"] = challenge.body["challenge_id"].clone();

        self.post(harness, "/api/v1/admin/auth/mfa/verify", proof)
            .await
    }

    async fn post(&mut self, harness: &Harness, uri: &str, body: Value) -> Reply {
        if self.csrf_token.is_none() {
            let reply = self.send(harness, Method::GET, self.csrf_uri, None).await;

            self.csrf_token = Some(reply.body["csrf_token"].as_str().unwrap().to_owned());
        }

        let reply = self.send(harness, Method::POST, uri, Some(body)).await;

        if let Some(token) = reply.body["csrf_token"].as_str() {
            self.csrf_token = Some(token.to_owned());
        }

        reply
    }

    async fn get(&mut self, harness: &Harness, uri: &str) -> Reply {
        self.send(harness, Method::GET, uri, None).await
    }

    async fn send(
        &mut self,
        harness: &Harness,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut builder = Request::builder().method(method.clone()).uri(uri);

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
                .header(ORIGIN, self.origin)
                .header("x-csrf-token", self.csrf_token.clone().unwrap_or_default());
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

        let bytes = response.into_body().collect().await.unwrap().to_bytes();

        Reply {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

async fn assert_staff_creation(harness: &Harness) {
    let iam = harness.context.iam().unwrap();
    let (email, _) = harness.create_staff(&["SECURITY_ADMIN", "AUDITOR"]).await;

    let row = sqlx::query_as::<_, (String, String, Option<String>)>(
        "SELECT account_type, status, password_hash FROM iam.users WHERE email_normalized = $1",
    )
    .bind(email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    // No default password: the account is unusable before enrollment.
    assert_eq!(
        row,
        ("STAFF".to_owned(), "PENDING_VERIFICATION".to_owned(), None)
    );

    let roles = sqlx::query_as::<_, (String, Option<Uuid>, Option<String>)>(
        "SELECT role_key, assigned_by, reason FROM iam.user_roles \
         WHERE user_id = (SELECT id FROM iam.users WHERE email_normalized = $1) \
         ORDER BY role_key",
    )
    .bind(email.as_str())
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(roles.len(), 2);
    assert_eq!(roles[0].0, "AUDITOR");
    assert!(
        roles
            .iter()
            .all(|(_, by, reason)| by.is_none() && reason.is_some())
    );

    let new_staff = |email: &EmailAddress, roles: &[&str]| NewStaff {
        email: email.clone(),
        display_name: DisplayName::parse("Someone").unwrap(),
        roles: roles.iter().map(|role| (*role).to_owned()).collect(),
    };

    assert!(matches!(
        iam.create_staff(new_staff(&email, &["AUDITOR"]), &meta())
            .await,
        Err(AccountError::EmailAlreadyUsed)
    ));

    for roles in [&[][..], &["CUSTOMER"], &["SYSTEM_WORKER"], &["NOT_A_ROLE"]] {
        assert!(matches!(
            iam.create_staff(new_staff(&unique_email("bad-role"), roles), &meta())
                .await,
            Err(AccountError::InvalidRoles)
        ));
    }

    // A customer address can never become a staff account.
    let customer = unique_email("customer");

    iam.register(
        RegisterUser {
            email: customer.clone(),
            password: Password::new(PASSWORD.to_owned(), &customer).unwrap(),
            display_name: DisplayName::parse("Client").unwrap(),
        },
        "request-staff-test",
    )
    .await
    .unwrap();

    assert!(matches!(
        iam.create_staff(new_staff(&customer, &["AUDITOR"]), &meta())
            .await,
        Err(AccountError::EmailAlreadyUsed)
    ));

    harness.drain().await;
}

async fn assert_enrollment(harness: &Harness) {
    let (email, token) = harness.create_staff(&["SUPPORT"]).await;
    let mut page = Browser::admin();

    let first = page
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/start",
            json!({"token": token}),
        )
        .await;

    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body["digits"], 6);
    assert_eq!(first.body["period_seconds"], 30);
    assert!(
        first.body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/SmartCard:")
    );

    // Starting again replaces the pending secret.
    let second = page
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/start",
            json!({"token": token}),
        )
        .await;

    assert_ne!(first.body["secret"], second.body["secret"]);

    let stale = secret_from(&first.body);
    let secret = secret_from(&second.body);

    let confirm =
        |password: &str, code: String| json!({"token": token, "password": password, "code": code});

    let wrong = page
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/confirm",
            confirm(PASSWORD, stale.code_at(now())),
        )
        .await;

    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body["code"], "INVALID_MFA_CODE");

    let weak = page
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/confirm",
            confirm("passwordpassword", secret.code_at(now())),
        )
        .await;

    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);

    let done = page
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/confirm",
            confirm(PASSWORD, secret.code_at(now())),
        )
        .await;

    assert_eq!(done.status, StatusCode::OK);

    let codes = done.body["recovery_codes"].as_array().unwrap();

    assert_eq!(codes.len(), 10);
    assert!(page.session().is_none(), "Enrollment never opens a session");

    let replay = page
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/confirm",
            confirm(PASSWORD, secret.code_at(now() + 30)),
        )
        .await;

    assert_eq!(replay.status, StatusCode::BAD_REQUEST);

    assert_eq!(
        harness
            .user_scalar(
                "SELECT status FROM iam.users WHERE email_normalized = $1",
                &email,
            )
            .await,
        "ACTIVE"
    );

    let statuses = sqlx::query_scalar::<_, String>(
        "SELECT status FROM iam.mfa_credentials \
         WHERE user_id = (SELECT id FROM iam.users WHERE email_normalized = $1) \
         ORDER BY created_at",
    )
    .bind(email.as_str())
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(statuses, ["REVOKED", "ACTIVE"]);

    // The secret is stored encrypted, never in clear text.
    let ciphertext = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT secret_ciphertext FROM iam.mfa_credentials WHERE status = 'ACTIVE' \
         AND user_id = (SELECT id FROM iam.users WHERE email_normalized = $1)",
    )
    .bind(email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert!(
        !ciphertext
            .windows(secret.as_bytes().len())
            .any(|window| window == secret.as_bytes())
    );
}

async fn assert_staff_sign_in(harness: &Harness) {
    let staff = harness.enrolled_staff(&["SECURITY_ADMIN"]).await;
    let mut admin = Browser::admin();

    let wrong = admin
        .password_step(harness, &staff.email, "not the right password at all")
        .await;

    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body["code"], "INVALID_CREDENTIALS");

    let challenge = admin.password_step(harness, &staff.email, PASSWORD).await;

    assert_eq!(challenge.status, StatusCode::OK);
    assert_eq!(challenge.body["status"], "MFA_REQUIRED");
    assert_eq!(challenge.body["methods"], json!(["TOTP", "RECOVERY_CODE"]));
    assert!(
        admin.session().is_none(),
        "No session before the second factor"
    );

    let bad = admin
        .verify(harness, &challenge, json!({"code": "000000"}))
        .await;

    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.body["code"], "INVALID_MFA_CODE");

    // The enrollment used the current step: the next one is accepted.
    let code = staff.secret.code_at(now() + 30);
    let signed_in = admin
        .verify(harness, &challenge, json!({"code": code}))
        .await;

    assert_eq!(signed_in.status, StatusCode::OK);
    assert_eq!(signed_in.body["status"], "AUTHENTICATED");

    let cookie = signed_in.headers[SET_COOKIE].to_str().unwrap();

    assert!(cookie.starts_with("__Host-sc_admin_session="));
    assert!(cookie.contains("Max-Age=28800"));

    let me = admin.get(harness, "/api/v1/admin/me").await;

    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["roles"], json!(["SECURITY_ADMIN"]));

    let window = sqlx::query_as::<_, (String, String, f64)>(
        "SELECT audience, auth_level, \
         EXTRACT(EPOCH FROM idle_expires_at - created_at)::float8 \
         FROM iam.sessions WHERE user_id = \
         (SELECT id FROM iam.users WHERE email_normalized = $1)",
    )
    .bind(staff.email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(window.0, "STAFF_WEB");
    assert_eq!(window.1, "MFA");
    assert!((window.2 - 900.0).abs() < 1.0);

    // The consumed challenge cannot be reused.
    let reused = admin
        .verify(
            harness,
            &challenge,
            json!({"code": staff.secret.code_at(now())}),
        )
        .await;

    assert_eq!(reused.status, StatusCode::BAD_REQUEST);

    // The same TOTP code is never accepted twice.
    let mut other = Browser::admin();
    let replay = other.sign_in(harness, &staff.email, code).await;

    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);

    // Recovery codes work once each.
    let challenge = other.password_step(harness, &staff.email, PASSWORD).await;
    let recovered = other
        .verify(
            harness,
            &challenge,
            json!({"recovery_code": staff.recovery_codes[0].to_uppercase()}),
        )
        .await;

    assert_eq!(recovered.status, StatusCode::OK);

    let mut third = Browser::admin();
    let challenge = third.password_step(harness, &staff.email, PASSWORD).await;
    let reused = third
        .verify(
            harness,
            &challenge,
            json!({"recovery_code": staff.recovery_codes[0]}),
        )
        .await;

    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);

    // Zones are separate: the staff cookie means nothing to customer routes.
    let customer_view = admin.get(harness, "/api/v1/me").await;

    assert_eq!(customer_view.status, StatusCode::UNAUTHORIZED);
    assert_eq!(customer_view.body["code"], "AUTH_REQUIRED");

    let logout = admin
        .post(harness, "/api/v1/admin/auth/logout", json!({}))
        .await;

    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert_eq!(
        admin.get(harness, "/api/v1/admin/me").await.status,
        StatusCode::UNAUTHORIZED
    );
}

async fn assert_customer_flows_ignore_staff(harness: &Harness) {
    let staff = harness.enrolled_staff(&["SUPPORT"]).await;
    let mut customer = Browser::customer();

    let login = customer
        .post(
            harness,
            "/api/v1/auth/login",
            json!({"email": staff.email.as_str(), "password": PASSWORD}),
        )
        .await;

    assert_eq!(login.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login.body["code"], "INVALID_CREDENTIALS");

    for (uri, body) in [
        (
            "/api/v1/auth/register",
            json!({"email": staff.email.as_str(), "password": "another long passphrase", "display_name": "Intruder"}),
        ),
        (
            "/api/v1/auth/password/reset/request",
            json!({"email": staff.email.as_str()}),
        ),
        (
            "/api/v1/auth/email/resend",
            json!({"email": staff.email.as_str()}),
        ),
    ] {
        let reply = customer.post(harness, uri, body).await;

        assert_eq!(reply.status, StatusCode::ACCEPTED, "{uri}");
    }

    let emails = harness.drain().await;

    assert!(emails.iter().all(|email| email.to != staff.email.as_str()));

    assert_eq!(
        harness
            .user_scalar(
                "SELECT display_name FROM iam.users WHERE email_normalized = $1",
                &staff.email,
            )
            .await,
        "Kossi Admin"
    );
}

async fn assert_reauthentication(harness: &Harness) {
    let staff = harness.enrolled_staff(&["PLATFORM_ADMIN"]).await;
    let mut admin = Browser::admin();

    let signed_in = admin
        .sign_in(harness, &staff.email, staff.secret.code_at(now() + 30))
        .await;

    assert_eq!(signed_in.status, StatusCode::OK);

    // Fresh sign-in: rotation allowed, previous codes revoked.
    let rotated = admin
        .post(
            harness,
            "/api/v1/admin/me/mfa/recovery-codes/rotate",
            json!({}),
        )
        .await;

    assert_eq!(rotated.status, StatusCode::OK);

    let new_codes = rotated.body["recovery_codes"].as_array().unwrap().clone();

    assert_eq!(new_codes.len(), 10);

    let mut other = Browser::admin();
    let challenge = other.password_step(harness, &staff.email, PASSWORD).await;
    let old = other
        .verify(
            harness,
            &challenge,
            json!({"recovery_code": staff.recovery_codes[1]}),
        )
        .await;

    assert_eq!(old.status, StatusCode::UNAUTHORIZED);

    // Ten minutes later, a sensitive action needs a fresh factor.
    sqlx::query(
        "UPDATE iam.sessions SET \
         created_at = created_at - INTERVAL '10 minutes', \
         auth_time = auth_time - INTERVAL '10 minutes' \
         WHERE token_digest = sha256(convert_to($1, 'UTF8'))",
    )
    .bind(admin.session().unwrap())
    .execute(&harness.migrator)
    .await
    .unwrap();

    let stale = admin
        .post(
            harness,
            "/api/v1/admin/me/mfa/recovery-codes/rotate",
            json!({}),
        )
        .await;

    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.body["code"], "REAUTH_REQUIRED");

    let wrong = admin
        .post(
            harness,
            "/api/v1/admin/auth/reauthenticate",
            json!({"code": "000000"}),
        )
        .await;

    assert_eq!(wrong.status, StatusCode::FORBIDDEN);

    harness.forget_totp_steps(&staff.email).await;

    let reauthenticated = admin
        .post(
            harness,
            "/api/v1/admin/auth/reauthenticate",
            json!({"code": staff.secret.code_at(now())}),
        )
        .await;

    assert_eq!(reauthenticated.status, StatusCode::NO_CONTENT);

    let fresh = admin
        .post(
            harness,
            "/api/v1/admin/me/mfa/recovery-codes/rotate",
            json!({}),
        )
        .await;

    assert_eq!(fresh.status, StatusCode::OK);
}

async fn assert_mfa_failures_are_limited(harness: &Harness) {
    let staff = harness.enrolled_staff(&["FINANCE"]).await;
    let mut admin = Browser::admin();
    let challenge = admin.password_step(harness, &staff.email, PASSWORD).await;

    for _ in 0..5 {
        let reply = admin
            .verify(harness, &challenge, json!({"code": "000000"}))
            .await;

        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }

    let blocked = admin
        .verify(
            harness,
            &challenge,
            json!({"code": staff.secret.code_at(now() + 30)}),
        )
        .await;

    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers.contains_key("retry-after"));

    let failures = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM operations.audit_events WHERE action = 'iam.mfa.failed' \
         AND actor_id = (SELECT id FROM iam.users WHERE email_normalized = $1)",
    )
    .bind(staff.email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(failures, 5);
}

async fn assert_reissued_enrollment(harness: &Harness) {
    let staff = harness.enrolled_staff(&["SALES"]).await;
    let mut admin = Browser::admin();

    let signed_in = admin
        .sign_in(harness, &staff.email, staff.secret.code_at(now() + 30))
        .await;

    assert_eq!(signed_in.status, StatusCode::OK);

    let link = harness
        .context
        .iam()
        .unwrap()
        .reissue_staff_enrollment(&staff.email, &meta())
        .await
        .unwrap();

    // Sessions, factor and password are gone.
    assert_eq!(
        admin.get(harness, "/api/v1/admin/me").await.status,
        StatusCode::UNAUTHORIZED
    );

    let mut fresh = Browser::admin();

    assert_eq!(
        fresh
            .password_step(harness, &staff.email, PASSWORD)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    let active = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM iam.mfa_credentials WHERE status <> 'REVOKED' \
         AND user_id = (SELECT id FROM iam.users WHERE email_normalized = $1)",
    )
    .bind(staff.email.as_str())
    .fetch_one(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(active, 0);

    let token = link.url.split_once("#token=").unwrap().1;

    let start = fresh
        .post(
            harness,
            "/api/v1/admin/auth/enrollment/start",
            json!({"token": token}),
        )
        .await;

    assert_eq!(start.status, StatusCode::OK);

    assert!(matches!(
        harness
            .context
            .iam()
            .unwrap()
            .reissue_staff_enrollment(&unique_email("nobody"), &meta())
            .await,
        Err(AccountError::NotFound)
    ));
}

fn denied(result: Result<PgQueryResult, sqlx::Error>) -> bool {
    match result {
        Err(sqlx::Error::Database(error)) => error.code().as_deref() == Some("42501"),
        _ => false,
    }
}

async fn assert_least_privilege(harness: &Harness) {
    let id = Uuid::now_v7();

    for sql in [
        "UPDATE iam.mfa_credentials SET secret_ciphertext = secret_ciphertext WHERE id = $1",
        "UPDATE iam.mfa_credentials SET user_id = $1 WHERE id = $1",
        "DELETE FROM iam.mfa_credentials WHERE id = $1",
        "UPDATE iam.mfa_recovery_codes SET code_digest = code_digest WHERE id = $1",
        "DELETE FROM iam.mfa_recovery_codes WHERE id = $1",
        "UPDATE iam.users SET account_type = 'STAFF' WHERE id = $1",
        // Role rows are deleted (LOT-04.3b), never rewritten.
        "UPDATE iam.user_roles SET assigned_by = NULL WHERE user_id = $1",
    ] {
        assert!(
            denied(sqlx::query(sql).bind(id).execute(&harness.api).await),
            "{sql}"
        );
    }

    for sql in [
        "SELECT 1 FROM iam.mfa_credentials",
        "SELECT 1 FROM iam.mfa_recovery_codes",
    ] {
        assert!(
            denied(sqlx::query(sql).execute(&harness.worker).await),
            "{sql}"
        );
    }
}

#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn iam_staff_contracts() {
    let harness = Harness::new().await;

    harness.drain().await;

    assert_staff_creation(&harness).await;
    assert_enrollment(&harness).await;
    assert_staff_sign_in(&harness).await;
    assert_customer_flows_ignore_staff(&harness).await;
    assert_reauthentication(&harness).await;
    assert_mfa_failures_are_limited(&harness).await;
    assert_reissued_enrollment(&harness).await;
    assert_least_privilege(&harness).await;

    harness.worker.close().await;
    harness.migrator.close().await;
    harness.api.close().await;
}
