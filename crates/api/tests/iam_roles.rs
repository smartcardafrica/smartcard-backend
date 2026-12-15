//! PostgreSQL contract tests of LOT-04.3b (authorization and roles).
//!
//! Staff accounts are created with the bootstrap use case and enrolled
//! through the real routes; every role operation goes through the real
//! router with the administration origin, cookies and CSRF tokens.
//! Run by `scripts/test-database.sh` against a disposable database.

use std::{
    collections::BTreeMap,
    env,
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
use smartcard_domain::iam::{DisplayName, EmailAddress, Password, Permission, SECURITY_ADMIN_ROLE};
use smartcard_infrastructure::{
    database::{self, DatabaseConfig},
    iam::{NewStaff, RegisterUser, RequestMeta, totp::TotpSecret},
};
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions, PgQueryResult},
};

const PASSWORD: &str = "correct horse battery staple";
const ADMIN_ORIGIN: &str = "http://localhost:3001";
const REASON: &str = "Réorganisation de l'équipe opérations";

/// Staff roles of the seed catalog (CUSTOMER and SYSTEM_WORKER excluded).
const STAFF_ROLES: [&str; 8] = [
    "AUDITOR",
    "FINANCE",
    "INVENTORY_MANAGER",
    "PLATFORM_ADMIN",
    "PRODUCTION_OPERATOR",
    "SALES",
    "SECURITY_ADMIN",
    "SUPPORT",
];

// ---------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------

struct Harness {
    api: PgPool,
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
        let migrator = test_pool("TEST_MIGRATION_DATABASE_URL", "smartcard_migrator").await;

        let context = AppContext::with_database(Config::for_testing(), api.clone()).unwrap();

        context.set_ready(true);

        Self {
            api,
            migrator,
            context,
        }
    }

    /// Creates a staff account (bootstrap CLI use case), not enrolled.
    async fn create_staff(&self, roles: &[&str]) -> (Uuid, String) {
        let link = self
            .context
            .iam()
            .unwrap()
            .create_staff(
                NewStaff {
                    email: unique_email("staff"),
                    display_name: DisplayName::parse("Ama Staff").unwrap(),
                    roles: roles.iter().map(|role| (*role).to_owned()).collect(),
                },
                &meta(),
            )
            .await
            .unwrap();

        let token = link.url.split_once("#token=").unwrap().1.to_owned();

        (link.user_id.as_uuid(), token)
    }

    /// Creates and enrolls a staff account.
    async fn enrolled(&self, roles: &[&str]) -> Staff {
        let (id, token) = self.create_staff(roles).await;
        let mut page = Browser::new();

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

        let email =
            sqlx::query_scalar::<_, String>("SELECT email_normalized FROM iam.users WHERE id = $1")
                .bind(id)
                .fetch_one(&self.migrator)
                .await
                .unwrap();

        Staff {
            id,
            email: EmailAddress::parse(&email).unwrap(),
            secret,
        }
    }

    /// Enrolls a staff account and signs it in (fresh second factor).
    async fn signed_in(&self, roles: &[&str]) -> (Staff, Browser) {
        let staff = self.enrolled(roles).await;
        let browser = self.sign_in(&staff).await;

        (staff, browser)
    }

    /// Opens a new staff session (each call uses a new TOTP step).
    async fn sign_in(&self, staff: &Staff) -> Browser {
        self.forget_totp_steps(staff.id).await;

        let mut browser = Browser::new();

        let challenge = browser
            .post(
                self,
                "/api/v1/admin/auth/login",
                json!({"email": staff.email.as_str(), "password": PASSWORD}),
            )
            .await;

        assert_eq!(challenge.status, StatusCode::OK);

        let signed_in = browser
            .post(
                self,
                "/api/v1/admin/auth/mfa/verify",
                json!({
                    "challenge_id": challenge.body["challenge_id"],
                    "code": staff.secret.code_at(now()),
                }),
            )
            .await;

        assert_eq!(signed_in.status, StatusCode::OK);

        browser
    }

    /// Allows the current TOTP step again (tests only).
    async fn forget_totp_steps(&self, user_id: Uuid) {
        sqlx::query("UPDATE iam.mfa_credentials SET last_used_step = NULL WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.migrator)
            .await
            .unwrap();
    }

    /// Moves the session 10 minutes back: its second factor is stale.
    async fn age_session(&self, browser: &Browser) {
        sqlx::query(
            "UPDATE iam.sessions SET \
             created_at = created_at - INTERVAL '10 minutes', \
             auth_time = auth_time - INTERVAL '10 minutes' \
             WHERE token_digest = sha256(convert_to($1, 'UTF8'))",
        )
        .bind(browser.session().unwrap())
        .execute(&self.migrator)
        .await
        .unwrap();
    }

    async fn customer_id(&self) -> Uuid {
        let email = unique_email("customer");

        self.context
            .iam()
            .unwrap()
            .register(
                RegisterUser {
                    email: email.clone(),
                    password: Password::new(PASSWORD.to_owned(), &email).unwrap(),
                    display_name: DisplayName::parse("Client").unwrap(),
                },
                "request-roles-test",
            )
            .await
            .unwrap();

        sqlx::query_scalar::<_, Uuid>("SELECT id FROM iam.users WHERE email_normalized = $1")
            .bind(email.as_str())
            .fetch_one(&self.migrator)
            .await
            .unwrap()
    }

    /// Audit events of an action on a target, as (outcome, reason, changes).
    async fn audit(
        &self,
        action: &str,
        target: Uuid,
    ) -> Vec<(String, Option<String>, Option<Value>)> {
        sqlx::query_as::<_, (String, Option<String>, Option<Value>)>(
            "SELECT outcome, reason, changes_redacted FROM operations.audit_events \
             WHERE action = $1 AND resource_id = $2 ORDER BY occurred_at, id",
        )
        .bind(action)
        .bind(target)
        .fetch_all(&self.migrator)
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
        request_id: "request-roles-test".to_owned(),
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

fn new_key() -> String {
    Uuid::now_v7().to_string()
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
// Browser of the administration application
// ---------------------------------------------------------------------

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

struct Browser {
    cookies: BTreeMap<String, String>,
    csrf_token: Option<String>,
}

impl Browser {
    fn new() -> Self {
        Self {
            cookies: BTreeMap::new(),
            csrf_token: None,
        }
    }

    fn session(&self) -> Option<&String> {
        self.cookies.get("__Host-sc_admin_session")
    }

    async fn post(&mut self, harness: &Harness, uri: &str, body: Value) -> Reply {
        self.unsafe_request(harness, uri, body, None).await
    }

    /// POST with an `Idempotency-Key` header.
    async fn command(&mut self, harness: &Harness, uri: &str, body: Value, key: &str) -> Reply {
        self.unsafe_request(harness, uri, body, Some(key)).await
    }

    async fn get(&mut self, harness: &Harness, uri: &str) -> Reply {
        self.send(harness, Method::GET, uri, None, None).await
    }

    async fn unsafe_request(
        &mut self,
        harness: &Harness,
        uri: &str,
        body: Value,
        key: Option<&str>,
    ) -> Reply {
        if self.csrf_token.is_none() {
            let reply = self
                .send(harness, Method::GET, "/api/v1/admin/auth/csrf", None, None)
                .await;

            self.csrf_token = Some(reply.body["csrf_token"].as_str().unwrap().to_owned());
        }

        let reply = self.send(harness, Method::POST, uri, Some(body), key).await;

        if let Some(token) = reply.body["csrf_token"].as_str() {
            self.csrf_token = Some(token.to_owned());
        }

        reply
    }

    async fn send(
        &mut self,
        harness: &Harness,
        method: Method,
        uri: &str,
        body: Option<Value>,
        key: Option<&str>,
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
                .header(ORIGIN, ADMIN_ORIGIN)
                .header("x-csrf-token", self.csrf_token.clone().unwrap_or_default());
        }

        if let Some(key) = key {
            builder = builder.header("idempotency-key", key);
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

fn role_keys(reply: &Reply) -> Vec<String> {
    reply.body["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["role_key"].as_str().unwrap().to_owned())
        .collect()
}

fn assign_uri(target: Uuid) -> String {
    format!("/api/v1/admin/users/{target}/roles")
}

fn revoke_uri(target: Uuid, role: &str) -> String {
    format!("/api/v1/admin/users/{target}/roles/{role}/revoke")
}

fn sessions_uri(target: Uuid) -> String {
    format!("/api/v1/admin/users/{target}/sessions/revoke-all")
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

async fn assert_catalog_matches_code(harness: &Harness) {
    for permission in Permission::CHECKED {
        let granted_to = sqlx::query_scalar::<_, String>(
            "SELECT role_key FROM iam.role_permissions WHERE permission_key = $1",
        )
        .bind(permission.as_str())
        .fetch_all(&harness.migrator)
        .await
        .unwrap();

        // Every permission checked by the code is granted to a role;
        // role and staff session management stay with SECURITY_ADMIN.
        assert!(!granted_to.is_empty(), "{}", permission.as_str());

        if permission.as_str().starts_with("iam.") {
            assert!(
                granted_to.iter().any(|role| role == SECURITY_ADMIN_ROLE),
                "{}",
                permission.as_str()
            );
        }
    }
}

async fn assert_catalog_and_staff_list(harness: &Harness) {
    let (admin, mut browser) = harness.signed_in(&["SECURITY_ADMIN"]).await;
    let (support, mut support_browser) = harness.signed_in(&["SUPPORT"]).await;
    let (pending, _) = harness.create_staff(&["SALES"]).await;
    let customer = harness.customer_id().await;

    let catalog = browser.get(harness, "/api/v1/admin/roles").await;

    assert_eq!(catalog.status, StatusCode::OK);

    let keys: Vec<&str> = catalog.body["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["key"].as_str().unwrap())
        .collect();

    assert_eq!(keys, STAFF_ROLES);

    let security = &catalog.body["roles"][6];

    assert!(
        security["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("iam.roles.assign"))
    );

    // No permission, no catalog: refusal audited with the permission only.
    let refused = support_browser.get(harness, "/api/v1/admin/roles").await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], "FORBIDDEN");

    let denials = sqlx::query_scalar::<_, Value>(
        "SELECT changes_redacted FROM operations.audit_events \
         WHERE action = 'iam.authorization.denied' AND actor_id = $1",
    )
    .bind(support.id)
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(denials, [json!({"permission": "iam.roles.assign"})]);

    // Pages of 2 until the end: every staff account, never a customer.
    let mut seen = Vec::new();
    let mut uri = "/api/v1/admin/staff?limit=2".to_owned();

    loop {
        let page = browser.get(harness, &uri).await;

        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body["staff"].as_array().unwrap().len() <= 2);

        seen.extend(page.body["staff"].as_array().unwrap().iter().cloned());

        match page.body["next_cursor"].as_str() {
            Some(cursor) => uri = format!("/api/v1/admin/staff?limit=2&cursor={cursor}"),
            None => break,
        }
    }

    let find = |id: Uuid| {
        seen.iter()
            .find(|member| member["id"] == json!(id))
            .cloned()
    };

    assert_eq!(find(admin.id).unwrap()["roles"], json!(["SECURITY_ADMIN"]));
    assert_eq!(find(admin.id).unwrap()["mfa_enabled"], true);

    let pending_member = find(pending).unwrap();

    assert_eq!(pending_member["status"], "PENDING_VERIFICATION");
    assert_eq!(pending_member["mfa_enabled"], false);
    assert!(find(customer).is_none());

    let ids: Vec<&str> = seen
        .iter()
        .map(|member| member["id"].as_str().unwrap())
        .collect();
    let mut sorted = ids.clone();

    sorted.sort_unstable();
    assert_eq!(ids, sorted, "Creation order (UUIDv7)");

    for (uri, status, code) in [
        (
            "/api/v1/admin/staff?cursor=nope",
            StatusCode::BAD_REQUEST,
            "INVALID_CURSOR",
        ),
        (
            "/api/v1/admin/staff?limit=0",
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
        (
            "/api/v1/admin/staff?limit=101",
            StatusCode::UNPROCESSABLE_ENTITY,
            "VALIDATION_FAILED",
        ),
    ] {
        let reply = browser.get(harness, uri).await;

        assert_eq!(reply.status, status, "{uri}");
        assert_eq!(reply.body["code"], code, "{uri}");
    }

    let roles = browser.get(harness, &assign_uri(support.id)).await;

    assert_eq!(roles.status, StatusCode::OK);
    assert_eq!(role_keys(&roles), ["SUPPORT"]);
    assert_eq!(roles.body["roles"][0]["assigned_by"], Value::Null);

    for unknown in [customer, Uuid::now_v7()] {
        let reply = browser.get(harness, &assign_uri(unknown)).await;

        assert_eq!(reply.status, StatusCode::NOT_FOUND);
    }
}

async fn assert_role_assignment(harness: &Harness) {
    let (admin, mut browser) = harness.signed_in(&["SECURITY_ADMIN"]).await;
    let (target, mut target_browser) = harness.signed_in(&["SUPPORT"]).await;
    let customer = harness.customer_id().await;
    let uri = assign_uri(target.id);
    let body = json!({"role_key": "FINANCE", "reason": format!("  {REASON}  ")});

    let missing_key = browser.post(harness, &uri, body.clone()).await;

    assert_eq!(missing_key.status, StatusCode::BAD_REQUEST);
    assert_eq!(missing_key.body["code"], "INVALID_REQUEST");

    let key = new_key();
    let assigned = browser.command(harness, &uri, body.clone(), &key).await;

    assert_eq!(assigned.status, StatusCode::OK);
    assert_eq!(role_keys(&assigned), ["FINANCE", "SUPPORT"]);
    assert!(!assigned.headers.contains_key("idempotent-replayed"));

    let finance = &assigned.body["roles"][0];

    assert_eq!(finance["assigned_by"], json!(admin.id));
    assert_eq!(finance["reason"], REASON);
    assert_eq!(finance["label"], "Finance");

    // A retry returns the first response without assigning twice.
    let replay = browser.command(harness, &uri, body.clone(), &key).await;

    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(replay.headers["idempotent-replayed"], "true");
    assert_eq!(replay.body, assigned.body);

    let events = harness.audit("iam.role.assigned", target.id).await;

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, "SUCCESS");
    assert_eq!(events[0].1.as_deref(), Some(REASON));
    assert_eq!(events[0].2, Some(json!({"role_key": "FINANCE"})));

    let reused = browser
        .command(
            harness,
            &uri,
            json!({"role_key": "FINANCE", "reason": "Un autre motif différent"}),
            &key,
        )
        .await;

    assert_eq!(reused.status, StatusCode::CONFLICT);
    assert_eq!(reused.body["code"], "IDEMPOTENCY_CONFLICT");

    let again = browser.command(harness, &uri, body, &new_key()).await;

    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "INVALID_STATE");

    for role in ["CUSTOMER", "SYSTEM_WORKER", "NOT_A_ROLE", "finance"] {
        let reply = browser
            .command(
                harness,
                &uri,
                json!({"role_key": role, "reason": REASON}),
                &new_key(),
            )
            .await;

        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{role}");
    }

    let short = browser
        .command(
            harness,
            &uri,
            json!({"role_key": "SALES", "reason": "parce que"}),
            &new_key(),
        )
        .await;

    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);

    for unknown in [customer, Uuid::now_v7()] {
        let reply = browser
            .command(
                harness,
                &assign_uri(unknown),
                json!({"role_key": "SALES", "reason": REASON}),
                &new_key(),
            )
            .await;

        assert_eq!(reply.status, StatusCode::NOT_FOUND);
    }

    // No self-elevation, even for a security administrator.
    let own = browser
        .command(
            harness,
            &assign_uri(admin.id),
            json!({"role_key": "FINANCE", "reason": REASON}),
            &new_key(),
        )
        .await;

    assert_eq!(own.status, StatusCode::FORBIDDEN);
    assert_eq!(own.body["code"], "SELF_ACTION_FORBIDDEN");
    assert_eq!(
        harness.audit("iam.role.assigned", admin.id).await,
        [(
            "DENIED".to_owned(),
            None,
            Some(json!({"role_key": "FINANCE", "rule": "self_action"}))
        )]
    );

    // A staff member without the permission cannot assign roles.
    let refused = target_browser
        .command(
            harness,
            &assign_uri(admin.id),
            json!({"role_key": "SALES", "reason": REASON}),
            &new_key(),
        )
        .await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], "FORBIDDEN");

    // The new permission applies at once to the existing session.
    assert_eq!(
        target_browser
            .get(harness, "/api/v1/admin/roles")
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let promoted = browser
        .command(
            harness,
            &uri,
            json!({"role_key": "SECURITY_ADMIN", "reason": REASON}),
            &new_key(),
        )
        .await;

    assert_eq!(promoted.status, StatusCode::OK);
    assert_eq!(
        target_browser
            .get(harness, "/api/v1/admin/roles")
            .await
            .status,
        StatusCode::OK
    );

    // A stale second factor must be proven again.
    harness.age_session(&browser).await;

    let stale = browser
        .command(
            harness,
            &uri,
            json!({"role_key": "SALES", "reason": REASON}),
            &new_key(),
        )
        .await;

    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.body["code"], "REAUTH_REQUIRED");

    harness.forget_totp_steps(admin.id).await;

    let reauthenticated = browser
        .post(
            harness,
            "/api/v1/admin/auth/reauthenticate",
            json!({"code": admin.secret.code_at(now())}),
        )
        .await;

    assert_eq!(reauthenticated.status, StatusCode::NO_CONTENT);

    let fresh = browser
        .command(
            harness,
            &uri,
            json!({"role_key": "SALES", "reason": REASON}),
            &new_key(),
        )
        .await;

    assert_eq!(fresh.status, StatusCode::OK);
    assert_eq!(
        role_keys(&fresh),
        ["FINANCE", "SALES", "SECURITY_ADMIN", "SUPPORT"]
    );
}

async fn assert_role_revocation(harness: &Harness) {
    let (admin, mut browser) = harness.signed_in(&["SECURITY_ADMIN"]).await;
    let (target, mut target_browser) = harness.signed_in(&["SECURITY_ADMIN", "SUPPORT"]).await;
    let body = json!({"reason": REASON});

    assert_eq!(
        target_browser
            .get(harness, "/api/v1/admin/roles")
            .await
            .status,
        StatusCode::OK
    );

    let key = new_key();
    let revoked = browser
        .command(
            harness,
            &revoke_uri(target.id, "SECURITY_ADMIN"),
            body.clone(),
            &key,
        )
        .await;

    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(role_keys(&revoked), ["SUPPORT"]);

    // The removal applies at once to the existing session.
    assert_eq!(
        target_browser
            .get(harness, "/api/v1/admin/roles")
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let replay = browser
        .command(
            harness,
            &revoke_uri(target.id, "SECURITY_ADMIN"),
            body.clone(),
            &key,
        )
        .await;

    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(replay.headers["idempotent-replayed"], "true");

    let again = browser
        .command(
            harness,
            &revoke_uri(target.id, "SECURITY_ADMIN"),
            body.clone(),
            &new_key(),
        )
        .await;

    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "INVALID_STATE");

    let events = harness.audit("iam.role.revoked", target.id).await;

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2, Some(json!({"role_key": "SECURITY_ADMIN"})));

    let own = browser
        .command(
            harness,
            &revoke_uri(admin.id, "SECURITY_ADMIN"),
            body.clone(),
            &new_key(),
        )
        .await;

    assert_eq!(own.status, StatusCode::FORBIDDEN);
    assert_eq!(own.body["code"], "SELF_ACTION_FORBIDDEN");

    let malformed = browser
        .command(harness, &revoke_uri(target.id, "support"), body, &new_key())
        .await;

    assert_eq!(malformed.status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// Suspends every active SECURITY_ADMIN except `keep`; returns them.
async fn isolate_security_admins(harness: &Harness, keep: &[Uuid]) -> Vec<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "UPDATE iam.users SET status = 'SUSPENDED' \
         WHERE status = 'ACTIVE' AND NOT (id = ANY($1)) AND id IN \
         (SELECT user_id FROM iam.user_roles WHERE role_key = 'SECURITY_ADMIN') \
         RETURNING id",
    )
    .bind(keep)
    .fetch_all(&harness.migrator)
    .await
    .unwrap()
}

async fn restore_security_admins(harness: &Harness, suspended: &[Uuid]) {
    sqlx::query("UPDATE iam.users SET status = 'ACTIVE' WHERE id = ANY($1)")
        .bind(suspended)
        .execute(&harness.migrator)
        .await
        .unwrap();
}

async fn active_security_admins(harness: &Harness) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM iam.user_roles assignment \
         JOIN iam.users account ON account.id = assignment.user_id \
         WHERE assignment.role_key = 'SECURITY_ADMIN' AND account.status = 'ACTIVE'",
    )
    .fetch_one(&harness.migrator)
    .await
    .unwrap()
}

/// Rounds of the concurrent removal race (each round can expose it).
const RACE_ROUNDS: usize = 3;

async fn assert_last_security_admin_is_protected(harness: &Harness) {
    let (auditor, mut auditor_browser) = harness.signed_in(&["AUDITOR"]).await;
    let mut suspended = Vec::new();
    let mut remaining = None;

    // Two remaining administrators remove each other at once: the
    // role-change lock lets one win, the other loses its permission
    // before acting. Without the lock both requests can succeed.
    for _ in 0..RACE_ROUNDS {
        let (first, mut first_browser) = harness.signed_in(&["SECURITY_ADMIN"]).await;
        let (second, mut second_browser) = harness.signed_in(&["SECURITY_ADMIN"]).await;

        suspended.extend(isolate_security_admins(harness, &[first.id, second.id]).await);

        assert_eq!(active_security_admins(harness).await, 2);

        let first_uri = revoke_uri(second.id, "SECURITY_ADMIN");
        let second_uri = revoke_uri(first.id, "SECURITY_ADMIN");
        let first_key = new_key();
        let second_key = new_key();

        let (one, two) = tokio::join!(
            first_browser.command(harness, &first_uri, json!({"reason": REASON}), &first_key),
            second_browser.command(harness, &second_uri, json!({"reason": REASON}), &second_key),
        );

        let mut statuses = [one.status, two.status];

        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::FORBIDDEN]);
        assert_eq!(active_security_admins(harness).await, 1);

        let (winner, mut winner_browser) = if one.status == StatusCode::OK {
            (first.id, first_browser)
        } else {
            (second.id, second_browser)
        };

        assert_eq!(
            winner_browser
                .get(harness, "/api/v1/admin/roles")
                .await
                .status,
            StatusCode::OK
        );

        remaining = Some((winner, winner_browser));
    }

    let (remaining, mut remaining_browser) = remaining.unwrap();

    // A suspended account cannot receive roles.
    let reply = remaining_browser
        .command(
            harness,
            &assign_uri(suspended[0]),
            json!({"role_key": "SALES", "reason": REASON}),
            &new_key(),
        )
        .await;

    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body["code"], "INVALID_STATE");

    // Another role able to manage roles still cannot remove the last
    // security administrator.
    sqlx::query(
        "INSERT INTO iam.role_permissions (role_key, permission_key) \
         VALUES ('AUDITOR', 'iam.roles.assign')",
    )
    .execute(&harness.migrator)
    .await
    .unwrap();

    let last = auditor_browser
        .command(
            harness,
            &revoke_uri(remaining, "SECURITY_ADMIN"),
            json!({"reason": REASON}),
            &new_key(),
        )
        .await;

    sqlx::query(
        "DELETE FROM iam.role_permissions \
         WHERE role_key = 'AUDITOR' AND permission_key = 'iam.roles.assign'",
    )
    .execute(&harness.migrator)
    .await
    .unwrap();

    restore_security_admins(harness, &suspended).await;

    assert_eq!(last.status, StatusCode::CONFLICT);
    assert_eq!(last.body["code"], "LAST_SECURITY_ADMIN");

    let refusals = harness.audit("iam.role.revoked", remaining).await;

    assert_eq!(
        refusals.last().unwrap().2,
        Some(json!({"role_key": "SECURITY_ADMIN", "rule": "last_security_admin"}))
    );

    let roles =
        sqlx::query_scalar::<_, String>("SELECT role_key FROM iam.user_roles WHERE user_id = $1")
            .bind(remaining)
            .fetch_all(&harness.migrator)
            .await
            .unwrap();

    assert_eq!(roles, [SECURITY_ADMIN_ROLE]);
    assert_ne!(auditor.id, remaining);
}

async fn assert_staff_session_revocation(harness: &Harness) {
    let (admin, mut browser) = harness.signed_in(&["SECURITY_ADMIN"]).await;
    let (target, mut target_browser) = harness.signed_in(&["SUPPORT"]).await;
    let mut target_tablet = harness.sign_in(&target).await;
    let (_, mut support_browser) = harness.signed_in(&["SUPPORT"]).await;
    let customer = harness.customer_id().await;
    let body = json!({"reason": REASON});

    let refused = support_browser
        .command(harness, &sessions_uri(target.id), body.clone(), &new_key())
        .await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], "FORBIDDEN");

    let key = new_key();
    let revoked = browser
        .command(harness, &sessions_uri(target.id), body.clone(), &key)
        .await;

    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.body["revoked_sessions"], 2);

    for session in [&mut target_browser, &mut target_tablet] {
        assert_eq!(
            session.get(harness, "/api/v1/admin/me").await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    let reasons = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT revocation_reason FROM iam.sessions WHERE user_id = $1",
    )
    .bind(target.id)
    .fetch_all(&harness.migrator)
    .await
    .unwrap();

    assert_eq!(reasons, ["ADMIN_REVOKED"]);

    let replay = browser
        .command(harness, &sessions_uri(target.id), body.clone(), &key)
        .await;

    assert_eq!(replay.headers["idempotent-replayed"], "true");
    assert_eq!(replay.body, revoked.body);

    let events = harness.audit("iam.staff.sessions_revoked", target.id).await;

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1.as_deref(), Some(REASON));

    let own = browser
        .command(harness, &sessions_uri(admin.id), body.clone(), &new_key())
        .await;

    assert_eq!(own.body["code"], "SELF_ACTION_FORBIDDEN");

    let customer_target = browser
        .command(harness, &sessions_uri(customer), body, &new_key())
        .await;

    assert_eq!(customer_target.status, StatusCode::NOT_FOUND);

    // The target signs in again normally.
    let back = harness.sign_in(&target).await;

    assert!(back.session().is_some());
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
        "UPDATE iam.user_roles SET reason = 'changed' WHERE user_id = $1",
        "UPDATE iam.user_roles SET role_key = 'SALES' WHERE user_id = $1",
        "INSERT INTO iam.role_permissions (role_key, permission_key) \
         SELECT 'SUPPORT', 'iam.roles.assign' WHERE $1::uuid IS NOT NULL",
        "DELETE FROM iam.role_permissions WHERE $1::uuid IS NOT NULL",
        "UPDATE iam.roles SET is_assignable = TRUE WHERE $1::uuid IS NOT NULL",
    ] {
        assert!(
            denied(sqlx::query(sql).bind(id).execute(&harness.api).await),
            "{sql}"
        );
    }

    // Allowed since LOT-04.3b, and harmless on an unknown account.
    let deleted = sqlx::query("DELETE FROM iam.user_roles WHERE user_id = $1")
        .bind(id)
        .execute(&harness.api)
        .await
        .unwrap();

    assert_eq!(deleted.rows_affected(), 0);

    // Every assignment states a reason.
    let (staff, _) = harness.create_staff(&["SUPPORT"]).await;

    let missing_reason =
        sqlx::query("INSERT INTO iam.user_roles (user_id, role_key) VALUES ($1, 'SALES')")
            .bind(staff)
            .execute(&harness.api)
            .await;

    assert!(matches!(
        missing_reason,
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("23502")
    ));
}

#[tokio::test]
#[ignore = "Requires the dedicated PostgreSQL integration environment"]
async fn iam_roles_contracts() {
    let harness = Harness::new().await;

    assert_catalog_matches_code(&harness).await;
    assert_catalog_and_staff_list(&harness).await;
    assert_role_assignment(&harness).await;
    assert_role_revocation(&harness).await;
    assert_last_security_admin_is_protected(&harness).await;
    assert_staff_session_revocation(&harness).await;
    assert_least_privilege(&harness).await;

    harness.migrator.close().await;
    harness.api.close().await;
}
