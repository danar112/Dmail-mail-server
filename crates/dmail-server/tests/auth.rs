use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Json as AxumJson, Router,
    body::Body,
    extract::State as AxumState,
    http::{HeaderMap, Method, Request, StatusCode, header},
    routing::post,
};
use dmail_server::{
    AppState, MasterKey, app, connect_in_memory_database, stalwart::StalwartClient, totp,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

const SETUP_TOKEN: &str = "test-setup-token-0123456789abcdef";
const MASTER_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ADMIN_EMAIL: &str = "admin@example.com";
const ADMIN_PASSWORD: &str = "correct horse battery staple";

#[derive(Debug)]
struct TestResponse {
    status: StatusCode,
    json: Value,
    set_cookies: Vec<String>,
}

struct TestApp {
    router: Router,
    db: SqlitePool,
    cookies: HashMap<String, String>,
}

impl TestApp {
    async fn new() -> Self {
        Self::build(None).await
    }

    async fn with_stalwart(base_url: &str) -> Self {
        let client = StalwartClient::new(base_url, "stalwart-test-token")
            .expect("Stalwart client should build");
        Self::build(Some(client)).await
    }

    async fn build(stalwart: Option<StalwartClient>) -> Self {
        let db = connect_in_memory_database()
            .await
            .expect("in-memory database should initialize");
        let master_key = MasterKey::from_hex(MASTER_KEY_HEX).expect("test master key should parse");
        let state = AppState::new(db.clone(), Some(SETUP_TOKEN.to_owned()), master_key, true)
            .with_stalwart(stalwart);
        Self {
            router: app(state, None),
            db,
            cookies: HashMap::new(),
        }
    }

    async fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut builder = Request::builder().method(method).uri(path);

        if !self.cookies.is_empty() {
            let cookie_header = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            builder = builder.header(header::COOKIE, cookie_header);
        }

        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }

        let request_body = match body {
            Some(value) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };

        let response = self
            .router
            .clone()
            .oneshot(builder.body(request_body).expect("request should build"))
            .await
            .expect("router should respond");

        let status = response.status();
        let set_cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_owned)
            .collect::<Vec<_>>();

        for cookie in &set_cookies {
            let Some((name, value)) = cookie
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
            else {
                continue;
            };
            if value.is_empty() || cookie.to_ascii_lowercase().contains("max-age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("response body should be readable")
            .to_bytes();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                panic!(
                    "response should be JSON, got: {}",
                    String::from_utf8_lossy(&bytes)
                )
            })
        };

        TestResponse {
            status,
            json,
            set_cookies,
        }
    }

    async fn send_csrf(&mut self, method: Method, path: &str, body: Option<Value>) -> TestResponse {
        let csrf = self.cookies.get("dmail_csrf").cloned().unwrap_or_default();
        self.send(method, path, body, &[("x-csrf-token", csrf.as_str())])
            .await
    }

    async fn setup_admin(&mut self) {
        let response = self
            .send(
                Method::POST,
                "/api/v1/setup",
                Some(json!({
                    "name": "Danar Mubarak",
                    "email": ADMIN_EMAIL,
                    "password": ADMIN_PASSWORD
                })),
                &[("x-dmail-setup-token", SETUP_TOKEN)],
            )
            .await;
        assert_eq!(response.status, StatusCode::CREATED);
    }

    async fn login(&mut self, password: &str) -> TestResponse {
        self.login_as(ADMIN_EMAIL, password).await
    }

    async fn login_as(&mut self, email: &str, password: &str) -> TestResponse {
        self.send(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({
                "email": email,
                "password": password
            })),
            &[],
        )
        .await
    }

    async fn login_ok(&mut self) {
        let response = self.login(ADMIN_PASSWORD).await;
        assert_eq!(response.status, StatusCode::OK);
    }

    async fn session(&mut self) -> TestResponse {
        self.send(Method::GET, "/api/v1/auth/session", None, &[])
            .await
    }
}

async fn complete_totp_enrollment(app: &mut TestApp) -> (Vec<u8>, Vec<String>) {
    let setup = app
        .send_csrf(Method::POST, "/api/v1/auth/totp/setup", None)
        .await;
    assert_eq!(setup.status, StatusCode::OK);
    let secret = setup.json["secret"]
        .as_str()
        .expect("setup should return a secret")
        .to_owned();
    let secret_bytes = totp::decode_base32(&secret).expect("secret should decode");

    let now = totp::current_unix_time().expect("clock should work");
    let code = totp::code_at(&secret_bytes, now).expect("code should compute");
    let enabled = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/enable",
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{:?}", enabled.json);
    let codes = enabled.json["recovery_codes"]
        .as_array()
        .expect("enable should return recovery codes")
        .iter()
        .map(|value| value.as_str().expect("code should be a string").to_owned())
        .collect();

    (secret_bytes, codes)
}

#[tokio::test]
async fn login_starts_partial_session_and_sets_secure_cookies() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;

    let wrong = app.login("wrong password that is long").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.json["code"], "invalid_credentials");
    assert!(wrong.set_cookies.is_empty());

    let login = app.login(ADMIN_PASSWORD).await;
    assert_eq!(login.status, StatusCode::OK);
    assert_eq!(login.json["next"], "totp_setup");
    assert_eq!(login.json["admin"]["email"], ADMIN_EMAIL);

    let session_cookie = login
        .set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("dmail_session="))
        .expect("session cookie should be set");
    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("Secure"));
    assert!(session_cookie.contains("SameSite=Lax"));
    assert!(session_cookie.contains("Path=/"));

    let csrf_cookie = login
        .set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("dmail_csrf="))
        .expect("CSRF cookie should be set");
    assert!(!csrf_cookie.contains("HttpOnly"));
    assert!(csrf_cookie.contains("Secure"));

    let session = app.session().await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.json["authenticated"], true);
    assert_eq!(session.json["verified"], false);
    assert_eq!(session.json["next"], "totp_setup");
    assert_eq!(session.json["admin"]["email"], ADMIN_EMAIL);
}

#[tokio::test]
async fn totp_enrollment_completes_login_and_prevents_code_replay() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;

    let unauthenticated = app
        .send(Method::POST, "/api/v1/auth/totp/setup", None, &[])
        .await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauthenticated.json["code"], "not_authenticated");

    app.login_ok().await;

    let missing_csrf = app
        .send(Method::POST, "/api/v1/auth/totp/setup", None, &[])
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let setup = app
        .send_csrf(Method::POST, "/api/v1/auth/totp/setup", None)
        .await;
    assert_eq!(setup.status, StatusCode::OK);
    let secret = setup.json["secret"]
        .as_str()
        .expect("setup should return secret")
        .to_owned();
    let otpauth_uri = setup.json["otpauth_uri"]
        .as_str()
        .expect("setup should return otpauth URI");
    assert!(otpauth_uri.starts_with("otpauth://totp/Dmail%3Aadmin%40example.com?"));
    let secret_bytes = totp::decode_base32(&secret).expect("secret should decode");

    let stored_secret: String =
        sqlx::query_scalar("SELECT totp_secret FROM admins WHERE email = ?")
            .bind(ADMIN_EMAIL)
            .fetch_one(&app.db)
            .await
            .expect("TOTP secret should be stored");
    assert!(stored_secret.starts_with("v1:"));
    assert!(!stored_secret.contains(&secret));

    let now = totp::current_unix_time().expect("clock should work");
    let code = totp::code_at(&secret_bytes, now).expect("code should compute");
    let wrong_code = if code == "000000" { "000001" } else { "000000" };

    let rejected = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/enable",
            Some(json!({ "code": wrong_code })),
        )
        .await;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);
    assert_eq!(rejected.json["code"], "invalid_code");

    let enabled = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/enable",
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK);
    let recovery_codes = enabled.json["recovery_codes"]
        .as_array()
        .expect("enable should return recovery codes");
    assert_eq!(recovery_codes.len(), 10);
    let unique_codes: std::collections::HashSet<_> = recovery_codes.iter().collect();
    assert_eq!(unique_codes.len(), 10);
    assert!(
        recovery_codes
            .iter()
            .all(|code| code.as_str().is_some_and(|code| code.len() == 19))
    );

    let session = app.session().await;
    assert_eq!(session.json["verified"], true);
    assert_eq!(session.json["next"], Value::Null);

    let stored_recovery_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes")
        .fetch_one(&app.db)
        .await
        .expect("recovery code count should be readable");
    assert_eq!(stored_recovery_count, 10);

    let audit_actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_logs ORDER BY id")
            .fetch_all(&app.db)
            .await
            .expect("audit actions should be readable");
    assert!(audit_actions.contains(&"auth.totp_enabled".to_owned()));
    assert!(audit_actions.contains(&"auth.login_succeeded".to_owned()));

    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert_eq!(app.session().await.json["authenticated"], false);

    let login = app.login(ADMIN_PASSWORD).await;
    assert_eq!(login.status, StatusCode::OK);
    assert_eq!(login.json["next"], "totp_verify");
    assert_eq!(app.session().await.json["verified"], false);

    let now = totp::current_unix_time().expect("clock should work");
    let next_code = totp::code_at(&secret_bytes, now + 30).expect("code should compute");
    let verified = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/verify",
            Some(json!({ "code": next_code })),
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK, "{:?}", verified.json);
    assert_eq!(verified.json["admin"]["email"], ADMIN_EMAIL);
    assert_eq!(app.session().await.json["verified"], true);

    // A second login must not accept the same TOTP code again.
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    app.login_ok().await;
    let replay = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/verify",
            Some(json!({ "code": next_code })),
        )
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay.json["code"], "invalid_code");
}

#[tokio::test]
async fn recovery_codes_are_single_use() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    let (_, recovery_codes) = complete_totp_enrollment(&mut app).await;

    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    app.login_ok().await;
    assert_eq!(app.session().await.json["next"], "totp_verify");

    let first_use = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/verify",
            Some(json!({ "code": recovery_codes[0] })),
        )
        .await;
    assert_eq!(first_use.status, StatusCode::OK, "{:?}", first_use.json);
    assert_eq!(app.session().await.json["verified"], true);

    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    app.login_ok().await;

    let reused = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/verify",
            Some(json!({ "code": recovery_codes[0] })),
        )
        .await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reused.json["code"], "invalid_code");

    let second_use = app
        .send_csrf(
            Method::POST,
            "/api/v1/auth/totp/verify",
            Some(json!({ "code": recovery_codes[1] })),
        )
        .await;
    assert_eq!(second_use.status, StatusCode::OK, "{:?}", second_use.json);
}

#[tokio::test]
async fn logout_requires_csrf_and_revokes_session() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;

    let missing_csrf = app
        .send(Method::POST, "/api/v1/auth/logout", None, &[])
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(app.session().await.json["authenticated"], true);

    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert_eq!(app.session().await.json["authenticated"], false);

    let revoked: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM admin_sessions WHERE revoked_at IS NOT NULL")
            .fetch_one(&app.db)
            .await
            .expect("session count should be readable");
    assert_eq!(revoked, 1);
}

#[tokio::test]
async fn logout_all_revokes_other_sessions() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    let first_session_cookies = app.cookies.clone();

    app.login_ok().await;
    let logout_all = app
        .send_csrf(Method::POST, "/api/v1/auth/logout-all", None)
        .await;
    assert_eq!(logout_all.status, StatusCode::NO_CONTENT);

    app.cookies = first_session_cookies;
    assert_eq!(app.session().await.json["authenticated"], false);

    let active_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM admin_sessions WHERE revoked_at IS NULL")
            .fetch_one(&app.db)
            .await
            .expect("session count should be readable");
    assert_eq!(active_sessions, 0);
}

#[tokio::test]
async fn failed_logins_are_rate_limited_and_lock_the_account() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;

    for attempt in 1..=5 {
        let response = app.login("definitely the wrong password").await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    let (attempts, locked): (i64, i64) = sqlx::query_as(
        "SELECT failed_login_attempts,
                (locked_until IS NOT NULL AND locked_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
         FROM admins WHERE email = ?",
    )
    .bind(ADMIN_EMAIL)
    .fetch_one(&app.db)
    .await
    .expect("admin lock state should be readable");
    assert_eq!(attempts, 5);
    assert_eq!(locked, 1);

    let locked_response = app.login(ADMIN_PASSWORD).await;
    assert_eq!(locked_response.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(locked_response.json["code"], "too_many_attempts");
}

#[tokio::test]
async fn idle_and_expired_sessions_are_rejected() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    assert_eq!(app.session().await.json["authenticated"], true);

    sqlx::query(
        "UPDATE admin_sessions
         SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-31 minutes')",
    )
    .execute(&app.db)
    .await
    .expect("session should update");
    assert_eq!(app.session().await.json["authenticated"], false);

    app.login_ok().await;
    sqlx::query(
        "UPDATE admin_sessions
         SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 minute')",
    )
    .execute(&app.db)
    .await
    .expect("session should update");
    assert_eq!(app.session().await.json["authenticated"], false);
}

#[tokio::test]
async fn admin_api_requires_verified_session_and_csrf() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;

    let unauthenticated = app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauthenticated.json["code"], "not_authenticated");

    app.login_ok().await;
    let partial = app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(partial.status, StatusCode::FORBIDDEN);
    assert_eq!(partial.json["code"], "totp_required");

    complete_totp_enrollment(&mut app).await;

    let overview = app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(overview.status, StatusCode::OK);
    assert_eq!(overview.json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(overview.json["setup_completed"], true);
    assert_eq!(overview.json["admin_count"], 1);
    assert_eq!(overview.json["active_admin_count"], 1);

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "No CSRF",
                "email": "nocsrf@example.com",
                "password": "another correct horse battery"
            })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");
}

#[tokio::test]
async fn superadmin_manages_admins_and_regular_admin_is_forbidden() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let new_admin = json!({
        "name": "Second Admin",
        "email": "Second@Example.com",
        "password": "another correct horse battery",
        "role": "admin"
    });
    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(new_admin.clone()),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["email"], "second@example.com");
    assert_eq!(created.json["role"], "admin");
    assert_eq!(created.json["is_active"], true);
    assert_eq!(created.json["totp_enabled"], false);
    let second_admin_id = created.json["id"]
        .as_i64()
        .expect("created admin should have an id");

    let duplicate = app
        .send_csrf(Method::POST, "/api/v1/admin/admins", Some(new_admin))
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.json["code"], "email_in_use");

    let invalid_role = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Bad Role",
                "email": "bad-role@example.com",
                "password": "another correct horse battery",
                "role": "owner"
            })),
        )
        .await;
    assert_eq!(invalid_role.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid_role.json["code"], "validation_error");

    let weak_password = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Weak Password",
                "email": "weak@example.com",
                "password": "short",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(weak_password.status, StatusCode::BAD_REQUEST);
    assert_eq!(weak_password.json["code"], "validation_error");

    let admins = app
        .send(Method::GET, "/api/v1/admin/admins", None, &[])
        .await;
    assert_eq!(admins.status, StatusCode::OK);
    let items = admins.json["items"]
        .as_array()
        .expect("admin list should contain items");
    assert_eq!(items.len(), 2);
    let admins_body = admins.json.to_string();
    assert!(!admins_body.contains("password_hash"));
    assert!(!admins_body.contains("$argon2"));
    assert!(!admins_body.contains("totp_secret"));
    assert!(!admins_body.contains("correct horse battery"));
    assert!(!admins_body.contains("another correct horse battery"));

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert_eq!(audit.json["items"][0]["action"], "admin.created");
    assert_eq!(audit.json["items"][0]["actor_id"], 1);
    assert_eq!(
        audit.json["items"][0]["target_id"],
        second_admin_id.to_string()
    );
    let audit_body = audit.json.to_string();
    assert!(!audit_body.contains("$argon2"));
    assert!(!audit_body.contains("another correct horse battery"));

    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let new_admin_login = app
        .login_as("second@example.com", "another correct horse battery")
        .await;
    assert_eq!(new_admin_login.status, StatusCode::OK);
    assert_eq!(new_admin_login.json["next"], "totp_setup");

    let partial_overview = app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(partial_overview.status, StatusCode::FORBIDDEN);
    assert_eq!(partial_overview.json["code"], "totp_required");

    complete_totp_enrollment(&mut app).await;

    let overview = app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(overview.status, StatusCode::OK);
    assert_eq!(overview.json["admin_count"], 2);

    let list_forbidden = app
        .send(Method::GET, "/api/v1/admin/admins", None, &[])
        .await;
    assert_eq!(list_forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(list_forbidden.json["code"], "forbidden");

    let create_forbidden = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Third Admin",
                "email": "third@example.com",
                "password": "another correct horse battery",
                "role": "superadmin"
            })),
        )
        .await;
    assert_eq!(create_forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(create_forbidden.json["code"], "forbidden");

    let audit_for_regular_admin = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit_for_regular_admin.status, StatusCode::OK);
}

#[tokio::test]
async fn audit_logs_are_paginated_and_limits_are_clamped() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let first_page = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?limit=2&offset=0",
            None,
            &[],
        )
        .await;
    assert_eq!(first_page.status, StatusCode::OK);
    assert_eq!(first_page.json["limit"], 2);
    assert_eq!(first_page.json["offset"], 0);
    assert_eq!(first_page.json["items"].as_array().map(Vec::len), Some(2));
    assert!(first_page.json["total"].as_i64().unwrap_or(0) >= 3);

    let second_page = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?limit=2&offset=2",
            None,
            &[],
        )
        .await;
    assert_eq!(second_page.status, StatusCode::OK);
    assert_ne!(
        first_page.json["items"][0]["id"],
        second_page.json["items"][0]["id"]
    );

    let clamped = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?limit=1000&offset=-5",
            None,
            &[],
        )
        .await;
    assert_eq!(clamped.status, StatusCode::OK);
    assert_eq!(clamped.json["limit"], 100);
    assert_eq!(clamped.json["offset"], 0);

    let invalid = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?limit=not-a-number",
            None,
            &[],
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.json["code"], "validation_error");
}

#[derive(Clone, Default)]
struct FakeStalwart {
    domains: Arc<Mutex<Vec<Value>>>,
    mailboxes: Arc<Mutex<Vec<Value>>>,
}

async fn fake_jmap(
    AxumState(state): AxumState<FakeStalwart>,
    headers: HeaderMap,
    AxumJson(body): AxumJson<Value>,
) -> (StatusCode, AxumJson<Value>) {
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some("Bearer stalwart-test-token");
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            AxumJson(json!({ "error": "unauthorized" })),
        );
    }

    let method = body["methodCalls"][0][0]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let arguments = &body["methodCalls"][0][1];
    let call_id = body["methodCalls"][0][2]
        .as_str()
        .unwrap_or("c0")
        .to_owned();

    let payload = match method.as_str() {
        "x:Domain/query" => {
            let domains = state.domains.lock().expect("fake domains lock");
            let ids: Vec<Value> = domains.iter().map(|domain| domain["id"].clone()).collect();
            json!({ "ids": ids })
        }
        "x:Domain/get" => {
            let domains = state.domains.lock().expect("fake domains lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = domains
                .iter()
                .filter(|domain| ids.contains(&domain["id"]))
                .cloned()
                .collect();
            json!({ "list": list })
        }
        "x:Domain/set" => {
            let mut domains = state.domains.lock().expect("fake domains lock");
            let new_domain = &arguments["create"]["new1"];
            let name = new_domain["name"].as_str().unwrap_or_default();
            if domains.iter().any(|domain| domain["name"] == name) {
                json!({
                    "notCreated": {
                        "new1": {
                            "type": "invalidProperties",
                            "description": "Domain already exists."
                        }
                    }
                })
            } else {
                let id = format!("d{}", domains.len() + 1);
                domains.push(json!({
                    "id": id,
                    "name": name,
                    "enable": true,
                    "aliases": {},
                    "description": null,
                    "catchAllAddress": null,
                    "createdAt": "2026-12-25T00:00:00Z",
                    "dnsZoneFile": format!("{name}. IN MX 10 mail.example.test.\n{name}. IN TXT \"v=spf1 mx -all\"")
                }));
                json!({ "created": { "new1": { "id": id } } })
            }
        }
        "x:Account/query" => {
            let mailboxes = state.mailboxes.lock().expect("fake mailboxes lock");
            let ids: Vec<Value> = mailboxes
                .iter()
                .map(|mailbox| mailbox["id"].clone())
                .collect();
            json!({ "ids": ids })
        }
        "x:Account/get" => {
            let mailboxes = state.mailboxes.lock().expect("fake mailboxes lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = mailboxes
                .iter()
                .filter(|mailbox| ids.contains(&mailbox["id"]))
                .cloned()
                .collect();
            json!({ "list": list })
        }
        "x:Account/set" => {
            let mut mailboxes = state.mailboxes.lock().expect("fake mailboxes lock");
            if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(mailbox) = mailboxes
                        .iter_mut()
                        .find(|mailbox| mailbox["id"].as_str() == Some(id.as_str()))
                    else {
                        not_updated.insert(
                            id.clone(),
                            json!({ "type": "notFound", "description": "Account not found." }),
                        );
                        continue;
                    };
                    if let Some(patch) = patch.as_object() {
                        for (path, value) in patch {
                            if path == "permissions" {
                                mailbox["permissions"] = value.clone();
                            } else if path == "quotas/maxDiskQuota" {
                                mailbox["quotas"]["maxDiskQuota"] = value.clone();
                            } else if path == "description" {
                                mailbox["description"] = value.clone();
                            } else if let Some(rest) = path.strip_prefix("credentials/")
                                && let Some((key, _)) = rest.split_once('/')
                            {
                                mailbox["credentials"][key]["secret"] = value.clone();
                            }
                        }
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                json!({ "updated": updated, "notUpdated": not_updated })
            } else if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                let mut destroyed = Vec::new();
                let mut not_destroyed = serde_json::Map::new();
                for id in destroy {
                    let Some(id) = id.as_str() else {
                        continue;
                    };
                    if let Some(position) = mailboxes
                        .iter()
                        .position(|mailbox| mailbox["id"].as_str() == Some(id))
                    {
                        mailboxes.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(
                            id.to_owned(),
                            json!({ "type": "notFound", "description": "Account not found." }),
                        );
                    }
                }
                json!({ "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                let domains = state.domains.lock().expect("fake domains lock");
                let new_mailbox = &arguments["create"]["u1"];
                let name = new_mailbox["name"].as_str().unwrap_or_default();
                let domain_id = new_mailbox["domainId"].as_str().unwrap_or_default();
                let domain_name = domains
                    .iter()
                    .find(|domain| domain["id"] == domain_id)
                    .and_then(|domain| domain["name"].as_str());

                if let Some(domain_name) = domain_name {
                    if mailboxes
                        .iter()
                        .any(|mailbox| mailbox["name"] == name && mailbox["domainId"] == domain_id)
                    {
                        json!({
                            "notCreated": {
                                "u1": {
                                    "type": "invalidProperties",
                                    "description": "An account with this name already exists."
                                }
                            }
                        })
                    } else {
                        let id = format!("u{}", mailboxes.len() + 1);
                        let email = format!("{name}@{domain_name}");
                        mailboxes.push(json!({
                            "id": id,
                            "@type": "User",
                            "name": name,
                            "domainId": domain_id,
                            "emailAddress": email,
                            "credentials": new_mailbox["credentials"].clone(),
                            "description": new_mailbox.get("description").cloned().unwrap_or(Value::Null),
                            "roles": { "@type": "User" },
                            "permissions": { "@type": "Inherit" },
                            "quotas": new_mailbox["quotas"].clone(),
                            "usedDiskQuota": 0,
                            "createdAt": "2026-12-25T00:00:00Z"
                        }));
                        json!({ "created": { "u1": { "id": id } } })
                    }
                } else {
                    json!({
                        "notCreated": {
                            "u1": {
                                "type": "invalidProperties",
                                "description": "Domain does not exist."
                            }
                        }
                    })
                }
            }
        }
        _ => json!({ "type": "unknownMethod" }),
    };

    (
        StatusCode::OK,
        AxumJson(json!({ "methodResponses": [[method, payload, call_id]] })),
    )
}

async fn spawn_fake_stalwart() -> String {
    let fake = FakeStalwart::default();
    let fake_router = Router::new()
        .route("/jmap/", post(fake_jmap))
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake Stalwart should bind");
    let address = listener.local_addr().expect("fake Stalwart address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, fake_router).await;
    });
    format!("http://{address}")
}

#[tokio::test]
async fn domains_require_stalwart_configuration_and_are_created_through_the_engine() {
    let mut unconfigured = TestApp::new().await;
    unconfigured.setup_admin().await;
    unconfigured.login_ok().await;
    complete_totp_enrollment(&mut unconfigured).await;

    let no_engine = unconfigured
        .send(Method::GET, "/api/v1/admin/domains", None, &[])
        .await;
    assert_eq!(no_engine.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(no_engine.json["code"], "stalwart_not_configured");

    let no_engine_create = unconfigured
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(no_engine_create.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(no_engine_create.json["code"], "stalwart_not_configured");

    let stalwart_url = spawn_fake_stalwart().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let overview = app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(overview.status, StatusCode::OK);
    assert_eq!(overview.json["stalwart_configured"], true);

    let empty = app
        .send(Method::GET, "/api/v1/admin/domains", None, &[])
        .await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.json["items"].as_array().map(Vec::len), Some(0));

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let invalid = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "bad domain" })),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.json["code"], "validation_error");

    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": " Example.COM. " })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["id"], "d1");
    assert_eq!(created.json["name"], "example.com");
    assert_eq!(created.json["enabled"], true);
    assert!(
        created.json["dns_zone_file"]
            .as_str()
            .is_some_and(|zone| zone.contains("MX 10 mail.example.test."))
    );

    let list = app
        .send(Method::GET, "/api/v1/admin/domains", None, &[])
        .await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(list.json["items"][0]["name"], "example.com");
    assert!(!list.json.to_string().contains("stalwart-test-token"));

    let duplicate = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.json["code"], "stalwart_rejected");

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert_eq!(audit.json["items"][0]["action"], "domain.created");
    assert_eq!(audit.json["items"][0]["target_type"], "domain");
    assert_eq!(audit.json["items"][0]["target_id"], "d1");
    assert_eq!(
        audit.json["items"][0]["metadata"],
        r#"{"name":"example.com"}"#
    );
}

#[tokio::test]
async fn mailboxes_are_created_through_stalwart_with_validation_and_audit() {
    let stalwart_url = spawn_fake_stalwart().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let domain = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(domain.status, StatusCode::CREATED);

    let empty = app
        .send(Method::GET, "/api/v1/admin/mailboxes", None, &[])
        .await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.json["items"].as_array().map(Vec::len), Some(0));

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let invalid_names = ["Alice Smith", ".alice", "a..b", "alice@example.com"];
    for name in invalid_names {
        let invalid = app
            .send_csrf(
                Method::POST,
                "/api/v1/admin/mailboxes",
                Some(json!({
                    "name": name,
                    "domain_id": "d1",
                    "password": "mailbox password 123"
                })),
            )
            .await;
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(invalid.json["code"], "validation_error");
    }

    let short_password = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "short"
            })),
        )
        .await;
    assert_eq!(short_password.status, StatusCode::BAD_REQUEST);
    assert_eq!(short_password.json["code"], "validation_error");

    let invalid_quota = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123",
                "quota_mb": 0
            })),
        )
        .await;
    assert_eq!(invalid_quota.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid_quota.json["code"], "validation_error");

    let missing_domain = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "does-not-exist",
                "password": "mailbox password 123"
            })),
        )
        .await;
    assert_eq!(missing_domain.status, StatusCode::CONFLICT);
    assert_eq!(missing_domain.json["code"], "stalwart_rejected");

    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": " Alice ",
                "domain_id": "d1",
                "password": "mailbox password 123",
                "description": "Alice Doe",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    assert_eq!(created.json["id"], "u1");
    assert_eq!(created.json["name"], "alice");
    assert_eq!(created.json["email"], "alice@example.com");
    assert_eq!(created.json["domain_id"], "d1");
    assert_eq!(created.json["description"], "Alice Doe");
    assert_eq!(created.json["used_disk_quota"], 0);
    assert_eq!(created.json["max_disk_quota"], 512 * 1024 * 1024);
    assert!(!created.json.to_string().contains("mailbox password 123"));
    assert!(!created.json.to_string().contains("stalwart-test-token"));

    let list = app
        .send(Method::GET, "/api/v1/admin/mailboxes", None, &[])
        .await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(list.json["items"][0]["email"], "alice@example.com");

    let duplicate = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123"
            })),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.json["code"], "stalwart_rejected");

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert_eq!(audit.json["items"][0]["action"], "mailbox.created");
    assert_eq!(audit.json["items"][0]["target_type"], "mailbox");
    assert_eq!(audit.json["items"][0]["target_id"], "u1");
    assert_eq!(
        audit.json["items"][0]["metadata"],
        r#"{"email":"alice@example.com"}"#
    );
    assert!(!audit.json.to_string().contains("mailbox password 123"));
}

#[tokio::test]
async fn mailboxes_can_be_updated_suspended_and_deleted() {
    let stalwart_url = spawn_fake_stalwart().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let domain = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(domain.status, StatusCode::CREATED);

    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.json["active"], true);

    let missing_csrf = app
        .send(
            Method::PATCH,
            "/api/v1/admin/mailboxes/u1",
            Some(json!({ "quota_mb": 2048 })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let empty_update = app
        .send_csrf(Method::PATCH, "/api/v1/admin/mailboxes/u1", Some(json!({})))
        .await;
    assert_eq!(empty_update.status, StatusCode::BAD_REQUEST);
    assert_eq!(empty_update.json["code"], "validation_error");

    let short_password = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/u1",
            Some(json!({ "password": "short" })),
        )
        .await;
    assert_eq!(short_password.status, StatusCode::BAD_REQUEST);
    assert_eq!(short_password.json["code"], "validation_error");

    let invalid_quota = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/u1",
            Some(json!({ "quota_mb": 0 })),
        )
        .await;
    assert_eq!(invalid_quota.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid_quota.json["code"], "validation_error");

    let updated = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/u1",
            Some(json!({
                "password": "new mailbox password 456",
                "quota_mb": 2048,
                "active": false
            })),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["id"], "u1");
    assert_eq!(updated.json["active"], false);
    assert_eq!(updated.json["max_disk_quota"], 2048_u64 * 1024 * 1024);
    assert!(
        !updated
            .json
            .to_string()
            .contains("new mailbox password 456")
    );

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit.json["items"][0]["action"], "mailbox.updated");
    assert_eq!(audit.json["items"][0]["target_id"], "u1");
    assert_eq!(
        audit.json["items"][0]["metadata"],
        r#"{"fields":["password","quota","active"]}"#
    );
    assert!(!audit.json.to_string().contains("new mailbox password 456"));
    assert!(!audit.json.to_string().contains("mailbox password 123"));

    let reactivated = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/u1",
            Some(json!({ "active": true })),
        )
        .await;
    assert_eq!(reactivated.status, StatusCode::OK);
    assert_eq!(reactivated.json["active"], true);

    let missing_mailbox = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/does-not-exist",
            Some(json!({ "quota_mb": 1024 })),
        )
        .await;
    assert_eq!(missing_mailbox.status, StatusCode::CONFLICT);
    assert_eq!(missing_mailbox.json["code"], "stalwart_rejected");

    let delete_without_csrf = app
        .send(Method::DELETE, "/api/v1/admin/mailboxes/u1", None, &[])
        .await;
    assert_eq!(delete_without_csrf.status, StatusCode::FORBIDDEN);

    let deleted = app
        .send_csrf(Method::DELETE, "/api/v1/admin/mailboxes/u1", None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let list = app
        .send(Method::GET, "/api/v1/admin/mailboxes", None, &[])
        .await;
    assert_eq!(list.json["items"].as_array().map(Vec::len), Some(0));

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit.json["items"][0]["action"], "mailbox.deleted");
    assert_eq!(audit.json["items"][0]["target_id"], "u1");

    let update_deleted = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/u1",
            Some(json!({ "active": true })),
        )
        .await;
    assert_eq!(update_deleted.status, StatusCode::CONFLICT);
    assert_eq!(update_deleted.json["code"], "stalwart_rejected");
}
