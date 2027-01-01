use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json as AxumJson, Router,
    body::{Body, Bytes},
    extract::{OriginalUri, State as AxumState},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use dmail_server::{
    AppState, MasterKey, app, connect_database, connect_in_memory_database,
    doctor::DoctorSettings,
    stalwart::StalwartClient,
    totp,
    updates::{ReleaseManifest, StalwartCompatibility, UpdateSettings},
};
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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
    state: AppState,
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

    async fn with_stalwart_and_doctor(base_url: &str, settings: DoctorSettings) -> Self {
        let client = StalwartClient::new(base_url, "stalwart-test-token")
            .expect("Stalwart client should build");
        Self::build_with_settings(Some(client), settings).await
    }

    async fn with_stalwart_and_backups(base_url: &str, backup_dir: &Path) -> Self {
        let client = StalwartClient::new(base_url, "stalwart-test-token")
            .expect("Stalwart client should build");
        // Snapshot tests use a file-backed database because SQLite's in-memory
        // VFS does not create external files for VACUUM INTO.
        let db = connect_database(&backup_dir.join("dmail.db"))
            .await
            .expect("file database should initialize");
        let master_key = MasterKey::from_hex(MASTER_KEY_HEX).expect("test master key should parse");
        let state = AppState::new(db.clone(), Some(SETUP_TOKEN.to_owned()), master_key, true)
            .with_stalwart(Some(client))
            .with_backup_paths(backup_dir.to_path_buf(), backup_dir.join("stalwart"));
        Self {
            router: app(state.clone(), None),
            db,
            state,
            cookies: HashMap::new(),
        }
    }

    async fn with_stalwart_doctor_and_smtp(
        base_url: &str,
        settings: DoctorSettings,
        smtp_host: String,
        smtp_port: u16,
    ) -> Self {
        let client = StalwartClient::new(base_url, "stalwart-test-token")
            .expect("Stalwart client should build");
        let db = connect_in_memory_database()
            .await
            .expect("in-memory database should initialize");
        let master_key = MasterKey::from_hex(MASTER_KEY_HEX).expect("test master key should parse");
        let state = AppState::new(db.clone(), Some(SETUP_TOKEN.to_owned()), master_key, true)
            .with_stalwart(Some(client))
            .with_doctor_settings(settings)
            .with_notification_smtp(smtp_host, smtp_port);
        Self {
            router: app(state.clone(), None),
            db,
            state,
            cookies: HashMap::new(),
        }
    }

    async fn build(stalwart: Option<StalwartClient>) -> Self {
        Self::build_with_settings(stalwart, DoctorSettings::default()).await
    }

    async fn with_updates(settings: UpdateSettings) -> Self {
        let db = connect_in_memory_database()
            .await
            .expect("in-memory database should initialize");
        let master_key = MasterKey::from_hex(MASTER_KEY_HEX).expect("test master key should parse");
        let state = AppState::new(db.clone(), Some(SETUP_TOKEN.to_owned()), master_key, true)
            .with_update_settings(settings);
        Self {
            router: app(state.clone(), None),
            db,
            state,
            cookies: HashMap::new(),
        }
    }

    async fn build_with_settings(
        stalwart: Option<StalwartClient>,
        doctor_settings: DoctorSettings,
    ) -> Self {
        let db = connect_in_memory_database()
            .await
            .expect("in-memory database should initialize");
        let master_key = MasterKey::from_hex(MASTER_KEY_HEX).expect("test master key should parse");
        let state = AppState::new(db.clone(), Some(SETUP_TOKEN.to_owned()), master_key, true)
            .with_stalwart(stalwart)
            .with_doctor_settings(doctor_settings);
        Self {
            router: app(state.clone(), None),
            db,
            state,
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

    async fn send_raw(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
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
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("raw response body should be readable")
            .to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn send_csrf(&mut self, method: Method, path: &str, body: Option<Value>) -> TestResponse {
        let csrf = self.cookies.get("dmail_csrf").cloned().unwrap_or_default();
        self.send(method, path, body, &[("x-csrf-token", csrf.as_str())])
            .await
    }

    async fn send_mail_csrf(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> TestResponse {
        let csrf = self
            .cookies
            .get("dmail_mail_csrf")
            .cloned()
            .unwrap_or_default();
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

    let security_read_forbidden = app
        .send(Method::GET, "/api/v1/admin/security", None, &[])
        .await;
    assert_eq!(security_read_forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(security_read_forbidden.json["code"], "forbidden");
    let security_write_forbidden = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/security",
            Some(json!({
                "admin_session_hours": 12,
                "admin_idle_minutes": 30,
                "admin_max_failed_attempts": 5,
                "admin_lockout_minutes": 15,
                "mailbox_session_hours": 12,
                "mailbox_idle_minutes": 30,
                "mailbox_max_failed_attempts": 5,
                "mailbox_lockout_minutes": 15,
                "min_admin_password_length": 12,
                "min_mailbox_password_length": 12
            })),
        )
        .await;
    assert_eq!(security_write_forbidden.status, StatusCode::FORBIDDEN);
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

#[tokio::test]
async fn audit_logs_support_search_result_actor_filters_and_wildcard_escaping() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    sqlx::query(
        "INSERT INTO audit_logs
         (actor_type, actor_id, action, target_type, target_id, result, metadata)
         VALUES
         ('admin', 1, 'mailbox.created', 'mailbox', 'alice', 'success', '{\"email\":\"alice@example.com\"}'),
         ('admin', 1, 'backup.failed', 'backup', 'run1', 'failed', '{\"error\":\"disk full\"}'),
         ('mailbox', NULL, 'mail.login_failed', 'mailbox', 'bob', 'failure', '{\"reason\":\"bad password\"}'),
         ('system', NULL, 'test.percent', 'system', 'percent', 'success', '{\"note\":\"100% complete\"}')",
    )
    .execute(&app.db)
    .await
    .unwrap();

    let by_search = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=alice%40example.com",
            None,
            &[],
        )
        .await;
    assert_eq!(by_search.status, StatusCode::OK);
    assert_eq!(by_search.json["total"], 1);
    assert_eq!(by_search.json["items"][0]["action"], "mailbox.created");

    let escaped_wildcard = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=%25",
            None,
            &[],
        )
        .await;
    assert_eq!(escaped_wildcard.status, StatusCode::OK);
    assert_eq!(escaped_wildcard.json["total"], 1);
    assert_eq!(escaped_wildcard.json["items"][0]["action"], "test.percent");

    let failed = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?result=failed",
            None,
            &[],
        )
        .await;
    assert_eq!(failed.status, StatusCode::OK);
    assert_eq!(failed.json["total"], 2);
    let failed_actions: Vec<&str> = failed.json["items"]
        .as_array()
        .expect("filtered audit rows")
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(failed_actions.contains(&"backup.failed"));
    assert!(failed_actions.contains(&"mail.login_failed"));

    let actor_and_search = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?actor_type=mailbox&search=login",
            None,
            &[],
        )
        .await;
    assert_eq!(actor_and_search.status, StatusCode::OK);
    assert_eq!(actor_and_search.json["total"], 1);
    assert_eq!(actor_and_search.json["items"][0]["actor_type"], "mailbox");
    assert_eq!(
        actor_and_search.json["items"][0]["action"],
        "mail.login_failed"
    );

    let no_match = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=no-such-audit-entry",
            None,
            &[],
        )
        .await;
    assert_eq!(no_match.status, StatusCode::OK);
    assert_eq!(no_match.json["total"], 0);
    assert_eq!(no_match.json["items"].as_array().map(Vec::len), Some(0));

    let bad_result = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?result=not%20valid!",
            None,
            &[],
        )
        .await;
    assert_eq!(bad_result.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_result.json["code"], "validation_error");

    let long_search = format!("/api/v1/admin/audit-logs?search={}", "a".repeat(129));
    let too_long = app.send(Method::GET, &long_search, None, &[]).await;
    assert_eq!(too_long.status, StatusCode::BAD_REQUEST);
    assert_eq!(too_long.json["code"], "validation_error");
}

#[tokio::test]
async fn audit_export_supports_csv_json_filters_and_guards_injection() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    sqlx::query(
        "INSERT INTO audit_logs
         (actor_type, actor_id, action, target_type, target_id, result, metadata)
         VALUES
         ('admin', 1, 'mailbox.created', 'mailbox', '=SUM(A1:A2)', 'success', '{\"email\":\"alice@example.com\",\"note\":\"line1\\nline2\"}'),
         ('system', NULL, 'backup.failed', 'backup', 'run1', 'failed', '{\"error\":\"disk full\"}')",
    )
    .execute(&app.db)
    .await
    .unwrap();

    let (status, headers, body) = app
        .send_raw(
            Method::GET,
            "/api/v1/admin/audit-logs/export?format=csv&search=mailbox",
            None,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .expect("content-disposition");
    assert!(disposition.starts_with("attachment; filename=\"dmail-audit-"));
    assert!(disposition.ends_with(".csv\""));
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert!(body.starts_with(
        "id,created_at,actor_type,actor_id,action,target_type,target_id,result,metadata\n"
    ));
    assert!(body.contains("'=SUM(A1:A2)"));
    assert!(body.contains("mailbox.created"));
    assert!(body.contains("\"\"email\"\":\"\"alice@example.com\"\""));
    assert!(!body.contains("backup.failed"));

    let (status, headers, body) = app
        .send_raw(
            Method::GET,
            "/api/v1/admin/audit-logs/export?format=json&actor_type=system",
            None,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .expect("content-disposition");
    assert!(disposition.ends_with(".json\""));
    let export: Value = serde_json::from_str(&body).expect("JSON export body");
    assert_eq!(export["count"], 1);
    assert_eq!(export["total"], 1);
    assert_eq!(export["items"][0]["action"], "backup.failed");
    assert!(
        export["generated_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );
    assert!(export.get("items").and_then(Value::as_array).is_some());

    let exports = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=audit.exported&limit=10",
            None,
            &[],
        )
        .await;
    assert_eq!(exports.status, StatusCode::OK);
    assert_eq!(exports.json["total"], 2);
    let metadata: Value = serde_json::from_str(
        exports.json["items"][0]["metadata"]
            .as_str()
            .expect("export audit metadata"),
    )
    .unwrap();
    assert_eq!(metadata["format"], "json");
    assert_eq!(metadata["count"], 1);
    assert_eq!(metadata["filtered"], true);

    let (status, _, body) = app
        .send_raw(
            Method::GET,
            "/api/v1/admin/audit-logs/export?format=xml",
            None,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("validation_error"));

    sqlx::query(
        "WITH digits(d) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9)),
         nums AS (
             SELECT a.d + b.d * 10 + c.d * 100 + d.d * 1000 + e.d * 10000 AS n
             FROM digits a CROSS JOIN digits b CROSS JOIN digits c
             CROSS JOIN digits d CROSS JOIN digits e
         )
         INSERT INTO audit_logs (actor_type, action, target_type, target_id, result, metadata)
         SELECT 'system', 'bulk.export.test', 'bulk', CAST(n AS TEXT), 'success', NULL
         FROM nums WHERE n BETWEEN 1 AND 10001",
    )
    .execute(&app.db)
    .await
    .unwrap();
    let (status, _, body) = app
        .send_raw(
            Method::GET,
            "/api/v1/admin/audit-logs/export?format=csv&search=bulk.export.test",
            None,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body.contains("audit_export_too_large"));
    assert!(body.contains("10001"));
}

#[tokio::test]
async fn audit_retention_settings_cleanup_and_permissions() {
    let mut app = TestApp::new().await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let settings = app
        .send(Method::GET, "/api/v1/admin/audit-settings", None, &[])
        .await;
    assert_eq!(settings.status, StatusCode::OK);
    assert_eq!(settings.json["retention_days"], 90);
    assert!(settings.json["updated_at"].as_str().is_some());

    sqlx::query(
        "INSERT INTO audit_logs (actor_type, action, result, created_at)
         VALUES ('system', 'old.event', 'success', strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-100 days'))",
    )
    .execute(&app.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO audit_logs (actor_type, action, result) VALUES ('system', 'recent.event', 'success')")
        .execute(&app.db)
        .await
        .unwrap();
    let deleted = dmail_server::run_audit_retention_tick(app.state.clone())
        .await
        .expect("retention tick should succeed");
    assert_eq!(deleted, 1);
    let old = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=old.event",
            None,
            &[],
        )
        .await;
    assert_eq!(old.json["total"], 0);
    let recent = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=recent.event",
            None,
            &[],
        )
        .await;
    assert_eq!(recent.json["total"], 1);

    sqlx::query(
        "INSERT INTO audit_logs (actor_type, action, result, created_at)
         VALUES ('system', 'mid.event', 'success', strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-40 days'))",
    )
    .execute(&app.db)
    .await
    .unwrap();

    let missing_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/audit-settings",
            Some(json!({ "retention_days": 30 })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    for invalid in [0, -1, 3651] {
        let response = app
            .send_csrf(
                Method::PUT,
                "/api/v1/admin/audit-settings",
                Some(json!({ "retention_days": invalid })),
            )
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.json["code"], "validation_error");
    }

    let updated = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/audit-settings",
            Some(json!({ "retention_days": 30 })),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["retention_days"], 30);
    let mid = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=mid.event",
            None,
            &[],
        )
        .await;
    assert_eq!(mid.json["total"], 0);
    let audit = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=retention_updated&limit=5",
            None,
            &[],
        )
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert_eq!(audit.json["total"], 1);
    assert_eq!(audit.json["items"][0]["action"], "audit.retention_updated");
    let metadata: Value = serde_json::from_str(
        audit.json["items"][0]["metadata"]
            .as_str()
            .expect("retention audit metadata"),
    )
    .unwrap();
    assert_eq!(metadata["retention_days"], 30);
    assert_eq!(metadata["deleted_events"], 1);

    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Regular Admin",
                "email": "regular@example.com",
                "password": "another correct horse battery",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let login = app
        .login_as("regular@example.com", "another correct horse battery")
        .await;
    assert_eq!(login.status, StatusCode::OK);
    complete_totp_enrollment(&mut app).await;
    let forbidden_get = app
        .send(Method::GET, "/api/v1/admin/audit-settings", None, &[])
        .await;
    assert_eq!(forbidden_get.status, StatusCode::FORBIDDEN);
    assert_eq!(forbidden_get.json["code"], "forbidden");
    let forbidden_put = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/audit-settings",
            Some(json!({ "retention_days": 14 })),
        )
        .await;
    assert_eq!(forbidden_put.status, StatusCode::FORBIDDEN);
    assert_eq!(forbidden_put.json["code"], "forbidden");
}

fn temp_test_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let path =
        std::env::temp_dir().join(format!("dmail-test-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&path).expect("temp test dir should create");
    path
}

#[derive(Clone, Default)]
struct FakeStalwart {
    domains: Arc<Mutex<Vec<Value>>>,
    dkim_signatures: Arc<Mutex<Vec<Value>>>,
    dkim_counter: Arc<std::sync::atomic::AtomicUsize>,
    mailboxes: Arc<Mutex<Vec<Value>>>,
    mailing_lists: Arc<Mutex<Vec<Value>>>,
    routes: Arc<Mutex<Vec<Value>>>,
    outbound_strategy: Arc<Mutex<Value>>,
    queued: Arc<Mutex<Vec<Value>>>,
    logs: Arc<Mutex<Vec<Value>>>,
    app_passwords: Arc<Mutex<Vec<Value>>>,
    mail_folders: Arc<Mutex<Vec<Value>>>,
    mail_emails: Arc<Mutex<Vec<Value>>>,
    mail_submissions: Arc<Mutex<Vec<Value>>>,
    identities: Arc<Mutex<Vec<Value>>>,
    blobs: Arc<Mutex<Vec<(String, String)>>>,
    sieve_scripts: Arc<Mutex<Vec<Value>>>,
    vacation: Arc<Mutex<Value>>,
    spam_settings: Arc<Mutex<Value>>,
    lookup_keys: Arc<Mutex<Vec<Value>>>,
    reload_count: Arc<std::sync::atomic::AtomicUsize>,
    lookup_reload_count: Arc<std::sync::atomic::AtomicUsize>,
    data_retention: Arc<Mutex<Value>>,
    backup_tasks: Arc<Mutex<HashMap<String, Value>>>,
    backup_counter: Arc<std::sync::atomic::AtomicUsize>,
    backup_fail_reason: Arc<Mutex<Option<String>>>,
    email_settings: Arc<Mutex<Value>>,
    stage_rcpt: Arc<Mutex<Value>>,
    stage_data: Arc<Mutex<Value>>,
    inbound_throttles: Arc<Mutex<Vec<Value>>>,
    throttle_counter: Arc<std::sync::atomic::AtomicUsize>,
    submission_reject: Arc<Mutex<Option<String>>>,
}

fn refresh_fake_dkim_zone(state: &FakeStalwart) {
    let signatures = state
        .dkim_signatures
        .lock()
        .expect("fake DKIM signatures lock")
        .clone();
    let mut domains = state.domains.lock().expect("fake domains lock");
    for domain in domains.iter_mut() {
        let domain_id = domain["id"].as_str().unwrap_or_default().to_owned();
        let name = domain["name"].as_str().unwrap_or_default().to_owned();
        let mut lines: Vec<String> = domain["dnsZoneFile"]
            .as_str()
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.contains("._domainkey."))
            .map(str::to_owned)
            .collect();
        for signature in signatures.iter().filter(|signature| {
            signature["domainId"].as_str() == Some(domain_id.as_str())
                && signature["stage"].as_str() != Some("retired")
        }) {
            let selector = signature["selector"].as_str().unwrap_or("selector");
            let algorithm = if signature["@type"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("ed25519")
            {
                "ed25519"
            } else {
                "rsa"
            };
            lines.push(format!(
                "{selector}._domainkey.{name}. IN TXT \"v=DKIM1; k={algorithm}; p=fake\""
            ));
        }
        domain["dnsZoneFile"] = json!(lines.join("\n"));
    }
}

fn fake_basic_matches(headers: &HeaderMap, state: &FakeStalwart) -> bool {
    use base64::Engine as _;
    let decoded = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let Some(decoded) = decoded else {
        return false;
    };
    let Some((email, password)) = decoded.split_once(':') else {
        return false;
    };
    let mailboxes = state.mailboxes.lock().expect("fake mailboxes lock");
    let Some(mailbox) = mailboxes.iter().find(|mailbox| {
        mailbox["emailAddress"]
            .as_str()
            .is_some_and(|value| value.eq_ignore_ascii_case(email))
    }) else {
        return false;
    };
    let account_id = mailbox["id"].as_str().unwrap_or_default();
    let password_ok = mailbox["credentials"]
        .as_object()
        .is_some_and(|credentials| {
            credentials.values().any(|credential| {
                credential["@type"] == "Password" && credential["secret"] == password
            })
        });
    if password_ok {
        return true;
    }
    let passwords = state.app_passwords.lock().expect("fake app passwords lock");
    passwords
        .iter()
        .any(|item| item["accountId"] == account_id && item["secret"].as_str() == Some(password))
}

fn default_outbound_strategy() -> Value {
    json!({
        "route": {
            "match": { "0": { "if": "is_local_domain(rcpt_domain)", "then": "'local'" } },
            "else": "'mx'"
        }
    })
}

fn fake_email_matches_filter(email: &Value, filter: &Value) -> bool {
    if filter.is_null() {
        return true;
    }
    if let Some(operator) = filter.get("operator").and_then(Value::as_str) {
        let conditions = filter
            .get("conditions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        return match operator {
            "AND" => conditions
                .iter()
                .all(|condition| fake_email_matches_filter(email, condition)),
            "OR" => conditions
                .iter()
                .any(|condition| fake_email_matches_filter(email, condition)),
            "NOT" => !conditions
                .iter()
                .all(|condition| fake_email_matches_filter(email, condition)),
            _ => false,
        };
    }
    let mut matched = true;
    if let Some(mailbox_id) = filter.get("inMailbox").and_then(Value::as_str) {
        matched &= email["mailboxIds"].get(mailbox_id).and_then(Value::as_bool) == Some(true);
    }
    if let Some(keyword) = filter.get("hasKeyword").and_then(Value::as_str) {
        matched &= email["keywords"].get(keyword).and_then(Value::as_bool) == Some(true);
    }
    if let Some(keyword) = filter.get("notKeyword").and_then(Value::as_str) {
        matched &= email["keywords"].get(keyword).and_then(Value::as_bool) != Some(true);
    }
    if let Some(has_attachment) = filter.get("hasAttachment").and_then(Value::as_bool) {
        matched &= email["hasAttachment"].as_bool().unwrap_or(false) == has_attachment;
    }
    if let Some(search) = filter.get("text").and_then(Value::as_str) {
        let search = search.to_ascii_lowercase();
        matched &= email["subject"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains(&search)
            || email["preview"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains(&search);
    }
    matched
}

fn fake_mime_header(headers: &str, name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim().to_ascii_lowercase() == prefix.trim_end_matches(':'))
            .then(|| value.trim().trim_matches('"').to_owned())
    })
}

fn fake_mime_addresses(raw: Option<&str>) -> Vec<Value> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    raw.split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            let (name, email) = if let Some((name, rest)) = entry.split_once('<') {
                let email = rest.strip_suffix('>')?.trim();
                let name = name.trim().trim_matches('"').trim();
                (
                    (!name.is_empty()).then(|| name.to_owned()),
                    email.to_owned(),
                )
            } else {
                (None, entry.to_owned())
            };
            Some(if let Some(name) = name {
                json!({ "name": name, "email": email })
            } else {
                json!({ "email": email })
            })
        })
        .collect()
}

fn fake_mime_attachments(raw: &str) -> Vec<Value> {
    let mut attachments = Vec::new();
    let mut content_type = "application/octet-stream".to_owned();
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("Content-Type: ") {
            content_type = value
                .split(';')
                .next()
                .unwrap_or("application/octet-stream")
                .trim()
                .to_owned();
        }
        if let Some(rest) = line.strip_prefix("Content-Disposition: attachment;") {
            let name = rest
                .split(';')
                .find_map(|part| {
                    part.trim()
                        .strip_prefix("filename=\"")
                        .and_then(|value| value.strip_suffix('"'))
                })
                .unwrap_or("attachment")
                .to_owned();
            let index = attachments.len() + 1;
            attachments.push(json!({
                "blobId": format!("draft_attachment_{index}"),
                "name": name,
                "type": content_type,
                "size": 15
            }));
        }
    }
    attachments
}

async fn fake_jmap(
    AxumState(state): AxumState<FakeStalwart>,
    headers: HeaderMap,
    AxumJson(body): AxumJson<Value>,
) -> (StatusCode, AxumJson<Value>) {
    let bearer_authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some("Bearer stalwart-test-token");
    let authorized = bearer_authorized || fake_basic_matches(&headers, &state);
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
        "SieveScript/get" => {
            let scripts = state.sieve_scripts.lock().expect("fake sieve scripts lock");
            let ids = arguments["ids"].as_array().cloned();
            let list: Vec<Value> = scripts
                .iter()
                .filter(|script| ids.as_ref().is_none_or(|ids| ids.contains(&script["id"])))
                .cloned()
                .collect();
            json!({ "accountId": arguments["accountId"], "state": "sv1", "list": list, "notFound": [] })
        }
        "SieveScript/set" => {
            let mut scripts = state.sieve_scripts.lock().expect("fake sieve scripts lock");
            let activate = arguments["onSuccessActivateScript"].as_str();
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                let mut created = serde_json::Map::new();
                for (key, value) in create {
                    let id = format!("s{}", scripts.len() + 1);
                    let active = activate == Some(format!("#{key}").as_str());
                    if active {
                        for script in scripts.iter_mut() {
                            script["isActive"] = json!(false);
                        }
                    }
                    scripts.push(json!({
                        "id": id,
                        "name": value["name"],
                        "blobId": value["blobId"],
                        "isActive": active
                    }));
                    created.insert(key.clone(), json!({ "id": id, "isActive": active }));
                }
                json!({ "accountId": arguments["accountId"], "created": created })
            } else if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(script) = scripts.iter_mut().find(|script| script["id"] == *id) else {
                        not_updated.insert(id.clone(), json!({ "type": "notFound" }));
                        continue;
                    };
                    if let Some(blob_id) = patch.get("blobId") {
                        script["blobId"] = blob_id.clone();
                    }
                    if activate == Some(id.as_str()) {
                        for item in scripts.iter_mut() {
                            item["isActive"] = json!(item["id"] == *id);
                        }
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                json!({ "accountId": arguments["accountId"], "updated": updated, "notUpdated": not_updated })
            } else {
                json!({ "accountId": arguments["accountId"] })
            }
        }
        "VacationResponse/get" => {
            let vacation = state.vacation.lock().expect("fake vacation lock");
            let value = if vacation.is_null() {
                json!({
                    "id": "singleton",
                    "isEnabled": false,
                    "fromDate": null,
                    "toDate": null,
                    "subject": null,
                    "textBody": null,
                    "htmlBody": null
                })
            } else {
                vacation.clone()
            };
            json!({ "accountId": arguments["accountId"], "state": "v1", "list": [value], "notFound": [] })
        }
        "VacationResponse/set" => {
            let mut vacation = state.vacation.lock().expect("fake vacation lock");
            if vacation.is_null() {
                *vacation = json!({
                    "id": "singleton",
                    "isEnabled": false,
                    "fromDate": null,
                    "toDate": null,
                    "subject": null,
                    "textBody": null,
                    "htmlBody": null
                });
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object() {
                for (field, value) in patch {
                    vacation[field] = value.clone();
                }
            }
            json!({ "accountId": arguments["accountId"], "updated": { "singleton": null } })
        }
        "Mailbox/get" => {
            let folders = state.mail_folders.lock().expect("fake folders lock");
            let emails = state.mail_emails.lock().expect("fake emails lock");
            let ids = arguments["ids"].as_array().cloned();
            let list: Vec<Value> = folders
                .iter()
                .filter(|folder| ids.as_ref().is_none_or(|ids| ids.contains(&folder["id"])))
                .map(|folder| {
                    let id = folder["id"].as_str().unwrap_or_default();
                    let total = emails
                        .iter()
                        .filter(|email| {
                            email["mailboxIds"].get(id).and_then(Value::as_bool) == Some(true)
                        })
                        .count();
                    let unread = emails
                        .iter()
                        .filter(|email| {
                            email["mailboxIds"].get(id).and_then(Value::as_bool) == Some(true)
                                && email["keywords"].get("$seen").and_then(Value::as_bool)
                                    != Some(true)
                        })
                        .count();
                    let mut value = folder.clone();
                    value["totalEmails"] = json!(total);
                    value["unreadEmails"] = json!(unread);
                    value
                })
                .collect();
            json!({ "accountId": arguments["accountId"], "state": "s1", "list": list, "notFound": [] })
        }
        "Identity/get" => {
            let identities = state.identities.lock().expect("fake identities lock");
            json!({ "accountId": arguments["accountId"], "state": "s1", "list": *identities, "notFound": [] })
        }
        "Mailbox/set" => {
            let mut folders = state.mail_folders.lock().expect("fake folders lock");
            let mut created = serde_json::Map::new();
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                for (key, value) in create {
                    let next = folders.len() + 1;
                    let id = format!("f-created-{next}");
                    let mut folder = value.clone();
                    folder["id"] = json!(id);
                    folder["name"] = value.get("name").cloned().unwrap_or_else(|| json!(""));
                    folder["role"] = value.get("role").cloned().unwrap_or(Value::Null);
                    folder["parentId"] = value.get("parentId").cloned().unwrap_or(Value::Null);
                    folders.push(folder);
                    created.insert(key.clone(), json!({ "id": id }));
                }
            }
            json!({
                "accountId": arguments["accountId"],
                "created": created
            })
        }
        "Thread/get" => {
            let emails = state.mail_emails.lock().expect("fake emails lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for thread_id in ids {
                let Some(thread_id) = thread_id.as_str() else {
                    continue;
                };
                let email_ids: Vec<Value> = emails
                    .iter()
                    .filter(|email| email["threadId"] == thread_id)
                    .map(|email| email["id"].clone())
                    .collect();
                if email_ids.is_empty() {
                    not_found.push(json!(thread_id));
                } else {
                    list.push(json!({ "id": thread_id, "emailIds": email_ids }));
                }
            }
            json!({
                "accountId": arguments["accountId"],
                "state": "s1",
                "list": list,
                "notFound": not_found
            })
        }
        "Email/query" => {
            let emails = state.mail_emails.lock().expect("fake emails lock");
            let filter = &arguments["filter"];
            let limit = arguments["limit"].as_u64().unwrap_or(50) as usize;
            let position = arguments["position"].as_u64().unwrap_or(0) as usize;
            let mut matched: Vec<&Value> = emails
                .iter()
                .filter(|email| fake_email_matches_filter(email, filter))
                .collect();
            matched.sort_by(|left, right| {
                right["receivedAt"]
                    .as_str()
                    .cmp(&left["receivedAt"].as_str())
            });
            if arguments["collapseThreads"].as_bool() == Some(true) {
                let mut seen_threads = HashSet::new();
                matched.retain(|email| {
                    let thread_id = email["threadId"].as_str().unwrap_or_default().to_owned();
                    seen_threads.insert(thread_id)
                });
            }
            let total = matched.len();
            let ids: Vec<Value> = matched
                .into_iter()
                .skip(position)
                .take(limit)
                .map(|email| email["id"].clone())
                .collect();
            json!({
                "accountId": arguments["accountId"],
                "queryState": "q1",
                "position": position,
                "total": total,
                "ids": ids
            })
        }
        "Email/get" => {
            let emails = state.mail_emails.lock().expect("fake emails lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = emails
                .iter()
                .filter(|email| ids.contains(&email["id"]))
                .cloned()
                .collect();
            json!({ "accountId": arguments["accountId"], "state": "s1", "list": list, "notFound": [] })
        }
        "Email/import" => {
            let blobs = state.blobs.lock().expect("fake blobs lock").clone();
            let mut emails = state.mail_emails.lock().expect("fake emails lock");
            let mut created = serde_json::Map::new();
            let mut not_created = serde_json::Map::new();
            if let Some(imports) = arguments.get("emails").and_then(Value::as_object) {
                for (key, spec) in imports {
                    let Some(blob_id) = spec.get("blobId").and_then(Value::as_str) else {
                        not_created.insert(key.clone(), json!({ "type": "invalidProperties" }));
                        continue;
                    };
                    let Some((_, raw)) = blobs.iter().find(|(id, _)| id == blob_id) else {
                        not_created.insert(key.clone(), json!({ "type": "blobNotFound" }));
                        continue;
                    };
                    let next = emails.len() + 1;
                    let id = format!("em{next}");
                    let (headers, _) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
                    let subject = fake_mime_header(headers, "Subject").unwrap_or_default();
                    let attachments = fake_mime_attachments(raw);
                    let email = json!({
                        "id": id,
                        "threadId": format!("t{next}"),
                        "blobId": blob_id,
                        "subject": subject,
                        "from": fake_mime_addresses(fake_mime_header(headers, "From").as_deref()),
                        "to": fake_mime_addresses(fake_mime_header(headers, "To").as_deref()),
                        "cc": fake_mime_addresses(fake_mime_header(headers, "Cc").as_deref()),
                        "bcc": fake_mime_addresses(fake_mime_header(headers, "Bcc").as_deref()),
                        "preview": subject,
                        "receivedAt": "2026-12-27T00:00:00Z",
                        "sentAt": "2026-12-27T00:00:00Z",
                        "size": raw.len(),
                        "keywords": spec.get("keywords").cloned().unwrap_or_else(|| json!({})),
                        "mailboxIds": spec.get("mailboxIds").cloned().unwrap_or_else(|| json!({})),
                        "hasAttachment": !attachments.is_empty(),
                        "attachments": attachments,
                        "textBody": [],
                        "htmlBody": [],
                        "bodyValues": {}
                    });
                    emails.push(email);
                    created.insert(
                        key.clone(),
                        json!({ "id": id, "blobId": blob_id, "size": raw.len() }),
                    );
                }
            }
            json!({
                "accountId": arguments["accountId"],
                "created": created,
                "notCreated": not_created
            })
        }
        "Email/set" => {
            let mut emails = state.mail_emails.lock().expect("fake emails lock");
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                let mut created = serde_json::Map::new();
                for (key, value) in create {
                    let next = emails.len() + 1;
                    let id = format!("em{next}");
                    let mut email = value.clone();
                    let body_preview = email["bodyValues"]
                        .as_object()
                        .and_then(|values| values.values().next())
                        .and_then(|value| value["value"].as_str())
                        .unwrap_or_default()
                        .chars()
                        .take(120)
                        .collect::<String>();
                    email["id"] = json!(id);
                    email["threadId"] = json!(format!("t{next}"));
                    email["size"] = json!(100);
                    email["receivedAt"] = json!("2026-12-27T00:00:00Z");
                    email["sentAt"] = json!("2026-12-27T00:00:00Z");
                    email["preview"] = json!(body_preview);
                    email["hasAttachment"] = json!(false);
                    email["attachments"] = json!([]);
                    email["from"] = email.get("from").cloned().unwrap_or(json!([]));
                    email["to"] = email.get("to").cloned().unwrap_or(json!([]));
                    email["subject"] = email.get("subject").cloned().unwrap_or(json!(""));
                    email["keywords"] = email.get("keywords").cloned().unwrap_or(json!({}));
                    email["mailboxIds"] = email.get("mailboxIds").cloned().unwrap_or(json!({}));
                    emails.push(email);
                    created.insert(key.clone(), json!({ "id": id }));
                }
                json!({ "accountId": arguments["accountId"], "created": created })
            } else if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(email) = emails.iter_mut().find(|email| email["id"] == *id) else {
                        not_updated.insert(id.clone(), json!({"type":"notFound"}));
                        continue;
                    };
                    if let Some(patch) = patch.as_object() {
                        for (path, value) in patch {
                            if let Some(keyword) = path.strip_prefix("keywords/") {
                                if value.is_null() {
                                    if let Some(keywords) = email["keywords"].as_object_mut() {
                                        keywords.remove(keyword);
                                    }
                                } else {
                                    email["keywords"][keyword] = value.clone();
                                }
                            } else if path == "mailboxIds" {
                                email["mailboxIds"] = value.clone();
                            }
                        }
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                json!({ "accountId": arguments["accountId"], "updated": updated, "notUpdated": not_updated })
            } else if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                let mut destroyed = Vec::new();
                let mut not_destroyed = serde_json::Map::new();
                for id in destroy {
                    let Some(id) = id.as_str() else { continue };
                    if let Some(position) = emails.iter().position(|email| email["id"] == id) {
                        emails.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(id.to_owned(), json!({"type":"notFound"}));
                    }
                }
                json!({ "accountId": arguments["accountId"], "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                json!({})
            }
        }
        "EmailSubmission/set" => {
            if let Some(description) = state
                .submission_reject
                .lock()
                .expect("fake submission reject lock")
                .clone()
            {
                json!({
                    "accountId": arguments["accountId"],
                    "notCreated": {
                        "s1": { "type": "forbiddenToSend", "description": description }
                    }
                })
            } else {
                let emails = state.mail_emails.lock().expect("fake emails lock");
                let email_id = arguments["create"]["s1"]["emailId"]
                    .as_str()
                    .unwrap_or_default();
                if emails.iter().any(|email| email["id"] == email_id) {
                    drop(emails);
                    state
                        .mail_submissions
                        .lock()
                        .expect("fake submissions lock")
                        .push(arguments["create"]["s1"].clone());
                    json!({ "accountId": arguments["accountId"], "created": { "s1": { "id": "sub1" } } })
                } else {
                    json!({ "accountId": arguments["accountId"], "notCreated": { "s1": { "type": "notFound" } } })
                }
            }
        }
        "x:AppPassword/query" => {
            let passwords = state.app_passwords.lock().expect("fake app passwords lock");
            let account_id = arguments["accountId"].as_str().unwrap_or_default();
            let ids: Vec<Value> = passwords
                .iter()
                .filter(|item| item["accountId"] == account_id)
                .map(|item| item["id"].clone())
                .collect();
            json!({ "accountId": account_id, "ids": ids })
        }
        "x:AppPassword/get" => {
            let passwords = state.app_passwords.lock().expect("fake app passwords lock");
            let account_id = arguments["accountId"].as_str().unwrap_or_default();
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = passwords
                .iter()
                .filter(|item| item["accountId"] == account_id && ids.contains(&item["id"]))
                .map(|item| {
                    json!({
                        "id": item["id"],
                        "description": item["description"],
                        "createdAt": item["createdAt"],
                        "expiresAt": item["expiresAt"],
                        "permissions": { "@type": "Inherit" },
                        "allowedIps": {},
                        "secret": "****"
                    })
                })
                .collect();
            json!({ "accountId": account_id, "list": list, "notFound": [] })
        }
        "x:AppPassword/set" => {
            let mut passwords = state.app_passwords.lock().expect("fake app passwords lock");
            let account_id = arguments["accountId"].as_str().unwrap_or_default();
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                let mut created = serde_json::Map::new();
                for (key, value) in create {
                    let next = passwords.len() + 1;
                    let id = format!("ap{next}");
                    let secret = format!("app_test_secret_{next}");
                    passwords.push(json!({
                        "accountId": account_id,
                        "id": id,
                        "description": value["description"],
                        "createdAt": "2026-12-27T00:00:00Z",
                        "expiresAt": value.get("expiresAt").cloned().unwrap_or(Value::Null),
                        "secret": secret
                    }));
                    created.insert(key.clone(), json!({ "id": id, "secret": secret }));
                }
                json!({ "accountId": account_id, "created": created })
            } else if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                let mut destroyed = Vec::new();
                let mut not_destroyed = serde_json::Map::new();
                for id in destroy {
                    let Some(id) = id.as_str() else { continue };
                    if let Some(position) = passwords
                        .iter()
                        .position(|item| item["accountId"] == account_id && item["id"] == id)
                    {
                        passwords.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(
                            id.to_owned(),
                            json!({ "type": "notFound", "description": "App password not found." }),
                        );
                    }
                }
                json!({ "accountId": account_id, "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                json!({ "accountId": account_id })
            }
        }
        "x:Log/query" => {
            let logs = state.logs.lock().expect("fake logs lock");
            let search = arguments["filter"]["text"]
                .as_str()
                .map(|value| value.to_ascii_lowercase());
            let level = arguments["filter"]["level"].as_str();
            let limit = arguments["limit"].as_u64().map(|value| value as usize);
            let ids: Vec<Value> = logs
                .iter()
                .filter(|entry| {
                    let matches_search = match &search {
                        Some(search) => {
                            entry["details"]
                                .as_str()
                                .unwrap_or_default()
                                .to_ascii_lowercase()
                                .contains(search)
                                || entry["event"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_ascii_lowercase()
                                    .contains(search)
                        }
                        None => true,
                    };
                    let matches_level = level.is_none_or(|level| entry["level"] == level);
                    matches_search && matches_level
                })
                .take(limit.unwrap_or(usize::MAX))
                .map(|entry| entry["id"].clone())
                .collect();
            json!({ "ids": ids })
        }
        "x:Log/get" => {
            let logs = state.logs.lock().expect("fake logs lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = logs
                .iter()
                .filter(|entry| ids.contains(&entry["id"]))
                .cloned()
                .collect();
            json!({ "list": list, "notFound": [] })
        }
        "x:Action/set" => {
            let mut created = serde_json::Map::new();
            let mut not_created = serde_json::Map::new();
            if let Some(actions) = arguments.get("create").and_then(Value::as_object) {
                for (key, value) in actions {
                    match value.get("@type").and_then(Value::as_str) {
                        Some("ReloadSettings") => {
                            state
                                .reload_count
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            created.insert(key.clone(), json!({ "id": "a1", "warnings": {} }));
                        }
                        Some("ReloadLookupStores") => {
                            state
                                .lookup_reload_count
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            created.insert(key.clone(), json!({ "id": "a2", "warnings": {} }));
                        }
                        _ => {
                            not_created.insert(
                                key.clone(),
                                json!({ "type": "invalidPatch", "description": "Unknown action." }),
                            );
                        }
                    }
                }
            }
            json!({ "created": created, "notCreated": not_created })
        }
        "x:Email/get" => {
            let mut settings = state
                .email_settings
                .lock()
                .expect("fake email settings lock");
            if settings.is_null() {
                *settings = json!({
                    "id": "singleton",
                    "maxMessageSize": 75_000_000,
                    "maxAttachmentSize": 50_000_000,
                    "maxMessages": null
                });
            }
            json!({ "accountId": "b", "list": [settings.clone()], "notFound": [] })
        }
        "x:Email/set" => {
            let mut settings = state
                .email_settings
                .lock()
                .expect("fake email settings lock");
            if settings.is_null() {
                *settings = json!({
                    "id": "singleton",
                    "maxMessageSize": 75_000_000,
                    "maxAttachmentSize": 50_000_000,
                    "maxMessages": null
                });
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object() {
                for (key, value) in patch {
                    settings[key] = value.clone();
                }
            }
            json!({ "accountId": "b", "updated": { "singleton": null } })
        }
        "x:MtaStageRcpt/get" => {
            let mut value = state.stage_rcpt.lock().expect("fake stage rcpt lock");
            if value.is_null() {
                *value = json!({
                    "id": "singleton",
                    "maxRecipients": { "else": "100" }
                });
            }
            json!({ "accountId": "b", "list": [value.clone()], "notFound": [] })
        }
        "x:MtaStageRcpt/set" => {
            let mut value = state.stage_rcpt.lock().expect("fake stage rcpt lock");
            if value.is_null() {
                *value = json!({
                    "id": "singleton",
                    "maxRecipients": { "else": "100" }
                });
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object() {
                for (key, field) in patch {
                    value[key] = field.clone();
                }
            }
            json!({ "accountId": "b", "updated": { "singleton": null } })
        }
        "x:MtaStageData/get" => {
            let mut value = state.stage_data.lock().expect("fake stage data lock");
            if value.is_null() {
                *value = json!({
                    "id": "singleton",
                    "maxMessageSize": { "else": "104857600" }
                });
            }
            json!({ "accountId": "b", "list": [value.clone()], "notFound": [] })
        }
        "x:MtaStageData/set" => {
            let mut value = state.stage_data.lock().expect("fake stage data lock");
            if value.is_null() {
                *value = json!({
                    "id": "singleton",
                    "maxMessageSize": { "else": "104857600" }
                });
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object() {
                for (key, field) in patch {
                    value[key] = field.clone();
                }
            }
            json!({ "accountId": "b", "updated": { "singleton": null } })
        }
        "x:MtaInboundThrottle/query" => {
            let throttles = state
                .inbound_throttles
                .lock()
                .expect("fake inbound throttles lock");
            let ids: Vec<Value> = throttles.iter().map(|item| item["id"].clone()).collect();
            json!({ "accountId": "b", "ids": ids })
        }
        "x:MtaInboundThrottle/get" => {
            let throttles = state
                .inbound_throttles
                .lock()
                .expect("fake inbound throttles lock");
            let ids = arguments.get("ids").and_then(Value::as_array);
            let list: Vec<Value> = throttles
                .iter()
                .filter(|item| ids.is_none_or(|ids| ids.contains(&item["id"])))
                .cloned()
                .collect();
            json!({ "accountId": "b", "list": list, "notFound": [] })
        }
        "x:MtaInboundThrottle/set" => {
            let mut throttles = state
                .inbound_throttles
                .lock()
                .expect("fake inbound throttles lock");
            let mut created = serde_json::Map::new();
            let not_created = serde_json::Map::new();
            let mut updated = serde_json::Map::new();
            let mut not_updated = serde_json::Map::new();
            let mut destroyed = Vec::new();
            let mut not_destroyed = serde_json::Map::new();
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                for (key, value) in create {
                    let next = state
                        .throttle_counter
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1;
                    let id = format!("th{next}");
                    let mut entry = value.clone();
                    entry["id"] = json!(id);
                    throttles.push(entry);
                    created.insert(key.clone(), json!({ "id": id }));
                }
            }
            if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                for (id, patch) in update {
                    if let Some(item) = throttles.iter_mut().find(|item| item["id"] == *id) {
                        if let Some(patch) = patch.as_object() {
                            for (field, value) in patch {
                                if field != "id" {
                                    item[field] = value.clone();
                                }
                            }
                        }
                        updated.insert(id.clone(), Value::Null);
                    } else {
                        not_updated.insert(id.clone(), json!({ "type": "notFound" }));
                    }
                }
            }
            if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                for id in destroy {
                    let Some(id) = id.as_str() else {
                        continue;
                    };
                    if let Some(position) = throttles.iter().position(|item| item["id"] == id) {
                        throttles.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(id.to_owned(), json!({ "type": "notFound" }));
                    }
                }
            }
            json!({
                "accountId": "b",
                "created": created,
                "notCreated": not_created,
                "updated": updated,
                "notUpdated": not_updated,
                "destroyed": destroyed,
                "notDestroyed": not_destroyed
            })
        }
        "x:DataRetention/get" => {
            let mut retention = state
                .data_retention
                .lock()
                .expect("fake data retention lock");
            if retention.is_null() {
                *retention = json!({
                    "id": "singleton",
                    "backupTarget": { "@type": "Disabled" },
                    "backupCompression": "zstd",
                    "backupVerify": "size"
                });
            }
            json!({ "accountId": "b", "list": [retention.clone()], "notFound": [] })
        }
        "x:DataRetention/set" => {
            let mut retention = state
                .data_retention
                .lock()
                .expect("fake data retention lock");
            if retention.is_null() {
                *retention = json!({
                    "id": "singleton",
                    "backupTarget": { "@type": "Disabled" },
                    "backupCompression": "zstd",
                    "backupVerify": "size"
                });
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object() {
                for (key, value) in patch {
                    retention[key] = value.clone();
                }
            }
            json!({ "accountId": "b", "updated": { "singleton": null } })
        }
        "x:Task/set" => {
            let mut created = serde_json::Map::new();
            let mut not_created = serde_json::Map::new();
            let mut destroyed = Vec::new();
            let mut not_destroyed = serde_json::Map::new();
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                for (key, value) in create {
                    if value.get("@type").and_then(Value::as_str) != Some("StoreMaintenance")
                        || value.get("maintenanceType").and_then(Value::as_str) != Some("backup")
                    {
                        not_created.insert(
                            key.clone(),
                            json!({ "type": "invalidPatch", "description": "Unsupported fake task." }),
                        );
                        continue;
                    }
                    let counter = state
                        .backup_counter
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1;
                    let task_id = format!("task{counter}");
                    let forced_failure = state
                        .backup_fail_reason
                        .lock()
                        .expect("fake backup failure lock")
                        .clone();
                    let target = {
                        let retention = state
                            .data_retention
                            .lock()
                            .expect("fake data retention lock");
                        retention["backupTarget"].clone()
                    };
                    let failure_reason = if let Some(reason) = forced_failure {
                        Some(reason)
                    } else {
                        match target.get("@type").and_then(Value::as_str) {
                            Some("FileSystem") => {
                                let path = target
                                    .get("path")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                let backup_name = format!("backup-fake-{counter:06}");
                                let dir = PathBuf::from(path).join(&backup_name);
                                let result = std::fs::create_dir_all(dir.join("data"))
                                    .and_then(|()| {
                                        std::fs::write(
                                            dir.join("manifest.json"),
                                            format!("{{\"name\":\"{backup_name}\"}}"),
                                        )
                                    })
                                    .and_then(|()| {
                                        std::fs::write(dir.join("data/chunk.bin"), [7_u8; 32])
                                    });
                                match result {
                                    Ok(()) => None,
                                    Err(error) => {
                                        Some(format!("fake local backup failed: {error}"))
                                    }
                                }
                            }
                            Some("S3") => {
                                let endpoint = target
                                    .get("region")
                                    .and_then(|region| region.get("url"))
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .trim_end_matches('/')
                                    .to_owned();
                                let bucket = target
                                    .get("bucket")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                let prefix = target
                                    .get("keyPrefix")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                let backup_name = format!("backup-fake-{counter:06}");
                                let manifest_url = format!(
                                    "{endpoint}/{bucket}/{prefix}{backup_name}/manifest.json"
                                );
                                let chunk_url = format!(
                                    "{endpoint}/{bucket}/{prefix}{backup_name}/data/chunk.bin"
                                );
                                let client = reqwest::Client::new();
                                let upload = async {
                                    let manifest = client
                                        .put(&manifest_url)
                                        .header("Authorization", "AWS4-HMAC-SHA256 fake-stalwart")
                                        .header("x-amz-date", "20261228T050000Z")
                                        .header("x-amz-content-sha256", "fake")
                                        .body(format!("{{\"name\":\"{backup_name}\"}}"))
                                        .send()
                                        .await
                                        .map_err(|error| error.to_string())?;
                                    if !manifest.status().is_success() {
                                        return Err(format!("manifest HTTP {}", manifest.status()));
                                    }
                                    let chunk = client
                                        .put(&chunk_url)
                                        .header("Authorization", "AWS4-HMAC-SHA256 fake-stalwart")
                                        .header("x-amz-date", "20261228T050000Z")
                                        .header("x-amz-content-sha256", "fake")
                                        .body(vec![9_u8; 32])
                                        .send()
                                        .await
                                        .map_err(|error| error.to_string())?;
                                    if !chunk.status().is_success() {
                                        return Err(format!("chunk HTTP {}", chunk.status()));
                                    }
                                    Ok::<(), String>(())
                                }
                                .await;
                                upload.err()
                            }
                            _ => Some("Backups are disabled".to_owned()),
                        }
                    };
                    if let Some(reason) = failure_reason {
                        state
                            .backup_tasks
                            .lock()
                            .expect("fake backup tasks lock")
                            .insert(
                                task_id.clone(),
                                json!({
                                    "id": task_id,
                                    "maintenanceType": "backup",
                                    "@type": "StoreMaintenance",
                                    "status": {
                                        "@type": "Failed",
                                        "failedAt": "2026-12-28T05:00:00Z",
                                        "failedAttemptNumber": 1,
                                        "failureReason": reason
                                    }
                                }),
                            );
                    }
                    created.insert(key.clone(), json!({ "id": task_id }));
                }
            }
            if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                let mut tasks = state.backup_tasks.lock().expect("fake backup tasks lock");
                for id in destroy {
                    let Some(id) = id.as_str() else {
                        continue;
                    };
                    if tasks.remove(id).is_some() {
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(id.to_owned(), json!({ "type": "notFound" }));
                    }
                }
            }
            json!({
                "accountId": "b",
                "created": created,
                "notCreated": not_created,
                "destroyed": destroyed,
                "notDestroyed": not_destroyed
            })
        }
        "x:Task/get" => {
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let tasks = state.backup_tasks.lock().expect("fake backup tasks lock");
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                let id_text = id.as_str().unwrap_or_default();
                if let Some(task) = tasks.get(id_text) {
                    list.push(task.clone());
                } else {
                    not_found.push(id);
                }
            }
            json!({ "accountId": "b", "list": list, "notFound": not_found })
        }
        "x:SpamSettings/get" => {
            let settings = state.spam_settings.lock().expect("fake spam settings lock");
            let value = if settings.is_null() {
                json!({
                    "id": "singleton",
                    "enable": true,
                    "scoreSpam": 5.0,
                    "scoreReject": 0.0,
                    "scoreDiscard": 0.0,
                    "trustContacts": true,
                    "trustReplies": true
                })
            } else {
                settings.clone()
            };
            json!({ "accountId": "b", "list": [value], "notFound": [] })
        }
        "x:SpamSettings/set" => {
            let mut settings = state.spam_settings.lock().expect("fake spam settings lock");
            if settings.is_null() {
                *settings = json!({
                    "id": "singleton",
                    "enable": true,
                    "scoreSpam": 5.0,
                    "scoreReject": 0.0,
                    "scoreDiscard": 0.0,
                    "trustContacts": true,
                    "trustReplies": true
                });
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object() {
                for (field, value) in patch {
                    settings[field] = value.clone();
                }
            }
            json!({ "accountId": "b", "updated": { "singleton": null } })
        }
        "x:MemoryLookupKey/set" => {
            let mut keys = state.lookup_keys.lock().expect("fake lookup keys lock");
            let mut created = serde_json::Map::new();
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                for (key, value) in create {
                    let mut next = keys.len() + 1;
                    while keys.iter().any(|entry| entry["id"] == format!("lk{next}")) {
                        next += 1;
                    }
                    let id = format!("lk{next}");
                    let mut entry = value.clone();
                    entry["id"] = json!(id);
                    entry["namespace"] =
                        value.get("namespace").cloned().unwrap_or_else(|| json!(""));
                    entry["key"] = value.get("key").cloned().unwrap_or_else(|| json!(""));
                    entry["isGlobPattern"] =
                        value.get("isGlobPattern").cloned().unwrap_or(json!(false));
                    keys.push(entry);
                    created.insert(key.clone(), json!({ "id": id }));
                }
            }
            let mut destroyed = Vec::new();
            let mut not_destroyed = serde_json::Map::new();
            if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                for id in destroy {
                    let Some(id) = id.as_str() else { continue };
                    if let Some(position) = keys.iter().position(|entry| entry["id"] == id) {
                        keys.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(id.to_owned(), json!({ "type": "notFound" }));
                    }
                }
            }
            json!({
                "created": created,
                "destroyed": destroyed,
                "notDestroyed": not_destroyed
            })
        }
        "x:MtaRoute/query" => {
            let routes = state.routes.lock().expect("fake routes lock");
            let ids: Vec<Value> = routes.iter().map(|route| route["id"].clone()).collect();
            json!({ "ids": ids })
        }
        "x:MtaRoute/get" => {
            let routes = state.routes.lock().expect("fake routes lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = routes
                .iter()
                .filter(|route| ids.contains(&route["id"]))
                .cloned()
                .collect();
            json!({ "list": list })
        }
        "x:MtaRoute/set" => {
            let mut routes = state.routes.lock().expect("fake routes lock");
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                let mut created = serde_json::Map::new();
                for (key, value) in create {
                    let id = format!("rt{}", routes.len() + 1);
                    let mut route = value.clone();
                    route["id"] = json!(id);
                    routes.push(route);
                    created.insert(key.clone(), json!({ "id": id }));
                }
                json!({ "created": created })
            } else if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(route) = routes
                        .iter_mut()
                        .find(|route| route["id"].as_str() == Some(id.as_str()))
                    else {
                        not_updated.insert(
                            id.clone(),
                            json!({ "type": "notFound", "description": "Route not found." }),
                        );
                        continue;
                    };
                    if let (Some(route), Some(patch)) = (route.as_object_mut(), patch.as_object()) {
                        for (field, value) in patch {
                            route.insert(field.clone(), value.clone());
                        }
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                json!({ "updated": updated, "notUpdated": not_updated })
            } else if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                let mut destroyed = Vec::new();
                let mut not_destroyed = serde_json::Map::new();
                for id in destroy {
                    let Some(id) = id.as_str() else { continue };
                    if let Some(position) = routes
                        .iter()
                        .position(|route| route["id"].as_str() == Some(id))
                    {
                        routes.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(
                            id.to_owned(),
                            json!({ "type": "notFound", "description": "Route not found." }),
                        );
                    }
                }
                json!({ "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                json!({ "notCreated": { "r1": { "type": "invalidPatch" } } })
            }
        }
        "x:MtaOutboundStrategy/get" => {
            let strategy = state.outbound_strategy.lock().expect("fake strategy lock");
            let value = if strategy.is_null() {
                default_outbound_strategy()
            } else {
                strategy.clone()
            };
            let mut singleton = value;
            singleton["id"] = json!("singleton");
            json!({ "list": [singleton], "notFound": [] })
        }
        "x:MtaOutboundStrategy/set" => {
            let mut strategy = state.outbound_strategy.lock().expect("fake strategy lock");
            if strategy.is_null() {
                *strategy = default_outbound_strategy();
            }
            if let Some(patch) = arguments["update"]["singleton"].as_object()
                && let Some(target) = strategy.as_object_mut()
            {
                for (field, value) in patch {
                    target.insert(field.clone(), value.clone());
                }
            }
            json!({ "updated": { "singleton": null } })
        }
        "x:QueuedMessage/query" => {
            let queued = state.queued.lock().expect("fake queue lock");
            let search = arguments["filter"]["text"]
                .as_str()
                .map(|value| value.to_ascii_lowercase());
            let ids: Vec<Value> = queued
                .iter()
                .filter(|message| match &search {
                    Some(search) => {
                        message["returnPath"]
                            .as_str()
                            .is_some_and(|value| value.to_ascii_lowercase().contains(search))
                            || message["recipients"].as_object().is_some_and(|recipients| {
                                recipients
                                    .keys()
                                    .any(|address| address.to_ascii_lowercase().contains(search))
                            })
                    }
                    None => true,
                })
                .map(|message| message["id"].clone())
                .collect();
            json!({ "ids": ids })
        }
        "x:QueuedMessage/get" => {
            let queued = state.queued.lock().expect("fake queue lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = queued
                .iter()
                .filter(|message| ids.contains(&message["id"]))
                .cloned()
                .collect();
            json!({ "list": list, "notFound": [] })
        }
        "x:QueuedMessage/set" => {
            let mut queued = state.queued.lock().expect("fake queue lock");
            if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(message) = queued
                        .iter_mut()
                        .find(|message| message["id"].as_str() == Some(id.as_str()))
                    else {
                        not_updated.insert(
                            id.clone(),
                            json!({ "type": "notFound", "description": "Message not found." }),
                        );
                        continue;
                    };
                    if let Some(patch) = patch.as_object() {
                        for (path, value) in patch {
                            if path == "nextRetry" {
                                message["nextRetry"] = value.clone();
                            } else if let Some(rest) = path.strip_prefix("recipients/")
                                && let Some((address, field)) = rest.split_once('/')
                            {
                                message["recipients"][address][field] = value.clone();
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
                    let Some(id) = id.as_str() else { continue };
                    if let Some(position) = queued
                        .iter()
                        .position(|message| message["id"].as_str() == Some(id))
                    {
                        queued.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(
                            id.to_owned(),
                            json!({ "type": "notFound", "description": "Message not found." }),
                        );
                    }
                }
                json!({ "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                json!({})
            }
        }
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
            if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(domain) = domains
                        .iter_mut()
                        .find(|domain| domain["id"].as_str() == Some(id.as_str()))
                    else {
                        not_updated.insert(
                            id.clone(),
                            json!({ "type": "notFound", "description": "Domain not found." }),
                        );
                        continue;
                    };
                    if let Some(patch) = patch.as_object() {
                        for (field, value) in patch {
                            if field == "catchAllAddress" || field == "description" {
                                domain[field] = value.clone();
                            }
                        }
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                json!({ "updated": updated, "notUpdated": not_updated })
            } else {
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
                        "dnsZoneFile": format!(
                            "{name}. IN MX 10 mail.example.test.\n{name}. IN TXT \"v=spf1 mx -all\"\nselector1._domainkey.{name}. IN TXT \"v=DKIM1; k=ed25519; p=test\""
                        )
                    }));
                    json!({ "created": { "new1": { "id": id } } })
                }
            }
        }
        "x:DkimSignature/query" => {
            let signatures = state
                .dkim_signatures
                .lock()
                .expect("fake DKIM signatures lock");
            let ids: Vec<Value> = signatures.iter().map(|item| item["id"].clone()).collect();
            json!({ "ids": ids })
        }
        "x:DkimSignature/get" => {
            let signatures = state
                .dkim_signatures
                .lock()
                .expect("fake DKIM signatures lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let properties = arguments.get("properties").and_then(Value::as_array);
            let list: Vec<Value> = signatures
                .iter()
                .filter(|item| ids.contains(&item["id"]))
                .map(|item| {
                    if let Some(properties) = properties {
                        let mut projected = serde_json::Map::new();
                        for property in properties {
                            let Some(name) = property.as_str() else {
                                continue;
                            };
                            if let Some(value) = item.get(name) {
                                projected.insert(name.to_owned(), value.clone());
                            }
                        }
                        Value::Object(projected)
                    } else {
                        item.clone()
                    }
                })
                .collect();
            json!({ "list": list, "notFound": [] })
        }
        "x:DkimSignature/set" => {
            if let Some(create) = arguments.get("create").and_then(Value::as_object) {
                let mut signatures = state
                    .dkim_signatures
                    .lock()
                    .expect("fake DKIM signatures lock");
                let mut created = serde_json::Map::new();
                for (key, value) in create {
                    let counter = state
                        .dkim_counter
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1;
                    let id = format!("dk{counter}");
                    let mut signature = value.clone();
                    signature["id"] = json!(id);
                    if signature.get("stage").is_none() {
                        signature["stage"] = json!("active");
                    }
                    signature["createdAt"] = json!("2026-12-31T00:00:00Z");
                    signatures.push(signature);
                    created.insert(key.clone(), json!({ "id": id }));
                }
                drop(signatures);
                refresh_fake_dkim_zone(&state);
                json!({ "created": created })
            } else if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut signatures = state
                    .dkim_signatures
                    .lock()
                    .expect("fake DKIM signatures lock");
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(signature) = signatures
                        .iter_mut()
                        .find(|item| item["id"].as_str() == Some(id.as_str()))
                    else {
                        not_updated.insert(
                            id.clone(),
                            json!({ "type": "notFound", "description": "DKIM signature not found." }),
                        );
                        continue;
                    };
                    if let (Some(signature), Some(patch)) =
                        (signature.as_object_mut(), patch.as_object())
                    {
                        for (field, value) in patch {
                            signature.insert(field.clone(), value.clone());
                        }
                    }
                    updated.insert(id.clone(), Value::Null);
                }
                drop(signatures);
                refresh_fake_dkim_zone(&state);
                json!({ "updated": updated, "notUpdated": not_updated })
            } else if let Some(destroy) = arguments.get("destroy").and_then(Value::as_array) {
                let mut signatures = state
                    .dkim_signatures
                    .lock()
                    .expect("fake DKIM signatures lock");
                let mut destroyed = Vec::new();
                let mut not_destroyed = serde_json::Map::new();
                for id in destroy {
                    let Some(id) = id.as_str() else {
                        continue;
                    };
                    if let Some(position) = signatures
                        .iter()
                        .position(|item| item["id"].as_str() == Some(id))
                    {
                        signatures.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(
                            id.to_owned(),
                            json!({ "type": "notFound", "description": "DKIM signature not found." }),
                        );
                    }
                }
                drop(signatures);
                refresh_fake_dkim_zone(&state);
                json!({ "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                json!({})
            }
        }
        "x:MailingList/query" => {
            let lists = state.mailing_lists.lock().expect("fake lists lock");
            let ids: Vec<Value> = lists.iter().map(|list| list["id"].clone()).collect();
            json!({ "ids": ids })
        }
        "x:MailingList/get" => {
            let lists = state.mailing_lists.lock().expect("fake lists lock");
            let ids = arguments["ids"].as_array().cloned().unwrap_or_default();
            let list: Vec<Value> = lists
                .iter()
                .filter(|list| ids.contains(&list["id"]))
                .cloned()
                .collect();
            json!({ "list": list })
        }
        "x:MailingList/set" => {
            let mut lists = state.mailing_lists.lock().expect("fake lists lock");
            let domains = state.domains.lock().expect("fake domains lock");
            if let Some(update) = arguments.get("update").and_then(Value::as_object) {
                let mut updated = serde_json::Map::new();
                let mut not_updated = serde_json::Map::new();
                for (id, patch) in update {
                    let Some(list) = lists
                        .iter_mut()
                        .find(|list| list["id"].as_str() == Some(id.as_str()))
                    else {
                        not_updated.insert(
                            id.clone(),
                            json!({ "type": "notFound", "description": "Mailing list not found." }),
                        );
                        continue;
                    };
                    if let Some(patch) = patch.as_object() {
                        for (field, value) in patch {
                            if field == "description" || field == "recipients" {
                                list[field] = value.clone();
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
                    if let Some(position) = lists
                        .iter()
                        .position(|list| list["id"].as_str() == Some(id))
                    {
                        lists.remove(position);
                        destroyed.push(json!(id));
                    } else {
                        not_destroyed.insert(
                            id.to_owned(),
                            json!({ "type": "notFound", "description": "Mailing list not found." }),
                        );
                    }
                }
                json!({ "destroyed": destroyed, "notDestroyed": not_destroyed })
            } else {
                let new_list = &arguments["create"]["m1"];
                let name = new_list["name"].as_str().unwrap_or_default();
                let domain_id = new_list["domainId"].as_str().unwrap_or_default();
                let domain_name = domains
                    .iter()
                    .find(|domain| domain["id"] == domain_id)
                    .and_then(|domain| domain["name"].as_str());
                if let Some(domain_name) = domain_name {
                    if lists
                        .iter()
                        .any(|list| list["name"] == name && list["domainId"] == domain_id)
                    {
                        json!({
                            "notCreated": {
                                "m1": {
                                    "type": "invalidProperties",
                                    "description": "A mailing list with this name already exists."
                                }
                            }
                        })
                    } else {
                        let id = format!("ml{}", lists.len() + 1);
                        let email = format!("{name}@{domain_name}");
                        lists.push(json!({
                            "id": id,
                            "name": name,
                            "domainId": domain_id,
                            "emailAddress": email,
                            "description": new_list.get("description").cloned().unwrap_or(Value::Null),
                            "recipients": new_list["recipients"].clone(),
                            "aliases": {}
                        }));
                        json!({ "created": { "m1": { "id": id } } })
                    }
                } else {
                    json!({
                        "notCreated": {
                            "m1": {
                                "type": "invalidProperties",
                                "description": "Domain does not exist."
                            }
                        }
                    })
                }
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
                            } else if path == "quotas/maxAppPasswords" {
                                mailbox["quotas"]["maxAppPasswords"] = value.clone();
                            } else if path == "description" {
                                mailbox["description"] = value.clone();
                            } else if let Some(key) = path.strip_prefix("aliases/") {
                                if !mailbox["aliases"].is_object() {
                                    mailbox["aliases"] = json!({});
                                }
                                if value.is_null() {
                                    if let Some(aliases) = mailbox["aliases"].as_object_mut() {
                                        aliases.remove(key);
                                    }
                                } else {
                                    mailbox["aliases"][key] = value.clone();
                                }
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
                            "aliases": {},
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

async fn fake_jmap_session(
    AxumState(state): AxumState<FakeStalwart>,
    headers: HeaderMap,
) -> (StatusCode, AxumJson<Value>) {
    use base64::Engine as _;

    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|value| {
            let (user, password) = value.split_once(':')?;
            let user = user.to_owned();
            let password = password.to_owned();
            let mailboxes = state.mailboxes.lock().expect("fake mailboxes lock");
            mailboxes
                .iter()
                .any(|mailbox| {
                    mailbox["emailAddress"]
                        .as_str()
                        .is_some_and(|email| email.eq_ignore_ascii_case(&user))
                        && mailbox["credentials"]
                            .as_object()
                            .is_some_and(|credentials| {
                                credentials.values().any(|credential| {
                                    credential["@type"] == "Password"
                                        && credential["secret"].as_str() == Some(password.as_str())
                                })
                            })
                })
                .then_some(user)
        });
    match authorized {
        Some(user) => (
            StatusCode::OK,
            AxumJson(json!({ "username": user, "accounts": {} })),
        ),
        None => (
            StatusCode::UNAUTHORIZED,
            AxumJson(json!({ "title": "Unauthorized" })),
        ),
    }
}

async fn fake_jmap_download(
    AxumState(state): AxumState<FakeStalwart>,
    headers: HeaderMap,
    axum::extract::Path((_account, blob, _name)): axum::extract::Path<(String, String, String)>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    if !fake_basic_matches(&headers, &state) {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Vec::new());
    }
    let (content_type, bytes) =
        if blob == "attachment_blob_1" || blob.starts_with("draft_attachment_") {
            ("text/plain", b"attachment body".to_vec())
        } else {
            let blobs = state.blobs.lock().expect("fake blobs lock");
            let Some((_, raw)) = blobs.iter().find(|(id, _)| id == &blob) else {
                return (StatusCode::NOT_FOUND, HeaderMap::new(), Vec::new());
            };
            ("message/rfc822", raw.as_bytes().to_vec())
        };
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_str(content_type)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("application/octet-stream")),
    );
    (StatusCode::OK, response_headers, bytes)
}

async fn fake_jmap_upload(
    AxumState(state): AxumState<FakeStalwart>,
    headers: HeaderMap,
    axum::extract::Path(_account): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> (StatusCode, AxumJson<Value>) {
    if !fake_basic_matches(&headers, &state) {
        return (
            StatusCode::UNAUTHORIZED,
            AxumJson(json!({ "title": "Unauthorized" })),
        );
    }
    let mut blobs = state.blobs.lock().expect("fake blobs lock");
    let id = format!("upload_blob_{}", blobs.len() + 1);
    blobs.push((id.clone(), String::from_utf8_lossy(&body).into_owned()));
    (
        StatusCode::OK,
        AxumJson(json!({
            "accountId": "u1",
            "blobId": id,
            "type": "application/sieve",
            "size": body.len()
        })),
    )
}

async fn spawn_fake_stalwart_with_state() -> (String, FakeStalwart) {
    let fake = FakeStalwart::default();
    let fake_router = Router::new()
        .route("/jmap/", post(fake_jmap))
        .route("/jmap/session", axum::routing::get(fake_jmap_session))
        .route(
            "/jmap/download/{account}/{blob}/{name}",
            axum::routing::get(fake_jmap_download),
        )
        .route(
            "/jmap/upload/{account}/",
            axum::routing::post(fake_jmap_upload),
        )
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake Stalwart should bind");
    let address = listener.local_addr().expect("fake Stalwart address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, fake_router).await;
    });
    (format!("http://{address}"), fake)
}

async fn spawn_fake_stalwart() -> String {
    spawn_fake_stalwart_with_state().await.0
}

#[derive(Clone, Default)]
struct FakeWebhook {
    payloads: Arc<Mutex<Vec<Value>>>,
    raw_bodies: Arc<Mutex<Vec<String>>>,
    signatures: Arc<Mutex<Vec<Option<String>>>>,
    events: Arc<Mutex<Vec<Option<String>>>>,
    fail_remaining: Arc<std::sync::atomic::AtomicUsize>,
    redirect: Arc<std::sync::atomic::AtomicBool>,
}

async fn fake_webhook_handler(
    AxumState(state): AxumState<FakeWebhook>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let payload: Value = serde_json::from_slice(&body).expect("webhook body should be JSON");
    state
        .raw_bodies
        .lock()
        .expect("fake webhook raw body lock")
        .push(String::from_utf8_lossy(&body).into_owned());
    state
        .payloads
        .lock()
        .expect("fake webhook payload lock")
        .push(payload);
    state
        .signatures
        .lock()
        .expect("fake webhook signature lock")
        .push(
            headers
                .get("x-dmail-signature")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        );
    state.events.lock().expect("fake webhook event lock").push(
        headers
            .get("x-dmail-event")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    );
    if state.redirect.load(std::sync::atomic::Ordering::SeqCst) {
        return (
            StatusCode::FOUND,
            [(header::LOCATION, "http://127.0.0.1:1/redirected")],
            "redirect",
        )
            .into_response();
    }
    let remaining = state
        .fail_remaining
        .load(std::sync::atomic::Ordering::SeqCst);
    if remaining > 0
        && state
            .fail_remaining
            .compare_exchange(
                remaining,
                remaining - 1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, "temporary failure").into_response();
    }
    (StatusCode::OK, "ok").into_response()
}

async fn spawn_fake_webhook() -> (String, FakeWebhook) {
    let fake = FakeWebhook::default();
    let router = Router::new()
        .route("/hook", post(fake_webhook_handler))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake webhook should bind");
    let address = listener.local_addr().expect("fake webhook address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (
        format!("http://{address}/hook"),
        FakeWebhook {
            payloads: fake.payloads,
            raw_bodies: fake.raw_bodies,
            signatures: fake.signatures,
            events: fake.events,
            fail_remaining: fake.fail_remaining,
            redirect: fake.redirect,
        },
    )
}

#[derive(Clone, Default)]
struct FakeSmtp {
    messages: Arc<Mutex<Vec<String>>>,
}

async fn fake_smtp_write(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    line: &str,
) -> std::io::Result<()> {
    writer.write_all(format!("{line}\r\n").as_bytes()).await?;
    writer.flush().await
}

async fn spawn_fake_smtp() -> (String, u16, FakeSmtp) {
    let fake = FakeSmtp::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake SMTP should bind");
    let address = listener.local_addr().expect("fake SMTP address");
    let state = fake.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                if fake_smtp_write(&mut writer, "220 fake-smtp ESMTP ready")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(read) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if read == 0 {
                        break;
                    }
                    let command = line.trim_end_matches(['\r', '\n']).to_owned();
                    let upper = command.to_ascii_uppercase();
                    if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                        let _ = fake_smtp_write(&mut writer, "250-fake-smtp").await;
                        let _ = fake_smtp_write(&mut writer, "250 SIZE 20971520").await;
                    } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
                        let _ = fake_smtp_write(&mut writer, "250 OK").await;
                    } else if upper == "DATA" {
                        let _ = fake_smtp_write(&mut writer, "354 End data with <CR><LF>.<CR><LF>")
                            .await;
                        let mut message = String::new();
                        loop {
                            let mut data_line = String::new();
                            let Ok(read) = reader.read_line(&mut data_line).await else {
                                return;
                            };
                            if read == 0 {
                                return;
                            }
                            if data_line.trim_end_matches(['\r', '\n']) == "." {
                                break;
                            }
                            message.push_str(&data_line);
                        }
                        state
                            .messages
                            .lock()
                            .expect("fake SMTP messages lock")
                            .push(message);
                        let _ = fake_smtp_write(&mut writer, "250 OK queued").await;
                    } else if upper == "QUIT" {
                        let _ = fake_smtp_write(&mut writer, "221 Bye").await;
                        break;
                    } else {
                        let _ = fake_smtp_write(&mut writer, "250 OK").await;
                    }
                }
            });
        }
    });
    (address.ip().to_string(), address.port(), fake)
}

#[derive(Clone, Default)]
struct FakeS3 {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<String>>>,
    auth_headers: Arc<Mutex<Vec<String>>>,
}

fn parse_query_value(query: &str, wanted: &str) -> Option<String> {
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == wanted {
            return Some(
                urlencoding::decode(value)
                    .map(|value| value.into_owned())
                    .unwrap_or_else(|_| value.to_owned()),
            );
        }
    }
    None
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn fake_s3_handler(
    AxumState(state): AxumState<FakeS3>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let has_amz_headers =
        headers.contains_key("x-amz-date") && headers.contains_key("x-amz-content-sha256");
    state
        .requests
        .lock()
        .expect("fake S3 requests lock")
        .push(format!("{method} {}", uri.path()));
    if !authorization.starts_with("AWS4-HMAC-SHA256") || !has_amz_headers {
        return (
            StatusCode::FORBIDDEN,
            [("content-type", "application/xml")],
            "<Error><Code>AccessDenied</Code><Message>Signature required</Message></Error>",
        )
            .into_response();
    }
    state
        .auth_headers
        .lock()
        .expect("fake S3 auth lock")
        .push(authorization);

    let path = uri.path().trim_start_matches('/');
    let (bucket, raw_key) = path.split_once('/').unwrap_or((path, ""));
    let key = urlencoding::decode(raw_key)
        .map(|value| value.into_owned())
        .unwrap_or_else(|_| raw_key.to_owned());
    let query = uri.query().unwrap_or_default();

    match method {
        Method::GET if key.is_empty() => {
            let prefix = parse_query_value(query, "prefix").unwrap_or_default();
            let delimiter = parse_query_value(query, "delimiter");
            let objects = state.objects.lock().expect("fake S3 objects lock");
            let bucket_prefix = format!("{bucket}/");
            let mut keys: Vec<&str> = objects
                .keys()
                .filter_map(|full_key| full_key.strip_prefix(&bucket_prefix))
                .filter(|key| key.starts_with(&prefix))
                .collect();
            keys.sort();
            let mut leftovers = HashSet::new();
            let mut contents = Vec::new();
            for key in keys {
                if let Some(delimiter) = delimiter.as_deref() {
                    let remainder = &key[prefix.len()..];
                    if let Some(index) = remainder.find(delimiter) {
                        let boundary = prefix.len() + index + delimiter.len();
                        leftovers.insert(key[..boundary].to_owned());
                        continue;
                    }
                }
                contents.push(key.to_owned());
            }
            let mut xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>",
                xml_escape(bucket),
                xml_escape(&prefix),
                contents.len()
            );
            for key in contents {
                let full_key = format!("{bucket}/{key}");
                let size = objects.get(&full_key).map_or(0, Vec::len);
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{size}</Size></Contents>",
                    xml_escape(&key)
                ));
            }
            let mut prefixes: Vec<String> = leftovers.into_iter().collect();
            prefixes.sort();
            for prefix in prefixes {
                xml.push_str(&format!(
                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                    xml_escape(&prefix)
                ));
            }
            xml.push_str("</ListBucketResult>");
            (StatusCode::OK, [("content-type", "application/xml")], xml).into_response()
        }
        Method::PUT if !key.is_empty() => {
            state
                .objects
                .lock()
                .expect("fake S3 objects lock")
                .insert(format!("{bucket}/{key}"), body.to_vec());
            (StatusCode::OK, [("etag", "\"fake\"")], "").into_response()
        }
        Method::DELETE if !key.is_empty() => {
            state
                .objects
                .lock()
                .expect("fake S3 objects lock")
                .remove(&format!("{bucket}/{key}"));
            StatusCode::NO_CONTENT.into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            [("content-type", "application/xml")],
            "<Error><Code>NoSuchKey</Code><Message>Not found</Message></Error>",
        )
            .into_response(),
    }
}

async fn spawn_fake_s3() -> (String, FakeS3) {
    let fake = FakeS3::default();
    let router = Router::new()
        .fallback(fake_s3_handler)
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake S3 should bind");
    let address = listener.local_addr().expect("fake S3 address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{address}"), fake)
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

    let no_engine_dns = unconfigured
        .send_csrf(Method::POST, "/api/v1/admin/domains/d1/dns-check", None)
        .await;
    assert_eq!(no_engine_dns.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(no_engine_dns.json["code"], "stalwart_not_configured");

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
async fn domain_dns_check_reports_public_records_and_audits() {
    let stalwart_url = spawn_fake_stalwart().await;
    let dns_address = spawn_fake_dns().await;
    let settings = DoctorSettings {
        mail_hostname: Some("mail.example.com".to_owned()),
        dns_server: Some(dns_address.to_string()),
    };
    let mut app = TestApp::with_stalwart_and_doctor(&stalwart_url, settings).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/admin/domains/d1/dns-check",
            None,
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let checked = app
        .send_csrf(Method::POST, "/api/v1/admin/domains/d1/dns-check", None)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{:?}", checked.json);
    assert_eq!(checked.json["domain_id"], "d1");
    assert_eq!(checked.json["domain"], "example.com");
    assert_eq!(checked.json["summary"]["status"], "ok");
    assert_eq!(checked.json["summary"]["ok"], 14);
    assert_eq!(checked.json["summary"]["warning"], 0);
    assert_eq!(checked.json["summary"]["error"], 0);
    assert_eq!(checked.json["summary"]["skipped"], 1);
    assert!(
        checked.json["generated_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );
    let checks = checked.json["checks"].as_array().expect("DNS checks array");
    for id in [
        "dns.mx.example.com",
        "dns.spf.example.com",
        "dns.dmarc.example.com",
        "dns.dkim.example.com",
        "dns.host.mail.example.com",
        "dns.ptr.v4.mail.example.com",
        "dns.cname.autoconfig.example.com",
        "dns.cname.autodiscover.example.com",
        "dns.srv.imap.example.com",
        "dns.srv.imaps.example.com",
        "dns.srv.submission.example.com",
        "dns.srv.submissions.example.com",
        "dns.srv.smtps.example.com",
        "dns.srv.autodiscover.example.com",
    ] {
        let check = checks
            .iter()
            .find(|check| check["id"] == id)
            .unwrap_or_else(|| panic!("missing DNS check {id}"));
        assert_eq!(check["status"], "ok", "{check:?}");
    }
    let ptr_v6 = checks
        .iter()
        .find(|check| check["id"] == "dns.ptr.v6.mail.example.com")
        .expect("IPv6 PTR check");
    assert_eq!(ptr_v6["status"], "skipped");
    assert!(!checked.json.to_string().contains("stalwart-test-token"));

    let audit = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=dns_checked&limit=5",
            None,
            &[],
        )
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert_eq!(audit.json["total"], 1);
    let entry = &audit.json["items"][0];
    assert_eq!(entry["action"], "domain.dns_checked");
    assert_eq!(entry["actor_type"], "admin");
    assert_eq!(entry["target_type"], "domain");
    assert_eq!(entry["target_id"], "d1");
    let metadata: Value = serde_json::from_str(entry["metadata"].as_str().expect("audit metadata"))
        .expect("valid metadata JSON");
    assert_eq!(metadata["domain"], "example.com");
    assert_eq!(metadata["status"], "ok");
    assert_eq!(metadata["ok"], 14);
    assert_eq!(metadata["warning"], 0);
    assert_eq!(metadata["error"], 0);
    assert_eq!(metadata["skipped"], 1);

    let missing = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains/missing/dns-check",
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.json["code"], "domain_not_found");
}

#[tokio::test]
async fn domain_dkim_rotation_replaces_active_keys_and_audits() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let created = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);

    {
        let mut signatures = fake
            .dkim_signatures
            .lock()
            .expect("fake DKIM signatures lock");
        signatures.extend([
            json!({
                "id": "old-rsa",
                "selector": "old-rsa-selector",
                "domainId": "d1",
                "@type": "Dkim1RsaSha256",
                "stage": "active",
                "privateKey": { "@type": "Text", "secret": "old-secret" }
            }),
            json!({
                "id": "old-ed",
                "selector": "old-ed-selector",
                "domainId": "d1",
                "@type": "Dkim1Ed25519Sha256",
                "stage": "active",
                "privateKey": { "@type": "Text", "secret": "old-secret" }
            }),
            json!({
                "id": "prior-ret",
                "selector": "prior-ret-selector",
                "domainId": "d1",
                "@type": "Dkim1RsaSha256",
                "stage": "retiring",
                "privateKey": { "@type": "Text", "secret": "old-secret" }
            }),
            json!({
                "id": "prior-gone",
                "selector": "prior-gone-selector",
                "domainId": "d1",
                "@type": "Dkim1Ed25519Sha256",
                "stage": "retired",
                "privateKey": { "@type": "Text", "secret": "old-secret" }
            }),
        ]);
    }
    let reloads_before = fake.reload_count.load(std::sync::atomic::Ordering::SeqCst);

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/admin/domains/d1/dkim/rotate",
            None,
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let rotated = app
        .send_csrf(Method::POST, "/api/v1/admin/domains/d1/dkim/rotate", None)
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.json);
    assert_eq!(rotated.json["domain"]["id"], "d1");
    assert_eq!(rotated.json["new_keys"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        rotated.json["retiring_keys"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(rotated.json["removed_keys"], 2);

    let new_keys = rotated.json["new_keys"]
        .as_array()
        .expect("new DKIM keys array");
    let mut key_types: Vec<&str> = new_keys
        .iter()
        .filter_map(|key| key["key_type"].as_str())
        .collect();
    key_types.sort_unstable();
    assert_eq!(key_types, vec!["Dkim1Ed25519Sha256", "Dkim1RsaSha256"]);
    let mut new_selectors: Vec<&str> = new_keys
        .iter()
        .filter_map(|key| key["selector"].as_str())
        .collect();
    new_selectors.sort_unstable();
    assert_eq!(new_selectors.len(), 2);
    assert!(new_selectors[0].starts_with("dmail-ed25519-"));
    assert!(new_selectors[1].starts_with("dmail-rsa-"));
    assert!(new_keys.iter().all(|key| key["stage"] == "active"));

    let retiring = rotated.json["retiring_keys"]
        .as_array()
        .expect("retiring DKIM keys array");
    assert_eq!(retiring.len(), 2);
    assert!(retiring.iter().all(|key| key["stage"] == "retiring"));
    let mut retiring_selectors: Vec<&str> = retiring
        .iter()
        .filter_map(|key| key["selector"].as_str())
        .collect();
    retiring_selectors.sort_unstable();
    assert_eq!(
        retiring_selectors,
        vec!["old-ed-selector", "old-rsa-selector"]
    );

    let zone = rotated.json["domain"]["dns_zone_file"]
        .as_str()
        .expect("zone file");
    for selector in &new_selectors {
        assert!(zone.contains(*selector), "zone missing {selector}: {zone}");
    }
    assert!(zone.contains("old-ed-selector"));
    assert!(zone.contains("old-rsa-selector"));
    assert!(!zone.contains("prior-ret-selector"));
    assert!(!zone.contains("prior-gone-selector"));
    assert!(!rotated.json.to_string().contains("PRIVATE KEY"));
    assert!(!rotated.json.to_string().contains("old-secret"));
    assert_eq!(
        fake.reload_count.load(std::sync::atomic::Ordering::SeqCst),
        reloads_before + 1
    );

    {
        let signatures = fake
            .dkim_signatures
            .lock()
            .expect("fake DKIM signatures lock");
        assert_eq!(signatures.len(), 4);
        for selector in &new_selectors {
            let stored = signatures
                .iter()
                .find(|signature| signature["selector"] == *selector)
                .unwrap_or_else(|| panic!("missing stored DKIM key {selector}"));
            assert_eq!(stored["stage"], "active");
            assert!(
                stored["privateKey"]["secret"]
                    .as_str()
                    .is_some_and(|secret| secret.contains("BEGIN PRIVATE KEY"))
            );
        }
    }

    let audit = app
        .send(
            Method::GET,
            "/api/v1/admin/audit-logs?search=dkim_rotated&limit=5",
            None,
            &[],
        )
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    assert_eq!(audit.json["total"], 1);
    let entry = &audit.json["items"][0];
    assert_eq!(entry["action"], "domain.dkim_rotated");
    assert_eq!(entry["actor_type"], "admin");
    assert_eq!(entry["target_type"], "domain");
    assert_eq!(entry["target_id"], "d1");
    let metadata_text = entry["metadata"].as_str().expect("audit metadata");
    assert!(!metadata_text.contains("PRIVATE KEY"));
    assert!(!metadata_text.contains("old-secret"));
    let metadata: Value = serde_json::from_str(metadata_text).expect("valid audit metadata");
    assert_eq!(metadata["domain"], "example.com");
    assert_eq!(metadata["key_types"].as_array().map(Vec::len), Some(2));
    assert_eq!(metadata["retiring_count"], 2);
    assert_eq!(metadata["removed_count"], 2);

    let missing = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains/missing/dkim/rotate",
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.json["code"], "domain_not_found");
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

#[tokio::test]
async fn aliases_catch_all_and_mailing_lists_are_managed_through_stalwart() {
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
    let mailbox = app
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
    assert_eq!(mailbox.status, StatusCode::CREATED);
    assert_eq!(mailbox.json["aliases"].as_array().map(Vec::len), Some(0));

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/admin/mailboxes/u1/aliases",
            Some(json!({ "name": "sales", "domain_id": "d1" })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);

    let invalid_alias = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes/u1/aliases",
            Some(json!({ "name": "Sales Team", "domain_id": "d1" })),
        )
        .await;
    assert_eq!(invalid_alias.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid_alias.json["code"], "validation_error");

    let sales = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes/u1/aliases",
            Some(json!({
                "name": " Sales ",
                "domain_id": "d1",
                "description": "Sales team"
            })),
        )
        .await;
    assert_eq!(sales.status, StatusCode::CREATED, "{:?}", sales.json);
    assert_eq!(sales.json["id"], "u1");
    assert_eq!(sales.json["aliases"].as_array().map(Vec::len), Some(1));
    assert_eq!(sales.json["aliases"][0]["key"], "0");
    assert_eq!(sales.json["aliases"][0]["name"], "sales");
    assert_eq!(sales.json["aliases"][0]["domain_id"], "d1");
    assert_eq!(sales.json["aliases"][0]["description"], "Sales team");
    assert_eq!(sales.json["aliases"][0]["enabled"], true);

    let duplicate_alias = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes/u1/aliases",
            Some(json!({ "name": "sales", "domain_id": "d1" })),
        )
        .await;
    assert_eq!(duplicate_alias.status, StatusCode::CONFLICT);
    assert_eq!(duplicate_alias.json["code"], "stalwart_rejected");

    let support = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes/u1/aliases",
            Some(json!({ "name": "support", "domain_id": "d1" })),
        )
        .await;
    assert_eq!(support.status, StatusCode::CREATED);
    assert_eq!(support.json["aliases"].as_array().map(Vec::len), Some(2));

    let delete_missing_alias = app
        .send_csrf(
            Method::DELETE,
            "/api/v1/admin/mailboxes/u1/aliases/99",
            None,
        )
        .await;
    assert_eq!(delete_missing_alias.status, StatusCode::CONFLICT);

    let remaining = app
        .send_csrf(Method::DELETE, "/api/v1/admin/mailboxes/u1/aliases/0", None)
        .await;
    assert_eq!(remaining.status, StatusCode::OK, "{:?}", remaining.json);
    assert_eq!(remaining.json["aliases"].as_array().map(Vec::len), Some(1));
    assert_eq!(remaining.json["aliases"][0]["name"], "support");

    let invalid_catch_all = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/domains/d1/catch-all",
            Some(json!({ "address": "not-an-address" })),
        )
        .await;
    assert_eq!(invalid_catch_all.status, StatusCode::BAD_REQUEST);

    let catch_all = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/domains/d1/catch-all",
            Some(json!({ "address": " Bounces@Example.COM " })),
        )
        .await;
    assert_eq!(catch_all.status, StatusCode::OK, "{:?}", catch_all.json);
    assert_eq!(catch_all.json["catch_all"], "bounces@example.com");

    let cleared = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/domains/d1/catch-all",
            Some(json!({ "address": null })),
        )
        .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert_eq!(cleared.json["catch_all"], Value::Null);

    let missing_domain = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/domains/missing/catch-all",
            Some(json!({ "address": "bounces@example.com" })),
        )
        .await;
    assert_eq!(missing_domain.status, StatusCode::CONFLICT);

    let no_recipients = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailing-lists",
            Some(json!({
                "name": "team",
                "domain_id": "d1",
                "recipients": []
            })),
        )
        .await;
    assert_eq!(no_recipients.status, StatusCode::BAD_REQUEST);
    assert_eq!(no_recipients.json["code"], "validation_error");

    let bad_recipient = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailing-lists",
            Some(json!({
                "name": "team",
                "domain_id": "d1",
                "recipients": ["alice@example.com", "not a recipient"]
            })),
        )
        .await;
    assert_eq!(bad_recipient.status, StatusCode::BAD_REQUEST);

    let team = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailing-lists",
            Some(json!({
                "name": " Team ",
                "domain_id": "d1",
                "description": "Team distribution",
                "recipients": [
                    "ALICE@example.com",
                    "alice@example.com",
                    "partner@external.test"
                ]
            })),
        )
        .await;
    assert_eq!(team.status, StatusCode::CREATED, "{:?}", team.json);
    assert_eq!(team.json["id"], "ml1");
    assert_eq!(team.json["email"], "team@example.com");
    assert_eq!(team.json["description"], "Team distribution");
    assert_eq!(
        team.json["recipients"],
        json!(["alice@example.com", "partner@external.test"])
    );

    let duplicate_list = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailing-lists",
            Some(json!({
                "name": "team",
                "domain_id": "d1",
                "recipients": ["alice@example.com"]
            })),
        )
        .await;
    assert_eq!(duplicate_list.status, StatusCode::CONFLICT);
    assert_eq!(duplicate_list.json["code"], "stalwart_rejected");

    let lists = app
        .send(Method::GET, "/api/v1/admin/mailing-lists", None, &[])
        .await;
    assert_eq!(lists.status, StatusCode::OK);
    assert_eq!(lists.json["items"].as_array().map(Vec::len), Some(1));

    let empty_update = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailing-lists/ml1",
            Some(json!({})),
        )
        .await;
    assert_eq!(empty_update.status, StatusCode::BAD_REQUEST);

    let updated = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailing-lists/ml1",
            Some(json!({
                "description": "  ",
                "recipients": ["carol@example.com", "alice@example.com"]
            })),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["description"], Value::Null);
    assert_eq!(
        updated.json["recipients"],
        json!(["alice@example.com", "carol@example.com"])
    );

    let deleted_list = app
        .send_csrf(Method::DELETE, "/api/v1/admin/mailing-lists/ml1", None)
        .await;
    assert_eq!(deleted_list.status, StatusCode::NO_CONTENT);
    let empty_lists = app
        .send(Method::GET, "/api/v1/admin/mailing-lists", None, &[])
        .await;
    assert_eq!(empty_lists.json["items"].as_array().map(Vec::len), Some(0));

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    assert_eq!(audit.status, StatusCode::OK);
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .expect("audit items")
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    for expected in [
        "mailbox.alias_created",
        "mailbox.alias_deleted",
        "domain.catch_all_updated",
        "mailing_list.created",
        "mailing_list.updated",
        "mailing_list.deleted",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action {expected}"
        );
    }
    assert!(!audit.json.to_string().contains("mailbox password 123"));
    assert!(!audit.json.to_string().contains("stalwart-test-token"));
}

async fn spawn_fake_dns() -> std::net::SocketAddr {
    use tokio::net::UdpSocket;

    fn encode_name(name: &str, out: &mut Vec<u8>) {
        for label in name.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    fn build_response(query: &[u8]) -> Vec<u8> {
        if query.len() < 12 {
            return Vec::new();
        }
        let mut offset = 12;
        let mut labels = Vec::new();
        while offset < query.len() {
            let length = usize::from(query[offset]);
            offset += 1;
            if length == 0 {
                break;
            }
            if offset + length > query.len() {
                return Vec::new();
            }
            labels.push(String::from_utf8_lossy(&query[offset..offset + length]).into_owned());
            offset += length;
        }
        let name = labels.join(".").to_ascii_lowercase();
        if offset + 4 > query.len() {
            return Vec::new();
        }
        let qtype = u16::from_be_bytes([query[offset], query[offset + 1]]);
        let question_end = offset + 4;
        let question = &query[12..question_end];

        let mut rdata = Vec::new();
        let mut rtype = qtype;
        let mut rcode = 0u8;
        match (name.as_str(), qtype) {
            ("mail.example.com", 1) => {
                rtype = 1;
                rdata.extend_from_slice(&[127, 0, 0, 1]);
            }
            ("example.com", 15) => {
                rtype = 15;
                rdata.extend_from_slice(&10u16.to_be_bytes());
                encode_name("mail.example.com", &mut rdata);
            }
            ("example.com", 16) => {
                rtype = 16;
                let text = b"v=spf1 mx -all";
                rdata.push(text.len() as u8);
                rdata.extend_from_slice(text);
            }
            ("_dmarc.example.com", 16) => {
                rtype = 16;
                let text = b"v=DMARC1; p=reject";
                rdata.push(text.len() as u8);
                rdata.extend_from_slice(text);
            }
            ("selector1._domainkey.example.com", 16) => {
                rtype = 16;
                let text = b"v=DKIM1; k=ed25519; p=test";
                rdata.push(text.len() as u8);
                rdata.extend_from_slice(text);
            }
            ("autoconfig.example.com" | "autodiscover.example.com", 5) => {
                rtype = 5;
                encode_name("mail.example.com", &mut rdata);
            }
            ("_imap._tcp.example.com", 33) => {
                rtype = 33;
                rdata.extend_from_slice(&[0, 0, 0, 1, 0, 143]);
                encode_name("mail.example.com", &mut rdata);
            }
            ("_imaps._tcp.example.com", 33) => {
                rtype = 33;
                rdata.extend_from_slice(&[0, 0, 0, 1]);
                rdata.extend_from_slice(&993u16.to_be_bytes());
                encode_name("mail.example.com", &mut rdata);
            }
            ("_submission._tcp.example.com", 33) => {
                rtype = 33;
                rdata.extend_from_slice(&[0, 0, 0, 1]);
                rdata.extend_from_slice(&587u16.to_be_bytes());
                encode_name("mail.example.com", &mut rdata);
            }
            ("_submissions._tcp.example.com" | "_smtps._tcp.example.com", 33) => {
                rtype = 33;
                rdata.extend_from_slice(&[0, 0, 0, 1]);
                rdata.extend_from_slice(&465u16.to_be_bytes());
                encode_name("mail.example.com", &mut rdata);
            }
            ("_autodiscover._tcp.example.com", 33) => {
                rtype = 33;
                rdata.extend_from_slice(&[0, 0, 0, 1]);
                rdata.extend_from_slice(&443u16.to_be_bytes());
                encode_name("mail.example.com", &mut rdata);
            }
            ("1.0.0.127.in-addr.arpa", 12) => {
                rtype = 12;
                encode_name("mail.example.com", &mut rdata);
            }
            ("mail.example.com", 28) => {
                rtype = 28;
            }
            _ => rcode = 3,
        }
        let answer_count = if rdata.is_empty() { 0u16 } else { 1u16 };
        let mut response = Vec::new();
        response.extend_from_slice(&query[..2]);
        response.extend_from_slice(&[0x81, 0x80 | rcode]);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&answer_count.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(question);
        if answer_count == 1 {
            response.extend_from_slice(&[0xC0, 0x0C]);
            response.extend_from_slice(&rtype.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&60u32.to_be_bytes());
            response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            response.extend_from_slice(&rdata);
        }
        response
    }

    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("fake DNS should bind");
    let address = socket.local_addr().expect("fake DNS address");
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let response = build_response(&buffer[..length]);
            if !response.is_empty() {
                let _ = socket.send_to(&response, peer).await;
            }
        }
    });
    address
}

#[tokio::test]
async fn doctor_reports_dns_mail_and_core_checks_without_leaking_secrets() {
    let stalwart_url = spawn_fake_stalwart().await;
    let dns_address = spawn_fake_dns().await;
    let settings = DoctorSettings {
        mail_hostname: Some("mail.example.com".to_owned()),
        dns_server: Some(dns_address.to_string()),
    };
    let mut app = TestApp::with_stalwart_and_doctor(&stalwart_url, settings).await;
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

    let report = app
        .send(Method::GET, "/api/v1/admin/doctor", None, &[])
        .await;
    assert_eq!(report.status, StatusCode::OK, "{:?}", report.json);
    assert_eq!(report.json["summary"]["error"], 0, "{:?}", report.json);
    assert!(
        report.json["generated_at"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z'))
    );

    let checks = report.json["checks"]
        .as_array()
        .expect("doctor checks should be an array");
    let check = |id: &str| {
        checks
            .iter()
            .find(|check| check["id"] == id)
            .unwrap_or_else(|| panic!("missing doctor check {id}"))
    };

    assert_eq!(check("dmail.version")["status"], "ok");
    assert_eq!(check("dmail.database")["status"], "ok");
    assert_eq!(check("stalwart.api")["status"], "ok");
    assert_eq!(
        check("stalwart.api")["summary"],
        "Stalwart management API is reachable (1 domain configured)."
    );
    assert_eq!(check("time.clock")["status"], "ok");
    assert_eq!(check("dns.resolver")["status"], "ok");
    assert_eq!(check("dns.mx.example.com")["status"], "ok");
    assert_eq!(check("dns.spf.example.com")["status"], "ok");
    assert_eq!(check("dns.dmarc.example.com")["status"], "ok");
    assert_eq!(check("dns.dkim.example.com")["status"], "ok");
    assert_eq!(check("dns.host.mail.example.com")["status"], "ok");
    assert_eq!(check("dns.ptr.v4.mail.example.com")["status"], "ok");
    assert_eq!(check("dns.ptr.v6.mail.example.com")["status"], "skipped");
    assert!(
        checks
            .iter()
            .any(|check| check["id"] == "mail.ports.mail.example.com")
    );
    assert!(
        checks
            .iter()
            .any(|check| check["id"] == "tls.cert.mail.example.com")
    );
    assert!(checks.iter().any(|check| check["id"] == "host.disk"));
    assert!(checks.iter().any(|check| check["id"] == "host.memory"));
    assert_eq!(check("relay.connectivity")["status"], "skipped");
    assert_eq!(check("backup.health")["status"], "warning");
    assert!(
        check("backup.health")["summary"]
            .as_str()
            .is_some_and(|summary| summary.contains("No successful backup"))
    );
    assert_eq!(check("dmail.database.integrity")["status"], "ok");
    assert_eq!(check("stalwart.queue")["status"], "ok");
    assert_eq!(check("stalwart.queue")["summary"], "Mail queue is empty.");
    assert_eq!(check("dmail.updates")["status"], "skipped");

    let body = report.json.to_string();
    assert!(!body.contains("stalwart-test-token"));
    assert!(!body.contains(MASTER_KEY_HEX));
    assert!(!body.contains(ADMIN_PASSWORD));
}

#[tokio::test]
async fn outbound_relay_settings_are_encrypted_validated_and_applied_to_stalwart() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let initial = app
        .send(Method::GET, "/api/v1/admin/outbound", None, &[])
        .await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(initial.json["mode"], "direct");
    assert_eq!(initial.json["relay_host"], Value::Null);
    assert_eq!(initial.json["relay_port"], 587);
    assert_eq!(initial.json["relay_tls"], "starttls");
    assert_eq!(initial.json["relay_username"], Value::Null);
    assert_eq!(initial.json["relay_password_set"], false);

    let missing_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({ "mode": "direct" })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let invalid_host = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": "smtp://smtp.example.com",
                "relay_port": 587,
                "relay_tls": "starttls"
            })),
        )
        .await;
    assert_eq!(invalid_host.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid_host.json["code"], "validation_error");

    let invalid_port = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": "smtp.example.com",
                "relay_port": 0,
                "relay_tls": "starttls"
            })),
        )
        .await;
    assert_eq!(invalid_port.status, StatusCode::BAD_REQUEST);

    let password_without_user = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": "smtp.example.com",
                "relay_port": 587,
                "relay_tls": "starttls",
                "relay_password": "relay-secret-pass-123"
            })),
        )
        .await;
    assert_eq!(password_without_user.status, StatusCode::BAD_REQUEST);

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": " SMTP.Example.COM ",
                "relay_port": 587,
                "relay_tls": "starttls",
                "relay_username": " relay-user ",
                "relay_password": "relay-secret-pass-123"
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["mode"], "relay");
    assert_eq!(saved.json["relay_host"], "smtp.example.com");
    assert_eq!(saved.json["relay_port"], 587);
    assert_eq!(saved.json["relay_tls"], "starttls");
    assert_eq!(saved.json["relay_username"], "relay-user");
    assert_eq!(saved.json["relay_password_set"], true);
    assert!(!saved.json.to_string().contains("relay-secret-pass-123"));

    {
        let routes = fake.routes.lock().expect("fake routes lock");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["name"], "dmail-relay");
        assert_eq!(routes[0]["@type"], "Relay");
        assert_eq!(routes[0]["host"], "smtp.example.com");
        assert_eq!(routes[0]["port"], 587);
        assert_eq!(routes[0]["implicitTls"], false);
        assert_eq!(routes[0]["allowInvalidCerts"], false);
        assert_eq!(routes[0]["auth"]["@type"], "Basic");
        assert_eq!(routes[0]["auth"]["username"], "relay-user");
        assert_eq!(routes[0]["auth"]["secret"]["@type"], "Value");
        assert_eq!(
            routes[0]["auth"]["secret"]["secret"],
            "relay-secret-pass-123"
        );
        let strategy = fake.outbound_strategy.lock().expect("fake strategy lock");
        assert_eq!(strategy["route"]["else"], "'dmail-relay'");
        assert_eq!(
            strategy["route"]["match"]["0"]["if"],
            "is_local_domain(rcpt_domain)"
        );
        assert_eq!(
            fake.reload_count.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    let same_endpoint_blank_password = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": "smtp.example.com",
                "relay_port": 587,
                "relay_tls": "starttls",
                "relay_username": "relay-user",
                "relay_password": ""
            })),
        )
        .await;
    assert_eq!(
        same_endpoint_blank_password.status,
        StatusCode::OK,
        "{:?}",
        same_endpoint_blank_password.json
    );
    assert_eq!(
        same_endpoint_blank_password.json["relay_password_set"],
        true
    );
    {
        let routes = fake.routes.lock().expect("fake routes lock");
        assert_eq!(
            routes[0]["auth"]["secret"]["secret"],
            "relay-secret-pass-123"
        );
    }
    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    assert_eq!(audit.json["items"][0]["action"], "outbound.updated");
    let metadata: Value =
        serde_json::from_str(audit.json["items"][0]["metadata"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["mode"], "relay");
    assert_eq!(metadata["password_changed"], false);
    assert!(!audit.json.to_string().contains("relay-secret-pass-123"));

    let changed_host_without_password = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": "smtp2.example.com",
                "relay_port": 587,
                "relay_tls": "starttls",
                "relay_username": "relay-user"
            })),
        )
        .await;
    assert_eq!(
        changed_host_without_password.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        changed_host_without_password.json["code"],
        "validation_error"
    );

    let changed_username_without_password = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({
                "mode": "relay",
                "relay_host": "smtp.example.com",
                "relay_port": 587,
                "relay_tls": "starttls",
                "relay_username": "other-user"
            })),
        )
        .await;
    assert_eq!(
        changed_username_without_password.status,
        StatusCode::BAD_REQUEST
    );

    let test_missing_password = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/outbound/test",
            Some(json!({
                "relay_host": "127.0.0.1",
                "relay_port": 1,
                "relay_tls": "starttls",
                "relay_username": "relay-user"
            })),
        )
        .await;
    assert_eq!(test_missing_password.status, StatusCode::BAD_REQUEST);

    let test_unreachable = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/outbound/test",
            Some(json!({
                "relay_host": "127.0.0.1",
                "relay_port": 1,
                "relay_tls": "starttls",
                "relay_username": "relay-user",
                "relay_password": "test-secret-xyz"
            })),
        )
        .await;
    assert_eq!(
        test_unreachable.status,
        StatusCode::OK,
        "{:?}",
        test_unreachable.json
    );
    assert_eq!(test_unreachable.json["ok"], false);
    assert_eq!(test_unreachable.json["tls"], false);
    assert!(
        test_unreachable.json["message"]
            .as_str()
            .is_some_and(|message| message.contains("Could not connect to relay 127.0.0.1:1"))
    );
    assert!(
        !test_unreachable
            .json
            .to_string()
            .contains("test-secret-xyz")
    );

    let direct = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({ "mode": "direct" })),
        )
        .await;
    assert_eq!(direct.status, StatusCode::OK, "{:?}", direct.json);
    assert_eq!(direct.json["mode"], "direct");
    assert_eq!(direct.json["relay_password_set"], false);
    assert_eq!(direct.json["relay_host"], "smtp.example.com");
    {
        let routes = fake.routes.lock().expect("fake routes lock");
        assert!(routes.is_empty());
        let strategy = fake.outbound_strategy.lock().expect("fake strategy lock");
        assert_eq!(strategy["route"]["else"], "'mx'");
    }
    assert_eq!(
        fake.reload_count.load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs", None, &[])
        .await;
    let metadata: Value =
        serde_json::from_str(audit.json["items"][0]["metadata"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["mode"], "direct");
    assert_eq!(metadata["password_cleared"], true);
    assert!(!audit.json.to_string().contains("relay-secret-pass-123"));

    let second = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Regular Admin",
                "email": "regular@example.com",
                "password": "another correct horse battery",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(second.status, StatusCode::CREATED);
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let login = app
        .login_as("regular@example.com", "another correct horse battery")
        .await;
    assert_eq!(login.status, StatusCode::OK);
    complete_totp_enrollment(&mut app).await;

    let forbidden_get = app
        .send(Method::GET, "/api/v1/admin/outbound", None, &[])
        .await;
    assert_eq!(forbidden_get.status, StatusCode::FORBIDDEN);
    let forbidden_put = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/outbound",
            Some(json!({ "mode": "direct" })),
        )
        .await;
    assert_eq!(forbidden_put.status, StatusCode::FORBIDDEN);
    let forbidden_test = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/outbound/test",
            Some(json!({
                "relay_host": "smtp.example.com",
                "relay_port": 587,
                "relay_tls": "starttls"
            })),
        )
        .await;
    assert_eq!(forbidden_test.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn queue_lists_searches_retries_and_deletes_messages_with_audit() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    {
        let mut queued = fake.queued.lock().expect("fake queue lock");
        queued.push(json!({
            "id": "q1",
            "createdAt": "2026-12-26T00:01:00Z",
            "nextRetry": "2026-12-26T00:05:00Z",
            "returnPath": "bounce@example.com",
            "size": 4096,
            "priority": 0,
            "recipients": {
                "bob@example.net": {
                    "retryCount": 2,
                    "retryDue": "2026-12-26T00:05:00Z",
                    "notifyDue": "2026-12-27T00:00:00Z",
                    "queueName": "remote",
                    "status": {
                        "@type": "TemporaryFailure",
                        "errorType": "connectionError",
                        "errorMessage": "connection refused"
                    }
                },
                "carol@example.net": {
                    "retryCount": 1,
                    "status": {
                        "@type": "PermanentFailure",
                        "errorType": "unexpectedResponse",
                        "responseCode": 550,
                        "responseEnhanced": "5.1.1",
                        "responseMessage": "No such user",
                        "responseHostname": "mx.example.net"
                    }
                }
            }
        }));
        queued.push(json!({
            "id": "q2",
            "createdAt": "2026-12-26T00:02:00Z",
            "returnPath": "alice@example.com",
            "size": 1024,
            "priority": 1,
            "recipients": {
                "dave@example.org": {
                    "retryCount": 0,
                    "queueName": "remote",
                    "status": { "@type": "Scheduled" }
                }
            }
        }));
    }

    let list = app
        .send(Method::GET, "/api/v1/admin/queue", None, &[])
        .await;
    assert_eq!(list.status, StatusCode::OK, "{:?}", list.json);
    assert_eq!(list.json["total"], 2);
    let items = list.json["items"].as_array().expect("queue items");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], "q1");
    assert_eq!(items[0]["return_path"], "bounce@example.com");
    assert_eq!(items[0]["recipients"][0]["address"], "bob@example.net");
    assert_eq!(items[0]["recipients"][0]["status"], "temporary_failure");
    assert_eq!(
        items[0]["recipients"][0]["last_error"],
        "Could not connect to the remote server; connection refused"
    );
    assert_eq!(items[0]["recipients"][1]["status"], "permanent_failure");
    assert_eq!(
        items[0]["recipients"][1]["last_error"],
        "Remote server returned an unexpected response; SMTP response 550 5.1.1 No such user; from mx.example.net"
    );
    assert_eq!(items[1]["id"], "q2");

    let search = app
        .send(Method::GET, "/api/v1/admin/queue?search=alice", None, &[])
        .await;
    assert_eq!(search.status, StatusCode::OK);
    assert_eq!(search.json["total"], 1);
    assert_eq!(search.json["items"][0]["id"], "q2");

    let too_long_search = format!("/api/v1/admin/queue?search={}", "x".repeat(101));
    let too_long_search = app.send(Method::GET, &too_long_search, None, &[]).await;
    assert_eq!(too_long_search.status, StatusCode::BAD_REQUEST);

    let retry_without_csrf = app
        .send(Method::POST, "/api/v1/admin/queue/q1/retry", None, &[])
        .await;
    assert_eq!(retry_without_csrf.status, StatusCode::FORBIDDEN);

    let retried = app
        .send_csrf(Method::POST, "/api/v1/admin/queue/q1/retry", None)
        .await;
    assert_eq!(retried.status, StatusCode::OK, "{:?}", retried.json);
    assert_eq!(retried.json["id"], "q1");
    assert!(retried.json["next_retry"].is_string());
    let recipients = retried.json["recipients"].as_array().unwrap();
    assert_eq!(recipients[1]["address"], "carol@example.net");
    assert_eq!(recipients[1]["status"], "scheduled");
    {
        let queued = fake.queued.lock().expect("fake queue lock");
        assert_eq!(
            queued[0]["recipients"]["carol@example.net"]["status"]["@type"],
            "Scheduled"
        );
        assert!(queued[0]["nextRetry"].is_string());
    }

    let delete_without_csrf = app
        .send(Method::DELETE, "/api/v1/admin/queue/q1", None, &[])
        .await;
    assert_eq!(delete_without_csrf.status, StatusCode::FORBIDDEN);

    let deleted = app
        .send_csrf(Method::DELETE, "/api/v1/admin/queue/q1", None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let list = app
        .send(Method::GET, "/api/v1/admin/queue", None, &[])
        .await;
    assert_eq!(list.json["total"], 1);
    assert_eq!(list.json["items"][0]["id"], "q2");

    let missing_retry = app
        .send_csrf(Method::POST, "/api/v1/admin/queue/q1/retry", None)
        .await;
    assert_eq!(missing_retry.status, StatusCode::CONFLICT);
    assert_eq!(missing_retry.json["code"], "stalwart_rejected");

    let missing_delete = app
        .send_csrf(Method::DELETE, "/api/v1/admin/queue/q1", None)
        .await;
    assert_eq!(missing_delete.status, StatusCode::CONFLICT);

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=20", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"queue.message_retried"));
    assert!(actions.contains(&"queue.message_deleted"));
    assert!(audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["action"] == "queue.message_deleted" && item["target_type"] == "queue"));

    let mut unconfigured = TestApp::new().await;
    unconfigured.setup_admin().await;
    unconfigured.login_ok().await;
    complete_totp_enrollment(&mut unconfigured).await;
    let unavailable = unconfigured
        .send(Method::GET, "/api/v1/admin/queue", None, &[])
        .await;
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.json["code"], "stalwart_not_configured");
}

#[tokio::test]
async fn logs_lists_searches_and_validates_queries() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    {
        let mut logs = fake.logs.lock().expect("fake logs lock");
        logs.push(json!({
            "id": "l1",
            "timestamp": "2026-12-26T10:00:00Z",
            "level": "warn",
            "event": "delivery.failed",
            "details": "queueId = 1, to = \"bob@example.net\", error = connection refused"
        }));
        logs.push(json!({
            "id": "l2",
            "timestamp": "2026-12-26T10:02:00Z",
            "level": "error",
            "event": "delivery.error",
            "details": "queueId = 2, relay smtp.example.com timed out"
        }));
        logs.push(json!({
            "id": "l3",
            "timestamp": "2026-12-26T10:01:00Z",
            "level": "info",
            "event": "delivery.delivered",
            "details": "queueId = 3, to = \"carol@example.org\", code = 250"
        }));
    }

    let all = app.send(Method::GET, "/api/v1/admin/logs", None, &[]).await;
    assert_eq!(all.status, StatusCode::OK, "{:?}", all.json);
    assert_eq!(all.json["limit"], 50);
    let items = all.json["items"].as_array().expect("log items");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["id"], "l2");
    assert_eq!(items[1]["id"], "l3");
    assert_eq!(items[2]["id"], "l1");
    assert_eq!(items[0]["level"], "error");
    assert_eq!(items[0]["event"], "delivery.error");

    let filtered = app
        .send(
            Method::GET,
            "/api/v1/admin/logs?search=relay&level=error&limit=1",
            None,
            &[],
        )
        .await;
    assert_eq!(filtered.status, StatusCode::OK);
    assert_eq!(filtered.json["limit"], 1);
    assert_eq!(filtered.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(filtered.json["items"][0]["id"], "l2");

    let bad_level = app
        .send(Method::GET, "/api/v1/admin/logs?level=fatal", None, &[])
        .await;
    assert_eq!(bad_level.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_level.json["code"], "validation_error");

    let long_search = format!("/api/v1/admin/logs?search={}", "x".repeat(101));
    let long_search = app.send(Method::GET, &long_search, None, &[]).await;
    assert_eq!(long_search.status, StatusCode::BAD_REQUEST);

    let mut unconfigured = TestApp::new().await;
    unconfigured.setup_admin().await;
    unconfigured.login_ok().await;
    complete_totp_enrollment(&mut unconfigured).await;
    let unavailable = unconfigured
        .send(Method::GET, "/api/v1/admin/logs", None, &[])
        .await;
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.json["code"], "stalwart_not_configured");
}

fn totp_code_for_secret(secret_base32: &str, offset_seconds: i64) -> String {
    let secret = totp::decode_base32(secret_base32).expect("TOTP secret should decode");
    let now = totp::current_unix_time().expect("clock should work") as i64 + offset_seconds;
    totp::code_at(&secret, u64::try_from(now.max(0)).unwrap()).expect("code should compute")
}

#[tokio::test]
async fn mailbox_users_can_sign_in_manage_account_totp_and_app_passwords() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123",
                "description": "Alice Original",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    let mailbox_id = mailbox.json["id"].as_str().unwrap().to_owned();

    let unauthenticated = app
        .send(Method::GET, "/api/v1/mail/account", None, &[])
        .await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauthenticated.json["code"], "not_authenticated");

    let wrong_password = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "wrong password"
            })),
            &[],
        )
        .await;
    assert_eq!(wrong_password.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_password.json["code"], "invalid_credentials");

    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": " Alice@Example.COM ",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);
    assert_eq!(login.json["next"], Value::Null);
    assert_eq!(login.json["user"]["email"], "alice@example.com");
    assert!(app.cookies.contains_key("dmail_mail_session"));
    assert!(app.cookies.contains_key("dmail_mail_csrf"));
    assert!(!login.json.to_string().contains("app_test_secret"));
    {
        let passwords = fake.app_passwords.lock().expect("fake app passwords lock");
        assert_eq!(passwords.len(), 1);
        assert_eq!(passwords[0]["accountId"], mailbox_id);
        assert_eq!(passwords[0]["description"], "Dmail web session");
        assert!(passwords[0]["expiresAt"].is_string());
    }

    let session = app
        .send(Method::GET, "/api/v1/mail/auth/session", None, &[])
        .await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.json["authenticated"], true);
    assert_eq!(session.json["verified"], true);
    assert_eq!(session.json["user"]["email"], "alice@example.com");

    let account = app
        .send(Method::GET, "/api/v1/mail/account", None, &[])
        .await;
    assert_eq!(account.status, StatusCode::OK, "{:?}", account.json);
    assert_eq!(account.json["email"], "alice@example.com");
    assert_eq!(account.json["display_name"], "Alice Original");
    assert_eq!(account.json["used_disk_quota"], 0);
    assert_eq!(account.json["max_disk_quota"], 512_u64 * 1024 * 1024);
    assert_eq!(account.json["totp_enabled"], false);

    let preferences = app
        .send(Method::GET, "/api/v1/mail/preferences", None, &[])
        .await;
    assert_eq!(preferences.status, StatusCode::OK);
    assert_eq!(preferences.json["theme"], "system");
    assert_eq!(preferences.json["language"], "en");
    assert_eq!(preferences.json["timezone"], Value::Null);
    assert_eq!(preferences.json["signature"], Value::Null);
    assert_eq!(preferences.json["density"], "comfortable");
    assert_eq!(preferences.json["keyboard_shortcuts"], true);
    assert_eq!(preferences.json["group_threads"], true);
    let bad_theme = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/preferences",
            Some(json!({ "theme": "neon" })),
        )
        .await;
    assert_eq!(bad_theme.status, StatusCode::BAD_REQUEST);
    let bad_timezone = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/preferences",
            Some(json!({ "timezone": "Bad Zone!" })),
        )
        .await;
    assert_eq!(bad_timezone.status, StatusCode::BAD_REQUEST);
    let bad_density = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/preferences",
            Some(json!({ "density": "tiny" })),
        )
        .await;
    assert_eq!(bad_density.status, StatusCode::BAD_REQUEST);
    let long_signature = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/preferences",
            Some(json!({ "signature": "x".repeat(2001) })),
        )
        .await;
    assert_eq!(long_signature.status, StatusCode::BAD_REQUEST);
    let empty_preferences = app
        .send_mail_csrf(Method::PATCH, "/api/v1/mail/preferences", Some(json!({})))
        .await;
    assert_eq!(empty_preferences.status, StatusCode::BAD_REQUEST);
    let preferences_without_csrf = app
        .send(
            Method::PATCH,
            "/api/v1/mail/preferences",
            Some(json!({ "theme": "dark" })),
            &[],
        )
        .await;
    assert_eq!(preferences_without_csrf.status, StatusCode::FORBIDDEN);
    let saved_preferences = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/preferences",
            Some(json!({
                "theme": "dark",
                "language": "en",
                "timezone": "Asia/Jakarta",
                "signature": "—\nAlice",
                "density": "compact",
                "keyboard_shortcuts": false,
                "group_threads": false
            })),
        )
        .await;
    assert_eq!(
        saved_preferences.status,
        StatusCode::OK,
        "{:?}",
        saved_preferences.json
    );
    assert_eq!(saved_preferences.json["theme"], "dark");
    assert_eq!(saved_preferences.json["timezone"], "Asia/Jakarta");
    assert_eq!(saved_preferences.json["signature"], "—\nAlice");
    assert_eq!(saved_preferences.json["density"], "compact");
    assert_eq!(saved_preferences.json["keyboard_shortcuts"], false);
    assert_eq!(saved_preferences.json["group_threads"], false);
    let preferences = app
        .send(Method::GET, "/api/v1/mail/preferences", None, &[])
        .await;
    assert_eq!(preferences.json["theme"], "dark");
    assert_eq!(preferences.json["timezone"], "Asia/Jakarta");
    assert_eq!(preferences.json["density"], "compact");
    assert_eq!(preferences.json["keyboard_shortcuts"], false);
    assert_eq!(preferences.json["group_threads"], false);

    let missing_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/app-passwords",
            Some(json!({ "description": "Phone" })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json["code"], "invalid_csrf_token");

    let reserved_label = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/app-passwords",
            Some(json!({ "description": "Dmail web session" })),
        )
        .await;
    assert_eq!(reserved_label.status, StatusCode::BAD_REQUEST);

    let created_app_password = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/app-passwords",
            Some(json!({ "description": " Phone ", "expires_in_days": 30 })),
        )
        .await;
    assert_eq!(
        created_app_password.status,
        StatusCode::CREATED,
        "{:?}",
        created_app_password.json
    );
    assert_eq!(created_app_password.json["description"], "Phone");
    assert!(
        created_app_password.json["secret"]
            .as_str()
            .is_some_and(|secret| secret.starts_with("app_test_secret_"))
    );
    assert!(created_app_password.json["expires_at"].is_string());
    let phone_id = created_app_password.json["id"].as_str().unwrap().to_owned();

    let app_passwords = app
        .send(Method::GET, "/api/v1/mail/app-passwords", None, &[])
        .await;
    assert_eq!(app_passwords.status, StatusCode::OK);
    let items = app_passwords.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["description"], "Phone");
    assert!(!app_passwords.json.to_string().contains("app_test_secret"));

    let delete_internal = app
        .send_mail_csrf(Method::DELETE, "/api/v1/mail/app-passwords/ap1", None)
        .await;
    assert_eq!(delete_internal.status, StatusCode::CONFLICT);
    assert_eq!(delete_internal.json["code"], "current_session_credential");

    let deleted_app_password = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/app-passwords/{phone_id}"),
            None,
        )
        .await;
    assert_eq!(deleted_app_password.status, StatusCode::NO_CONTENT);
    let missing_app_password = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/app-passwords/{phone_id}"),
            None,
        )
        .await;
    assert_eq!(missing_app_password.status, StatusCode::NOT_FOUND);
    assert_eq!(missing_app_password.json["code"], "app_password_not_found");

    let update_without_csrf = app
        .send(
            Method::PATCH,
            "/api/v1/mail/account",
            Some(json!({ "display_name": "Alice Smith" })),
            &[],
        )
        .await;
    assert_eq!(update_without_csrf.status, StatusCode::FORBIDDEN);
    let updated = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/account",
            Some(json!({ "display_name": " Alice Smith " })),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["display_name"], "Alice Smith");
    {
        let mailboxes = fake.mailboxes.lock().expect("fake mailboxes lock");
        assert_eq!(mailboxes[0]["description"], "Alice Smith");
    }

    let totp_setup = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/totp/setup", None)
        .await;
    assert_eq!(totp_setup.status, StatusCode::OK, "{:?}", totp_setup.json);
    let totp_secret = totp_setup.json["secret"].as_str().unwrap().to_owned();
    assert!(
        totp_setup.json["otpauth_uri"]
            .as_str()
            .is_some_and(|uri| uri.contains(&totp_secret))
    );
    let enable = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/totp/enable",
            Some(json!({ "code": totp_code_for_secret(&totp_secret, 0) })),
        )
        .await;
    assert_eq!(enable.status, StatusCode::OK, "{:?}", enable.json);
    let recovery_codes = enable.json["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(recovery_codes.len(), 10);
    let account = app
        .send(Method::GET, "/api/v1/mail/account", None, &[])
        .await;
    assert_eq!(account.json["totp_enabled"], true);

    let logout_without_csrf = app
        .send(Method::POST, "/api/v1/mail/auth/logout", None, &[])
        .await;
    assert_eq!(logout_without_csrf.status, StatusCode::FORBIDDEN);
    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(!app.cookies.contains_key("dmail_mail_session"));
    {
        let passwords = fake.app_passwords.lock().expect("fake app passwords lock");
        assert!(passwords.is_empty());
    }
    let session = app
        .send(Method::GET, "/api/v1/mail/auth/session", None, &[])
        .await;
    assert_eq!(session.json["authenticated"], false);

    let login_totp = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login_totp.status, StatusCode::OK);
    assert_eq!(login_totp.json["next"], "totp_verify");
    {
        let passwords = fake.app_passwords.lock().expect("fake app passwords lock");
        assert!(passwords.is_empty());
    }
    let partial_account = app
        .send(Method::GET, "/api/v1/mail/account", None, &[])
        .await;
    assert_eq!(partial_account.status, StatusCode::FORBIDDEN);
    assert_eq!(partial_account.json["code"], "totp_required");

    let bad_totp = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/auth/totp",
            Some(json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(bad_totp.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_totp.json["code"], "invalid_code");

    let verify_totp = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/auth/totp",
            Some(json!({ "code": totp_code_for_secret(&totp_secret, 30) })),
        )
        .await;
    assert_eq!(verify_totp.status, StatusCode::OK, "{:?}", verify_totp.json);
    assert_eq!(verify_totp.json["next"], Value::Null);
    let account = app
        .send(Method::GET, "/api/v1/mail/account", None, &[])
        .await;
    assert_eq!(account.status, StatusCode::OK);
    assert_eq!(account.json["totp_enabled"], true);

    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let login_recovery = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login_recovery.json["next"], "totp_verify");
    let verify_recovery = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/auth/totp",
            Some(json!({ "code": recovery_codes[0] })),
        )
        .await;
    assert_eq!(
        verify_recovery.status,
        StatusCode::OK,
        "{:?}",
        verify_recovery.json
    );
    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    let login_reuse = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login_reuse.json["next"], "totp_verify");
    let reused_recovery = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/auth/totp",
            Some(json!({ "code": recovery_codes[0] })),
        )
        .await;
    assert_eq!(reused_recovery.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reused_recovery.json["code"], "invalid_code");

    let verify_recovery_two = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/auth/totp",
            Some(json!({ "code": recovery_codes[1] })),
        )
        .await;
    assert_eq!(
        verify_recovery_two.status,
        StatusCode::OK,
        "{:?}",
        verify_recovery_two.json
    );

    let disable_wrong_code = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/totp/disable",
            Some(json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(disable_wrong_code.status, StatusCode::UNAUTHORIZED);
    let disable = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/totp/disable",
            Some(json!({ "code": recovery_codes[2] })),
        )
        .await;
    assert_eq!(disable.status, StatusCode::OK, "{:?}", disable.json);
    let account = app
        .send(Method::GET, "/api/v1/mail/account", None, &[])
        .await;
    assert_eq!(account.json["totp_enabled"], false);

    let wrong_password_change = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/account/password",
            Some(json!({
                "current_password": "wrong password",
                "new_password": "new mailbox password 456"
            })),
        )
        .await;
    assert_eq!(wrong_password_change.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        wrong_password_change.json["code"],
        "invalid_current_password"
    );
    let short_password = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/account/password",
            Some(json!({
                "current_password": "mailbox password 123",
                "new_password": "short"
            })),
        )
        .await;
    assert_eq!(short_password.status, StatusCode::BAD_REQUEST);

    let changed = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/account/password",
            Some(json!({
                "current_password": "mailbox password 123",
                "new_password": "new mailbox password 456"
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.json);
    assert_eq!(
        changed.json["message"],
        "Password changed. Sign in again with your new password."
    );
    assert!(!app.cookies.contains_key("dmail_mail_session"));
    {
        let passwords = fake.app_passwords.lock().expect("fake app passwords lock");
        assert!(passwords.iter().all(|item| item["accountId"] != mailbox_id));
    }
    let old_password_login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(old_password_login.status, StatusCode::UNAUTHORIZED);
    let new_password_login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "new mailbox password 456"
            })),
            &[],
        )
        .await;
    assert_eq!(
        new_password_login.status,
        StatusCode::OK,
        "{:?}",
        new_password_login.json
    );
    assert_eq!(new_password_login.json["next"], Value::Null);

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=100", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    for expected in [
        "mail.login_succeeded",
        "mail.account_updated",
        "mail.preferences_updated",
        "mail.app_password_created",
        "mail.app_password_revoked",
        "mail.totp_enabled",
        "mail.totp_disabled",
        "mail.password_changed",
        "mail.logout",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action {expected}"
        );
    }
    assert!(!audit.json.to_string().contains("mailbox password 123"));
    assert!(!audit.json.to_string().contains("new mailbox password 456"));
    assert!(!audit.json.to_string().contains("app_test_secret"));
}

#[tokio::test]
async fn mailbox_login_is_rate_limited() {
    let stalwart_url = spawn_fake_stalwart().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;

    for _ in 0..5 {
        let failed = app
            .send(
                Method::POST,
                "/api/v1/mail/auth/login",
                Some(json!({
                    "email": "nobody@example.com",
                    "password": "wrong password"
                })),
                &[],
            )
            .await;
        assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    }
    let locked = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "nobody@example.com",
                "password": "wrong password"
            })),
            &[],
        )
        .await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(locked.json["code"], "too_many_attempts");
}

#[tokio::test]
async fn webmail_lists_reads_sends_and_manages_messages() {
    use base64::Engine as _;
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123",
                "description": "Alice",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    let mailbox_id = mailbox.json["id"].as_str().unwrap().to_owned();

    {
        *fake.identities.lock().expect("fake identities lock") = vec![json!({
            "id": "id1",
            "name": "Alice",
            "email": "alice@example.com"
        })];
        *fake.mail_folders.lock().expect("fake folders lock") = vec![
            json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
            json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
            json!({ "id": "f-junk", "name": "Junk Mail", "role": "junk" }),
            json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
            json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
        ];
        *fake.mail_emails.lock().expect("fake emails lock") = vec![
            json!({
                "id": "m1",
                "threadId": "t1",
                "subject": "Welcome",
                "from": [{ "name": "Bob", "email": "bob@example.net" }],
                "to": [{ "name": "Alice", "email": "alice@example.com" }],
                "cc": null,
                "bcc": null,
                "replyTo": null,
                "preview": "Welcome body",
                "receivedAt": "2026-12-27T10:00:00Z",
                "sentAt": "2026-12-27T10:00:00Z",
                "size": 500,
                "keywords": {},
                "mailboxIds": { "f-inbox": true },
                "hasAttachment": false,
                "attachments": [],
                "textBody": [{ "partId": "1", "type": "text/plain" }],
                "htmlBody": [],
                "bodyValues": { "1": { "value": "Welcome body" } }
            }),
            json!({
                "id": "m2",
                "threadId": "t2",
                "subject": "HTML note",
                "from": [{ "name": "Alice", "email": "alice@example.com" }],
                "to": [{ "name": "Alice", "email": "alice@example.com" }],
                "cc": null,
                "bcc": null,
                "replyTo": null,
                "preview": "HTML preview",
                "receivedAt": "2026-12-27T11:00:00Z",
                "sentAt": "2026-12-27T11:00:00Z",
                "size": 800,
                "keywords": { "$seen": true, "$flagged": true },
                "mailboxIds": { "f-inbox": true },
                "hasAttachment": true,
                "attachments": [{
                    "blobId": "attachment_blob_1",
                    "name": "hello.txt",
                    "type": "text/plain",
                    "size": 15
                }],
                "textBody": [],
                "htmlBody": [{ "partId": "1", "type": "text/html" }],
                "bodyValues": { "1": { "value": "<p>Hello HTML</p>" } }
            }),
        ];
    }

    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);
    assert_eq!(login.json["next"], Value::Null);
    {
        let passwords = fake.app_passwords.lock().expect("fake app passwords lock");
        assert!(
            passwords.iter().any(|item| item["accountId"] == mailbox_id
                && item["description"] == "Dmail web session")
        );
    }

    let folders = app
        .send(Method::GET, "/api/v1/mail/folders", None, &[])
        .await;
    assert_eq!(folders.status, StatusCode::OK, "{:?}", folders.json);
    let items = folders.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    let inbox = items.iter().find(|item| item["role"] == "inbox").unwrap();
    assert_eq!(inbox["total_emails"], 2);
    assert_eq!(inbox["unread_emails"], 1);
    let junk = items.iter().find(|item| item["role"] == "junk").unwrap();
    assert_eq!(junk["total_emails"], 0);

    let messages = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox",
            None,
            &[],
        )
        .await;
    assert_eq!(messages.status, StatusCode::OK, "{:?}", messages.json);
    assert_eq!(messages.json["total"], 2);
    let list = messages.json["items"].as_array().unwrap();
    assert_eq!(list[0]["id"], "m2");
    assert_eq!(list[1]["id"], "m1");
    assert_eq!(list[0]["flagged"], true);
    assert_eq!(list[0]["unread"], false);
    assert_eq!(list[1]["unread"], true);
    assert_eq!(list[1]["from"][0]["email"], "bob@example.net");

    let search = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?search=Welcome",
            None,
            &[],
        )
        .await;
    assert_eq!(search.status, StatusCode::OK);
    assert_eq!(search.json["total"], 1);
    assert_eq!(search.json["items"][0]["id"], "m1");

    let bad_mailbox = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=missing",
            None,
            &[],
        )
        .await;
    assert_eq!(bad_mailbox.status, StatusCode::BAD_REQUEST);
    let long_search = format!("/api/v1/mail/messages?search={}", "x".repeat(201));
    let long_search = app.send(Method::GET, &long_search, None, &[]).await;
    assert_eq!(long_search.status, StatusCode::BAD_REQUEST);

    let unread_only = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&quick_filter=unread",
            None,
            &[],
        )
        .await;
    assert_eq!(unread_only.status, StatusCode::OK, "{:?}", unread_only.json);
    assert_eq!(unread_only.json["total"], 1);
    assert_eq!(unread_only.json["items"][0]["id"], "m1");
    let flagged_only = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&quick_filter=flagged",
            None,
            &[],
        )
        .await;
    assert_eq!(flagged_only.status, StatusCode::OK);
    assert_eq!(flagged_only.json["total"], 1);
    assert_eq!(flagged_only.json["items"][0]["id"], "m2");
    let attachments_only = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&quick_filter=attachments",
            None,
            &[],
        )
        .await;
    assert_eq!(attachments_only.status, StatusCode::OK);
    assert_eq!(attachments_only.json["total"], 1);
    assert_eq!(attachments_only.json["items"][0]["id"], "m2");
    let all_filter = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&quick_filter=all",
            None,
            &[],
        )
        .await;
    assert_eq!(all_filter.status, StatusCode::OK);
    assert_eq!(all_filter.json["total"], 2);
    let combined_filter = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&quick_filter=flagged&search=HTML",
            None,
            &[],
        )
        .await;
    assert_eq!(combined_filter.status, StatusCode::OK);
    assert_eq!(combined_filter.json["total"], 1);
    let bad_filter = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?quick_filter=recent",
            None,
            &[],
        )
        .await;
    assert_eq!(bad_filter.status, StatusCode::BAD_REQUEST);

    let detail = app
        .send(Method::GET, "/api/v1/mail/messages/m1", None, &[])
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{:?}", detail.json);
    assert_eq!(detail.json["subject"], "Welcome");
    assert_eq!(detail.json["text_body"], "Welcome body");
    assert_eq!(detail.json["html_body"], Value::Null);
    assert_eq!(detail.json["attachments"].as_array().map(Vec::len), Some(0));

    let html_detail = app
        .send(Method::GET, "/api/v1/mail/messages/m2", None, &[])
        .await;
    assert_eq!(html_detail.status, StatusCode::OK, "{:?}", html_detail.json);
    assert_eq!(html_detail.json["html_body"], "<p>Hello HTML</p>");
    assert_eq!(
        html_detail.json["attachments"][0]["blob_id"],
        "attachment_blob_1"
    );
    assert_eq!(html_detail.json["attachments"][0]["name"], "hello.txt");
    let missing = app
        .send(Method::GET, "/api/v1/mail/messages/missing", None, &[])
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.json["code"], "message_not_found");

    let patch_without_csrf = app
        .send(
            Method::PATCH,
            "/api/v1/mail/messages/m1",
            Some(json!({ "read": true })),
            &[],
        )
        .await;
    assert_eq!(patch_without_csrf.status, StatusCode::FORBIDDEN);
    let empty_patch = app
        .send_mail_csrf(Method::PATCH, "/api/v1/mail/messages/m1", Some(json!({})))
        .await;
    assert_eq!(empty_patch.status, StatusCode::BAD_REQUEST);
    let patched = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/messages/m1",
            Some(json!({ "read": true, "flagged": true })),
        )
        .await;
    assert_eq!(patched.status, StatusCode::NO_CONTENT);
    let detail = app
        .send(Method::GET, "/api/v1/mail/messages/m1", None, &[])
        .await;
    assert_eq!(detail.json["unread"], false);
    assert_eq!(detail.json["flagged"], true);

    let invalid_move = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/messages/m1",
            Some(json!({ "mailbox_id": "missing" })),
        )
        .await;
    assert_eq!(invalid_move.status, StatusCode::BAD_REQUEST);
    let moved = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/messages/m1",
            Some(json!({ "mailbox_id": "f-junk" })),
        )
        .await;
    assert_eq!(moved.status, StatusCode::NO_CONTENT);
    let junk_list = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-junk",
            None,
            &[],
        )
        .await;
    assert_eq!(junk_list.json["items"][0]["id"], "m1");

    let send_without_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "alice@example.com", "text_body": "Hello" })),
            &[],
        )
        .await;
    assert_eq!(send_without_csrf.status, StatusCode::FORBIDDEN);
    let bad_recipient = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "not-a-recipient", "text_body": "Hello" })),
        )
        .await;
    assert_eq!(bad_recipient.status, StatusCode::BAD_REQUEST);
    let empty_body = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "alice@example.com", "text_body": "   " })),
        )
        .await;
    assert_eq!(empty_body.status, StatusCode::BAD_REQUEST);
    let no_recipients = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "", "text_body": "Hello" })),
        )
        .await;
    assert_eq!(no_recipients.status, StatusCode::BAD_REQUEST);
    let invalid_attachment = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "alice@example.com",
                "text_body": "Hello",
                "attachments": [{
                    "name": "bad.txt",
                    "content_type": "text/plain",
                    "data_base64": "!!!not-base64"
                }]
            })),
        )
        .await;
    assert_eq!(invalid_attachment.status, StatusCode::BAD_REQUEST);
    let big_attachment = base64::engine::general_purpose::STANDARD.encode([b'a'; 20_000]);
    let big_attachment_send = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "alice@example.com",
                "text_body": "Hello",
                "attachments": [{
                    "name": "big.txt",
                    "content_type": "text/plain",
                    "data_base64": big_attachment
                }]
            })),
        )
        .await;
    assert_eq!(
        big_attachment_send.status,
        StatusCode::OK,
        "mail send route must allow attachment-sized JSON bodies: {:?}",
        big_attachment_send.json
    );

    let sent = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "alice@example.com, Bob <bob@example.net>",
                "cc": "carol@example.net",
                "subject": "Test send",
                "text_body": "Hello sent"
            })),
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{:?}", sent.json);
    assert_eq!(sent.json["message"], "Message sent.");
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        let outgoing = emails
            .iter()
            .find(|email| email["subject"] == "Test send")
            .unwrap();
        assert_eq!(outgoing["mailboxIds"].get("f-sent"), Some(&json!(true)));
        assert!(outgoing["keywords"].get("$draft").is_none());
        assert_eq!(outgoing["to"].as_array().map(Vec::len), Some(2));
        assert_eq!(outgoing["cc"].as_array().map(Vec::len), Some(1));
        assert_eq!(outgoing["from"][0]["email"], "alice@example.com");
    }
    let recipients = app
        .send(Method::GET, "/api/v1/mail/recipients", None, &[])
        .await;
    assert_eq!(recipients.status, StatusCode::OK, "{:?}", recipients.json);
    let suggested: Vec<&str> = recipients.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["email"].as_str().unwrap())
        .collect();
    assert_eq!(suggested, vec!["bob@example.net", "carol@example.net"]);
    let bob = recipients.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["email"] == "bob@example.net")
        .unwrap();
    assert_eq!(bob["name"], "Bob");
    assert_eq!(bob["use_count"], 1);
    let filtered = app
        .send(Method::GET, "/api/v1/mail/recipients?q=Carol", None, &[])
        .await;
    assert_eq!(filtered.status, StatusCode::OK);
    assert_eq!(filtered.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(filtered.json["items"][0]["email"], "carol@example.net");
    let wildcard = app
        .send(Method::GET, "/api/v1/mail/recipients?q=%25", None, &[])
        .await;
    assert_eq!(wildcard.status, StatusCode::OK);
    assert_eq!(wildcard.json["items"].as_array().map(Vec::len), Some(0));
    let long_query = format!("/api/v1/mail/recipients?q={}", "x".repeat(101));
    let invalid_query = app.send(Method::GET, &long_query, None, &[]).await;
    assert_eq!(invalid_query.status, StatusCode::BAD_REQUEST);
    sqlx::query(
        "INSERT INTO mailbox_recipient_history (account_id, email, name, use_count)
         VALUES ('another-account', 'secret@example.net', 'Secret', 5)",
    )
    .execute(&app.db)
    .await
    .unwrap();
    let scoped = app
        .send(Method::GET, "/api/v1/mail/recipients?q=secret", None, &[])
        .await;
    assert_eq!(scoped.status, StatusCode::OK);
    assert_eq!(scoped.json["items"].as_array().map(Vec::len), Some(0));

    let sent_list = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-sent",
            None,
            &[],
        )
        .await;
    let outgoing = sent_list.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["subject"] == "Test send")
        .unwrap();
    let outgoing_id = outgoing["id"].as_str().unwrap().to_owned();
    assert_eq!(outgoing["subject"], "Test send");
    let outgoing_detail = app
        .send(
            Method::GET,
            &format!("/api/v1/mail/messages/{outgoing_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(outgoing_detail.json["text_body"], "Hello sent");

    let delete_without_csrf = app
        .send(Method::DELETE, "/api/v1/mail/messages/m2", None, &[])
        .await;
    assert_eq!(delete_without_csrf.status, StatusCode::FORBIDDEN);
    let trashed = app
        .send_mail_csrf(Method::DELETE, "/api/v1/mail/messages/m2", None)
        .await;
    assert_eq!(trashed.status, StatusCode::NO_CONTENT);
    let trash_list = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-trash",
            None,
            &[],
        )
        .await;
    assert_eq!(trash_list.json["items"][0]["id"], "m2");
    let permanently_deleted = app
        .send_mail_csrf(Method::DELETE, "/api/v1/mail/messages/m2", None)
        .await;
    assert_eq!(permanently_deleted.status, StatusCode::NO_CONTENT);
    let gone = app
        .send(Method::GET, "/api/v1/mail/messages/m2", None, &[])
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let delete_missing = app
        .send_mail_csrf(Method::DELETE, "/api/v1/mail/messages/m2", None)
        .await;
    assert_eq!(delete_missing.status, StatusCode::NOT_FOUND);

    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let unauthorized = app
        .send(Method::GET, "/api/v1/mail/folders", None, &[])
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauthorized.json["code"], "not_authenticated");
    let events_unauthorized = app
        .send(Method::GET, "/api/v1/mail/events", None, &[])
        .await;
    assert_eq!(events_unauthorized.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn webmail_rich_drafts_autosave_with_attachments_and_send_cleans_up() {
    use base64::Engine as _;
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "mailbox password 123",
                "description": "Alice",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    {
        *fake.identities.lock().expect("fake identities lock") = vec![json!({
            "id": "id1",
            "name": "Alice",
            "email": "alice@example.com"
        })];
        *fake.mail_folders.lock().expect("fake folders lock") = vec![
            json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
            json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
            json!({ "id": "f-junk", "name": "Junk Mail", "role": "junk" }),
            json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
            json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
        ];
        fake.mail_emails.lock().expect("fake emails lock").clear();
        fake.mail_submissions
            .lock()
            .expect("fake submissions lock")
            .clear();
    }
    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);

    let draft_without_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({ "subject": "No csrf", "text_body": "Body" })),
            &[],
        )
        .await;
    assert_eq!(draft_without_csrf.status, StatusCode::FORBIDDEN);
    let empty_draft = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/drafts", Some(json!({})))
        .await;
    assert_eq!(empty_draft.status, StatusCode::BAD_REQUEST);
    let both_attachment_sources = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({
                "subject": "Bad attachment",
                "attachments": [{
                    "name": "note.txt",
                    "content_type": "text/plain",
                    "data_base64": base64::engine::general_purpose::STANDARD.encode("inline"),
                    "blob_id": "draft_attachment_1"
                }]
            })),
        )
        .await;
    assert_eq!(both_attachment_sources.status, StatusCode::BAD_REQUEST);
    let html_too_long = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({ "subject": "Long HTML", "html_body": "x".repeat(500_001) })),
        )
        .await;
    assert_eq!(html_too_long.status, StatusCode::BAD_REQUEST);

    let attachment_data = base64::engine::general_purpose::STANDARD.encode("draft attachment body");
    let created = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({
                "to": "Bob <bob@example.net>",
                "cc": "Carol <carol@example.net>",
                "bcc": "secret@example.net",
                "subject": " Rich draft ",
                "text_body": "Hello draft",
                "html_body": "<p>Hello <strong>draft</strong><script>alert(1)</script></p>",
                "attachments": [{
                    "name": "note.txt",
                    "content_type": "text/plain",
                    "data_base64": attachment_data
                }]
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json);
    let first_id = created.json["id"].as_str().unwrap().to_owned();
    assert!(created.json["saved_at"].as_str().is_some());
    assert_eq!(created.json["attachments"][0]["name"], "note.txt");
    assert_eq!(
        created.json["attachments"][0]["blob_id"],
        "draft_attachment_1"
    );
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        let draft = emails
            .iter()
            .find(|email| email["id"] == first_id.as_str())
            .unwrap();
        assert_eq!(draft["mailboxIds"].get("f-drafts"), Some(&json!(true)));
        assert_eq!(draft["keywords"]["$draft"], true);
        assert_eq!(draft["keywords"]["$seen"], true);
        assert_eq!(draft["subject"], "Rich draft");
        assert_eq!(draft["bcc"][0]["email"], "secret@example.net");
        let blob_id = draft["blobId"].as_str().unwrap();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let raw = blobs
            .iter()
            .find(|(id, _)| id == blob_id)
            .unwrap()
            .1
            .clone();
        assert!(raw.contains("Bcc: <secret@example.net>\r\n"));
        assert!(raw.contains("Content-Type: multipart/mixed; boundary=\"dmail-"));
        assert!(raw.contains("Content-Type: multipart/alternative; boundary=\"dmail-alt-"));
        assert!(raw.contains("Content-Disposition: attachment; filename=\"note.txt\""));
        assert!(!raw.contains("<script>"));
        assert!(!raw.contains("alert(1)"));
        assert!(raw.contains(&base64::engine::general_purpose::STANDARD.encode("Hello draft")));
    }

    let detail = app
        .send(
            Method::GET,
            &format!("/api/v1/mail/messages/{first_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(detail.status, StatusCode::OK, "{:?}", detail.json);
    assert_eq!(detail.json["is_draft"], true);
    assert_eq!(detail.json["bcc"][0]["email"], "secret@example.net");
    assert_eq!(
        detail.json["attachments"][0]["blob_id"],
        "draft_attachment_1"
    );

    let missing_update = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({
                "draft_id": "missing",
                "subject": "Stale draft",
                "text_body": "Body"
            })),
        )
        .await;
    assert_eq!(missing_update.status, StatusCode::NOT_FOUND);
    assert_eq!(missing_update.json["code"], "draft_not_found");

    let updated = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({
                "draft_id": first_id,
                "to": "Bob <bob@example.net>",
                "subject": "Updated draft",
                "text_body": "Updated body",
                "html_body": "<p>Updated <em>HTML</em></p>",
                "attachments": [{
                    "name": "note.txt",
                    "content_type": "text/plain",
                    "blob_id": "draft_attachment_1"
                }]
            })),
        )
        .await;
    assert_eq!(updated.status, StatusCode::CREATED, "{:?}", updated.json);
    let updated_id = updated.json["id"].as_str().unwrap().to_owned();
    assert_ne!(updated_id, first_id);
    assert_eq!(updated.json["attachments"][0]["name"], "note.txt");
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        assert!(!emails.iter().any(|email| email["id"] == first_id.as_str()));
        let draft = emails
            .iter()
            .find(|email| email["id"] == updated_id.as_str())
            .unwrap();
        let blob_id = draft["blobId"].as_str().unwrap();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let raw = blobs
            .iter()
            .find(|(id, _)| id == blob_id)
            .unwrap()
            .1
            .clone();
        assert!(raw.contains("Subject: Updated draft\r\n"));
        assert!(raw.contains(&base64::engine::general_purpose::STANDARD.encode("Updated body")));
        assert!(raw.contains(
            &base64::engine::general_purpose::STANDARD.encode("<p>Updated <em>HTML</em></p>")
        ));
        assert!(raw.contains("Content-Disposition: attachment; filename=\"note.txt\""));
    }

    let delete_without_csrf = app
        .send(
            Method::DELETE,
            &format!("/api/v1/mail/drafts/{updated_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(delete_without_csrf.status, StatusCode::FORBIDDEN);
    let deleted = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/drafts/{updated_id}"),
            None,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let deleted_again = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/drafts/{updated_id}"),
            None,
        )
        .await;
    assert_eq!(deleted_again.status, StatusCode::NOT_FOUND);
    assert_eq!(deleted_again.json["code"], "draft_not_found");

    let final_draft = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({
                "to": "Bob <bob@example.net>",
                "bcc": "secret@example.net",
                "subject": "Rich sent",
                "text_body": "Plain part",
                "html_body": "<p>Hello <strong>rich</strong></p>",
                "attachments": [{
                    "name": "note.txt",
                    "content_type": "text/plain",
                    "blob_id": "draft_attachment_1"
                }]
            })),
        )
        .await;
    assert_eq!(
        final_draft.status,
        StatusCode::CREATED,
        "{:?}",
        final_draft.json
    );
    let final_draft_id = final_draft.json["id"].as_str().unwrap().to_owned();

    let sent = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "draft_id": final_draft_id,
                "to": "Bob <bob@example.net>",
                "cc": "carol@example.net",
                "bcc": "secret@example.net",
                "subject": "Rich sent",
                "text_body": "Plain part",
                "html_body": "<p>Hello <strong>rich</strong><script>alert(1)</script></p>",
                "attachments": [{
                    "name": "note.txt",
                    "content_type": "text/plain",
                    "blob_id": "draft_attachment_1"
                }]
            })),
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{:?}", sent.json);
    assert_eq!(sent.json["message"], "Message sent.");
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        assert!(
            !emails
                .iter()
                .any(|email| email["id"] == final_draft_id.as_str())
        );
        let outgoing = emails
            .iter()
            .find(|email| email["subject"] == "Rich sent")
            .unwrap();
        assert_eq!(outgoing["mailboxIds"].get("f-sent"), Some(&json!(true)));
        assert!(outgoing["keywords"].get("$draft").is_none());
        let blob_id = outgoing["blobId"].as_str().unwrap();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let raw = blobs
            .iter()
            .find(|(id, _)| id == blob_id)
            .unwrap()
            .1
            .clone();
        assert!(!raw.contains("Bcc:"));
        assert!(raw.contains("Content-Type: multipart/mixed; boundary=\"dmail-"));
        assert!(raw.contains("Content-Type: multipart/alternative; boundary=\"dmail-alt-"));
        assert!(raw.contains(&base64::engine::general_purpose::STANDARD.encode("Plain part")));
        assert!(raw.contains(
            &base64::engine::general_purpose::STANDARD.encode("<p>Hello <strong>rich</strong></p>")
        ));
        assert!(raw.contains("Content-Disposition: attachment; filename=\"note.txt\""));
    }
    {
        let submissions = fake.mail_submissions.lock().expect("fake submissions lock");
        let submission = submissions.last().unwrap();
        let rcpt_to = submission["envelope"]["rcptTo"].as_array().unwrap();
        let emails: Vec<&str> = rcpt_to
            .iter()
            .filter_map(|item| item["email"].as_str())
            .collect();
        assert!(emails.contains(&"bob@example.net"));
        assert!(emails.contains(&"carol@example.net"));
        assert!(emails.contains(&"secret@example.net"));
    }

    let draft_list = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-drafts",
            None,
            &[],
        )
        .await;
    assert_eq!(draft_list.status, StatusCode::OK);
    assert_eq!(draft_list.json["total"], 0);

    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let unauthorized = app
        .send(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({ "subject": "No session", "text_body": "Body" })),
            &[],
        )
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn webmail_bulk_actions_archive_spam_and_delete_work() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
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
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    {
        *fake.identities.lock().expect("fake identities lock") = vec![json!({
            "id": "id1",
            "name": "Alice",
            "email": "alice@example.com"
        })];
        *fake.mail_folders.lock().expect("fake folders lock") = vec![
            json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
            json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
            json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
            json!({ "id": "f-junk", "name": "Junk Mail", "role": "junk" }),
            json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
        ];
        *fake.mail_emails.lock().expect("fake emails lock") = vec![
            json!({
                "id": "m1", "threadId": "t1", "subject": "One",
                "keywords": {}, "mailboxIds": { "f-inbox": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T01:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
            json!({
                "id": "m2", "threadId": "t2", "subject": "Two",
                "keywords": { "$seen": true }, "mailboxIds": { "f-inbox": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T02:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
            json!({
                "id": "m3", "threadId": "t3", "subject": "Three",
                "keywords": {}, "mailboxIds": { "f-junk": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T03:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
            json!({
                "id": "m4", "threadId": "t4", "subject": "Four",
                "keywords": { "$seen": true }, "mailboxIds": { "f-trash": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T04:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
        ];
    }
    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);

    let no_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "mark_read" })),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let empty_ids = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": [], "action": "mark_read" })),
        )
        .await;
    assert_eq!(empty_ids.status, StatusCode::BAD_REQUEST);
    let too_many = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({
                "ids": (0..101).map(|index| format!("m{index}")).collect::<Vec<_>>(),
                "action": "mark_read"
            })),
        )
        .await;
    assert_eq!(too_many.status, StatusCode::BAD_REQUEST);
    let bad_action = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "forward" })),
        )
        .await;
    assert_eq!(bad_action.status, StatusCode::BAD_REQUEST);
    let missing_move_target = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "move" })),
        )
        .await;
    assert_eq!(missing_move_target.status, StatusCode::BAD_REQUEST);
    let unknown_move_target = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "move", "mailbox_id": "missing" })),
        )
        .await;
    assert_eq!(unknown_move_target.status, StatusCode::BAD_REQUEST);
    let missing_message = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1", "missing"], "action": "mark_read" })),
        )
        .await;
    assert_eq!(missing_message.status, StatusCode::NOT_FOUND);
    assert_eq!(missing_message.json["code"], "message_not_found");

    let marked = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1", "m2", "m1"], "action": "mark_read" })),
        )
        .await;
    assert_eq!(marked.status, StatusCode::OK, "{:?}", marked.json);
    assert_eq!(marked.json["updated"], 2);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        for id in ["m1", "m2"] {
            let email = emails.iter().find(|email| email["id"] == id).unwrap();
            assert_eq!(email["keywords"]["$seen"], true);
        }
    }
    let unread = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m2"], "action": "mark_unread" })),
        )
        .await;
    assert_eq!(unread.status, StatusCode::OK);
    let starred = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "star" })),
        )
        .await;
    assert_eq!(starred.status, StatusCode::OK);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        let m1 = emails.iter().find(|email| email["id"] == "m1").unwrap();
        let m2 = emails.iter().find(|email| email["id"] == "m2").unwrap();
        let m3 = emails.iter().find(|email| email["id"] == "m3").unwrap();
        assert_eq!(m1["keywords"]["$flagged"], true);
        assert!(m2["keywords"].get("$seen").is_none());
        let _ = m3;
    }

    let archived = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "archive" })),
        )
        .await;
    assert_eq!(archived.status, StatusCode::OK, "{:?}", archived.json);
    assert_eq!(archived.json["updated"], 1);
    let archive_id = {
        let folders = fake.mail_folders.lock().expect("fake folders lock");
        let archives: Vec<&Value> = folders
            .iter()
            .filter(|folder| folder["name"] == "Archive")
            .collect();
        assert_eq!(archives.len(), 1);
        assert_eq!(archives[0]["role"], "archive");
        archives[0]["id"].as_str().unwrap().to_owned()
    };
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        let m1 = emails.iter().find(|email| email["id"] == "m1").unwrap();
        assert_eq!(m1["mailboxIds"].get(&archive_id), Some(&json!(true)));
        assert!(m1["mailboxIds"].get("f-inbox").is_none());
    }
    let archived_again = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "archive" })),
        )
        .await;
    assert_eq!(archived_again.status, StatusCode::OK);
    {
        let folders = fake.mail_folders.lock().expect("fake folders lock");
        assert_eq!(
            folders
                .iter()
                .filter(|folder| folder["name"] == "Archive")
                .count(),
            1
        );
    }
    let folder_list = app
        .send(Method::GET, "/api/v1/mail/folders", None, &[])
        .await;
    assert!(
        folder_list.json["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|folder| folder["role"] == "archive")
    );

    let moved = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m2"], "action": "move", "mailbox_id": "f-junk" })),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK);
    let spam = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m2"], "action": "spam" })),
        )
        .await;
    assert_eq!(spam.status, StatusCode::OK);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        let m2 = emails.iter().find(|email| email["id"] == "m2").unwrap();
        assert_eq!(m2["mailboxIds"].get("f-junk"), Some(&json!(true)));
        assert_eq!(m2["keywords"]["$junk"], true);
        assert!(m2["keywords"].get("$notjunk").is_none());
    }
    let not_spam = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m2", "m3"], "action": "not_spam" })),
        )
        .await;
    assert_eq!(not_spam.status, StatusCode::OK);
    assert_eq!(not_spam.json["updated"], 2);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        for id in ["m2", "m3"] {
            let email = emails.iter().find(|email| email["id"] == id).unwrap();
            assert_eq!(email["mailboxIds"].get("f-inbox"), Some(&json!(true)));
            assert!(email["mailboxIds"].get("f-junk").is_none());
            assert!(email["keywords"].get("$junk").is_none());
            assert_eq!(email["keywords"]["$notjunk"], true);
        }
    }

    let deleted = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1", "m4"], "action": "delete" })),
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.json);
    assert_eq!(deleted.json["updated"], 2);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        assert!(!emails.iter().any(|email| email["id"] == "m4"));
        let m1 = emails.iter().find(|email| email["id"] == "m1").unwrap();
        assert_eq!(m1["mailboxIds"].get("f-trash"), Some(&json!(true)));
        assert!(m1["mailboxIds"].get(&archive_id).is_none());
    }
    let deleted_permanently = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "delete" })),
        )
        .await;
    assert_eq!(deleted_permanently.status, StatusCode::OK);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        assert!(!emails.iter().any(|email| email["id"] == "m1"));
    }

    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let unauthorized = app
        .send(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m2"], "action": "mark_read" })),
            &[],
        )
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn webmail_threads_return_sorted_conversation_messages() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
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
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    {
        let email = |id: &str, thread: &str, subject: &str, received: &str, seen: bool| {
            json!({
                "id": id,
                "threadId": thread,
                "subject": subject,
                "from": [{ "name": "Bob", "email": "bob@example.net" }],
                "to": [{ "email": "alice@example.com" }],
                "preview": format!("Preview for {subject}"),
                "receivedAt": received,
                "sentAt": received,
                "size": 42,
                "keywords": if seen { json!({ "$seen": true }) } else { json!({}) },
                "mailboxIds": { "f-inbox": true },
                "hasAttachment": false,
                "attachments": []
            })
        };
        *fake.mail_folders.lock().expect("fake folders lock") = vec![
            json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
            json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
            json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
            json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
        ];
        *fake.mail_emails.lock().expect("fake emails lock") = vec![
            email("m1", "t1", "First reply", "2026-12-28T11:00:00Z", true),
            email("m2", "t1", "Thread root", "2026-12-28T09:00:00Z", false),
            email("m3", "t1", "Second reply", "2026-12-28T10:00:00Z", false),
            email("m4", "t2", "Separate", "2026-12-28T12:00:00Z", false),
        ];
    }
    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);

    let raw_list = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&group_threads=false",
            None,
            &[],
        )
        .await;
    assert_eq!(raw_list.status, StatusCode::OK, "{:?}", raw_list.json);
    assert_eq!(raw_list.json["total"], 4);
    assert_eq!(raw_list.json["items"].as_array().map(Vec::len), Some(4));

    let grouped = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&group_threads=true",
            None,
            &[],
        )
        .await;
    assert_eq!(grouped.status, StatusCode::OK, "{:?}", grouped.json);
    assert_eq!(grouped.json["total"], 2);
    let grouped_items = grouped.json["items"].as_array().unwrap();
    assert_eq!(grouped_items.len(), 2);
    assert_eq!(grouped_items[0]["id"], "m4");
    assert_eq!(grouped_items[0]["thread_count"], 1);
    assert_eq!(grouped_items[0]["thread_unread"], 1);
    assert_eq!(grouped_items[0]["thread_message_ids"], json!(["m4"]));
    assert_eq!(grouped_items[1]["id"], "m1");
    assert_eq!(grouped_items[1]["thread_count"], 3);
    assert_eq!(grouped_items[1]["thread_unread"], 2);
    let grouped_ids: Vec<&str> = grouped_items[1]["thread_message_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(grouped_ids.len(), 3);
    assert!(grouped_ids.contains(&"m1"));
    assert!(grouped_ids.contains(&"m2"));
    assert!(grouped_ids.contains(&"m3"));

    let paged = app
        .send(
            Method::GET,
            "/api/v1/mail/messages?mailbox_id=f-inbox&group_threads=true&limit=1",
            None,
            &[],
        )
        .await;
    assert_eq!(paged.status, StatusCode::OK);
    assert_eq!(paged.json["total"], 2);
    assert_eq!(paged.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(paged.json["items"][0]["id"], "m4");

    let thread = app
        .send(Method::GET, "/api/v1/mail/threads/t1", None, &[])
        .await;
    assert_eq!(thread.status, StatusCode::OK, "{:?}", thread.json);
    assert_eq!(thread.json["id"], "t1");
    let items = thread.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let ids: Vec<&str> = items
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["m2", "m3", "m1"]);
    assert_eq!(items[0]["subject"], "Thread root");
    assert_eq!(items[0]["thread_id"], "t1");
    let single = app
        .send(Method::GET, "/api/v1/mail/threads/t2", None, &[])
        .await;
    assert_eq!(single.status, StatusCode::OK);
    assert_eq!(single.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(single.json["items"][0]["id"], "m4");
    let missing = app
        .send(Method::GET, "/api/v1/mail/threads/not-found", None, &[])
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.json["code"], "thread_not_found");

    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let unauthorized = app
        .send(Method::GET, "/api/v1/mail/threads/t1", None, &[])
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mailbox_labels_create_filter_bulk_apply_and_delete_cleanup() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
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
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    {
        *fake.mail_folders.lock().expect("fake folders lock") = vec![
            json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
            json!({ "id": "f-junk", "name": "Junk Mail", "role": "junk" }),
            json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
            json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
            json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
        ];
        *fake.mail_emails.lock().expect("fake emails lock") = vec![
            json!({
                "id": "m1", "threadId": "t1", "subject": "Work mail",
                "keywords": {}, "mailboxIds": { "f-inbox": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T01:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
            json!({
                "id": "m2", "threadId": "t2", "subject": "Another mail",
                "keywords": { "$seen": true }, "mailboxIds": { "f-inbox": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T02:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
            json!({
                "id": "m3", "threadId": "t3", "subject": "Junk mail",
                "keywords": {}, "mailboxIds": { "f-junk": true },
                "from": [], "to": [], "preview": "", "receivedAt": "2026-12-28T03:00:00Z",
                "size": 10, "hasAttachment": false, "attachments": []
            }),
        ];
    }
    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);

    let labels = app
        .send(Method::GET, "/api/v1/mail/labels", None, &[])
        .await;
    assert_eq!(labels.status, StatusCode::OK);
    assert_eq!(labels.json["items"].as_array().map(Vec::len), Some(0));

    let no_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/labels",
            Some(json!({ "name": "Work" })),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    for invalid in [
        json!({ "name": "   " }),
        json!({ "name": "$junk" }),
        json!({ "name": "bad\nlabel" }),
        json!({ "name": "x".repeat(41) }),
    ] {
        let response = app
            .send_mail_csrf(Method::POST, "/api/v1/mail/labels", Some(invalid))
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
    }
    let work = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/labels",
            Some(json!({ "name": "  Work  " })),
        )
        .await;
    assert_eq!(work.status, StatusCode::CREATED, "{:?}", work.json);
    let work_id = work.json["id"].as_i64().unwrap();
    let work_keyword = work.json["keyword"].as_str().unwrap().to_owned();
    assert_eq!(work.json["name"], "Work");
    assert!(work_keyword.starts_with("dmail-label-"));
    let duplicate = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/labels",
            Some(json!({ "name": "work" })),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.json["code"], "label_exists");
    let receipts = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/labels",
            Some(json!({ "name": "Receipts" })),
        )
        .await;
    assert_eq!(receipts.status, StatusCode::CREATED, "{:?}", receipts.json);
    let receipts_id = receipts.json["id"].as_i64().unwrap();
    let labels = app
        .send(Method::GET, "/api/v1/mail/labels", None, &[])
        .await;
    assert_eq!(labels.json["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(labels.json["items"][0]["name"], "Work");

    let label_without_id = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "add_label" })),
        )
        .await;
    assert_eq!(label_without_id.status, StatusCode::BAD_REQUEST);
    let unknown_label = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "add_label", "label_id": 999 })),
        )
        .await;
    assert_eq!(unknown_label.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_label.json["code"], "label_not_found");

    let applied = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1", "m2"], "action": "add_label", "label_id": work_id })),
        )
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.json);
    assert_eq!(applied.json["updated"], 2);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        for id in ["m1", "m2"] {
            let email = emails.iter().find(|email| email["id"] == id).unwrap();
            assert_eq!(email["keywords"].get(&work_keyword), Some(&json!(true)));
        }
    }
    let filtered = app
        .send(
            Method::GET,
            &format!("/api/v1/mail/messages?label_id={work_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(filtered.status, StatusCode::OK, "{:?}", filtered.json);
    assert_eq!(filtered.json["total"], 2);
    let items = filtered.json["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .all(|item| item["label_keywords"] == json!([work_keyword]))
    );
    let removed = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages/bulk",
            Some(json!({ "ids": ["m1"], "action": "remove_label", "label_id": work_id })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.json);
    let filtered = app
        .send(
            Method::GET,
            &format!("/api/v1/mail/messages?label_id={work_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(filtered.json["total"], 1);
    assert_eq!(filtered.json["items"][0]["id"], "m2");
    let other_label = app
        .send(Method::GET, "/api/v1/mail/messages?label_id=999", None, &[])
        .await;
    assert_eq!(other_label.status, StatusCode::NOT_FOUND);
    assert_eq!(other_label.json["code"], "label_not_found");

    let delete_without_csrf = app
        .send(
            Method::DELETE,
            &format!("/api/v1/mail/labels/{work_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(delete_without_csrf.status, StatusCode::FORBIDDEN);
    let delete_missing = app
        .send_mail_csrf(Method::DELETE, "/api/v1/mail/labels/999", None)
        .await;
    assert_eq!(delete_missing.status, StatusCode::NOT_FOUND);
    let deleted = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/labels/{work_id}"),
            None,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    {
        let emails = fake.mail_emails.lock().expect("fake emails lock");
        let m2 = emails.iter().find(|email| email["id"] == "m2").unwrap();
        assert!(m2["keywords"].get(&work_keyword).is_none());
    }
    let labels = app
        .send(Method::GET, "/api/v1/mail/labels", None, &[])
        .await;
    assert_eq!(labels.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(labels.json["items"][0]["name"], "Receipts");
    assert_eq!(labels.json["items"][0]["id"], receipts_id);
    let still_orphaned = app
        .send(
            Method::GET,
            &format!("/api/v1/mail/messages?label_id={work_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(still_orphaned.status, StatusCode::NOT_FOUND);

    let sender_lists = app
        .send(Method::GET, "/api/v1/mail/sender-lists", None, &[])
        .await;
    assert_eq!(
        sender_lists.status,
        StatusCode::OK,
        "{:?}",
        sender_lists.json
    );
    assert_eq!(sender_lists.json["items"].as_array().map(Vec::len), Some(0));
    let sender_without_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/sender-lists",
            Some(json!({ "list": "allow", "entry": "boss@example.com" })),
            &[],
        )
        .await;
    assert_eq!(sender_without_csrf.status, StatusCode::FORBIDDEN);
    let invalid_list = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/sender-lists",
            Some(json!({ "list": "maybe", "entry": "boss@example.com" })),
        )
        .await;
    assert_eq!(invalid_list.status, StatusCode::BAD_REQUEST);
    let invalid_entry = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/sender-lists",
            Some(json!({ "list": "deny", "entry": "not a sender" })),
        )
        .await;
    assert_eq!(invalid_entry.status, StatusCode::BAD_REQUEST);
    let deny = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/sender-lists",
            Some(json!({ "list": "deny", "entry": " SPAM.Example " })),
        )
        .await;
    assert_eq!(deny.status, StatusCode::CREATED, "{:?}", deny.json);
    assert_eq!(deny.json["list"], "deny");
    assert_eq!(deny.json["entry"], "spam.example");
    let deny_id = deny.json["id"].as_i64().unwrap();
    let allow = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/sender-lists",
            Some(json!({ "list": "allow", "entry": "Boss@Example.com" })),
        )
        .await;
    assert_eq!(allow.status, StatusCode::CREATED, "{:?}", allow.json);
    assert_eq!(allow.json["entry"], "boss@example.com");
    let duplicate = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/sender-lists",
            Some(json!({ "list": "allow", "entry": "boss@example.com" })),
        )
        .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.json["code"], "sender_list_entry_exists");
    {
        let scripts = fake.sieve_scripts.lock().expect("fake sieve scripts lock");
        let blob_id = scripts[0]["blobId"].as_str().unwrap().to_owned();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let content = blobs
            .iter()
            .find(|(id, _)| id == &blob_id)
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(content.contains("address :domain :is \"From\" \"spam.example\""));
        assert!(content.contains("fileinto \"Junk Mail\";"));
        assert!(content.contains("address :is \"From\" \"boss@example.com\""));
        assert!(content.contains("addflag \"$notjunk\";"));
        assert!(content.find("# Sender denylist") < content.find("# Sender allowlist"));
    }
    let lists_after = app
        .send(Method::GET, "/api/v1/mail/sender-lists", None, &[])
        .await;
    assert_eq!(lists_after.json["items"].as_array().map(Vec::len), Some(2));
    let delete_without_csrf = app
        .send(
            Method::DELETE,
            &format!("/api/v1/mail/sender-lists/{deny_id}"),
            None,
            &[],
        )
        .await;
    assert_eq!(delete_without_csrf.status, StatusCode::FORBIDDEN);
    let deleted_deny = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/sender-lists/{deny_id}"),
            None,
        )
        .await;
    assert_eq!(deleted_deny.status, StatusCode::NO_CONTENT);
    let missing_deny = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/sender-lists/{deny_id}"),
            None,
        )
        .await;
    assert_eq!(missing_deny.status, StatusCode::NOT_FOUND);
    {
        let scripts = fake.sieve_scripts.lock().expect("fake sieve scripts lock");
        let blob_id = scripts[0]["blobId"].as_str().unwrap().to_owned();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let content = blobs
            .iter()
            .find(|(id, _)| id == &blob_id)
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(!content.contains("spam.example"));
        assert!(content.contains("boss@example.com"));
    }

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"mail.label_created"));
    assert!(actions.contains(&"mail.label_deleted"));
    assert!(actions.contains(&"mail.sender_list_added"));
    assert!(actions.contains(&"mail.sender_list_removed"));

    let logout = app
        .send_mail_csrf(Method::POST, "/api/v1/mail/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let unauthorized = app
        .send(Method::GET, "/api/v1/mail/labels", None, &[])
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn antispam_settings_and_domain_lists_sync_to_stalwart() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let initial = app
        .send(Method::GET, "/api/v1/admin/antispam", None, &[])
        .await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(initial.json["enabled"], true);
    assert_eq!(initial.json["score_spam"], 5.0);
    assert_eq!(initial.json["score_reject"], 0.0);
    assert_eq!(initial.json["score_discard"], 0.0);
    assert_eq!(initial.json["trust_contacts"], true);
    assert_eq!(initial.json["trust_replies"], true);
    assert_eq!(
        initial.json["blocked_domains"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(
        initial.json["trusted_domains"].as_array().map(Vec::len),
        Some(0)
    );

    let no_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/antispam",
            Some(json!({
                "enabled": true, "score_spam": 5, "score_reject": 0, "score_discard": 0,
                "trust_contacts": true, "trust_replies": true,
                "blocked_domains": [], "trusted_domains": []
            })),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let base = json!({
        "enabled": true,
        "score_spam": 5.0,
        "score_reject": 15.0,
        "score_discard": 0.0,
        "trust_contacts": true,
        "trust_replies": true,
        "blocked_domains": [],
        "trusted_domains": []
    });
    for (field, value) in [
        ("score_spam", json!(0)),
        ("score_spam", json!(101)),
        ("score_reject", json!(3)),
        ("score_discard", json!(2)),
        ("blocked_domains", json!(["not a domain"])),
        (
            "blocked_domains",
            json!(
                (0..101)
                    .map(|i| format!("bad{i}.example"))
                    .collect::<Vec<_>>()
            ),
        ),
    ] {
        let mut payload = base.clone();
        payload[field] = value;
        let response = app
            .send_csrf(Method::PUT, "/api/v1/admin/antispam", Some(payload))
            .await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{field}: {:?}",
            response.json
        );
    }
    let mut conflict = base.clone();
    conflict["blocked_domains"] = json!(["example.test"]);
    conflict["trusted_domains"] = json!(["example.test"]);
    let conflict_response = app
        .send_csrf(Method::PUT, "/api/v1/admin/antispam", Some(conflict))
        .await;
    assert_eq!(conflict_response.status, StatusCode::BAD_REQUEST);

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/antispam",
            Some(json!({
                "enabled": true,
                "score_spam": 6.5,
                "score_reject": 15.0,
                "score_discard": 0.0,
                "trust_contacts": false,
                "trust_replies": true,
                "blocked_domains": [" Spam.Example ", "*.bad.example", "spam.example"],
                "trusted_domains": ["trusted.example", "*.Good.Example"]
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["score_spam"], 6.5);
    assert_eq!(saved.json["trust_contacts"], false);
    assert_eq!(
        saved.json["blocked_domains"],
        json!(["spam.example", "*.bad.example"])
    );
    assert_eq!(
        saved.json["trusted_domains"],
        json!(["trusted.example", "*.good.example"])
    );
    {
        let settings = fake.spam_settings.lock().expect("fake spam settings lock");
        assert_eq!(settings["enable"], true);
        assert_eq!(settings["scoreSpam"], 6.5);
        assert_eq!(settings["scoreReject"], 15.0);
        assert_eq!(settings["scoreDiscard"], 0.0);
        assert_eq!(settings["trustContacts"], false);
        assert_eq!(settings["trustReplies"], true);
    }
    {
        let keys = fake.lookup_keys.lock().expect("fake lookup keys lock");
        assert_eq!(keys.len(), 4);
        let blocked: Vec<&Value> = keys
            .iter()
            .filter(|key| key["namespace"] == "blocked-domains")
            .collect();
        assert_eq!(blocked.len(), 2);
        assert!(
            blocked
                .iter()
                .any(|key| key["key"] == "spam.example" && key["isGlobPattern"] == false)
        );
        assert!(
            blocked
                .iter()
                .any(|key| key["key"] == "*.bad.example" && key["isGlobPattern"] == true)
        );
        let trusted: Vec<&Value> = keys
            .iter()
            .filter(|key| key["namespace"] == "trusted-domains")
            .collect();
        assert_eq!(trusted.len(), 2);
        assert!(
            trusted
                .iter()
                .any(|key| key["key"] == "*.good.example" && key["isGlobPattern"] == true)
        );
    }
    assert_eq!(
        fake.reload_count.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        fake.lookup_reload_count
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    let updated = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/antispam",
            Some(json!({
                "enabled": false,
                "score_spam": 7.0,
                "score_reject": 0.0,
                "score_discard": 20.0,
                "trust_contacts": true,
                "trust_replies": false,
                "blocked_domains": ["spam.example"],
                "trusted_domains": ["trusted.example", "*.good.example", "new.example"]
            })),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["enabled"], false);
    assert_eq!(updated.json["score_discard"], 20.0);
    assert_eq!(updated.json["blocked_domains"], json!(["spam.example"]));
    assert_eq!(
        updated.json["trusted_domains"].as_array().map(Vec::len),
        Some(3)
    );
    {
        let keys = fake.lookup_keys.lock().expect("fake lookup keys lock");
        assert_eq!(keys.len(), 4);
        assert!(!keys.iter().any(|key| key["key"] == "*.bad.example"));
        assert!(
            keys.iter()
                .any(|key| key["key"] == "new.example" && key["namespace"] == "trusted-domains")
        );
    }
    assert_eq!(
        fake.reload_count.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(
        fake.lookup_reload_count
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );

    let unchanged_domains = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/antispam",
            Some(json!({
                "enabled": true,
                "score_spam": 5.0,
                "score_reject": 15.0,
                "score_discard": 0.0,
                "trust_contacts": true,
                "trust_replies": true,
                "blocked_domains": ["spam.example"],
                "trusted_domains": ["trusted.example", "*.good.example", "new.example"]
            })),
        )
        .await;
    assert_eq!(unchanged_domains.status, StatusCode::OK);
    assert_eq!(
        fake.reload_count.load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    assert_eq!(
        fake.lookup_reload_count
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );

    let loaded = app
        .send(Method::GET, "/api/v1/admin/antispam", None, &[])
        .await;
    assert_eq!(loaded.status, StatusCode::OK);
    assert_eq!(loaded.json["score_spam"], 5.0);
    assert_eq!(loaded.json["blocked_domains"], json!(["spam.example"]));
    assert_eq!(
        loaded.json["trusted_domains"],
        json!(["trusted.example", "*.good.example", "new.example"])
    );

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"antispam.updated"));

    app.send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    let unauthorized = app
        .send(Method::GET, "/api/v1/admin/antispam", None, &[])
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn security_policy_validates_persists_and_changes_auth_behavior() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let defaults = app
        .send(Method::GET, "/api/v1/admin/security", None, &[])
        .await;
    assert_eq!(defaults.status, StatusCode::OK, "{:?}", defaults.json);
    assert_eq!(defaults.json["admin_session_hours"], 12);
    assert_eq!(defaults.json["admin_idle_minutes"], 30);
    assert_eq!(defaults.json["admin_max_failed_attempts"], 5);
    assert_eq!(defaults.json["admin_lockout_minutes"], 15);
    assert_eq!(defaults.json["mailbox_session_hours"], 12);
    assert_eq!(defaults.json["mailbox_idle_minutes"], 30);
    assert_eq!(defaults.json["mailbox_max_failed_attempts"], 5);
    assert_eq!(defaults.json["mailbox_lockout_minutes"], 15);
    assert_eq!(defaults.json["min_admin_password_length"], 12);
    assert_eq!(defaults.json["min_mailbox_password_length"], 12);

    let base = json!({
        "admin_session_hours": 2,
        "admin_idle_minutes": 10,
        "admin_max_failed_attempts": 2,
        "admin_lockout_minutes": 1,
        "mailbox_session_hours": 3,
        "mailbox_idle_minutes": 15,
        "mailbox_max_failed_attempts": 2,
        "mailbox_lockout_minutes": 1,
        "min_admin_password_length": 16,
        "min_mailbox_password_length": 14
    });
    let no_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/security",
            Some(base.clone()),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    for (field, value) in [
        ("admin_session_hours", json!(0)),
        ("admin_session_hours", json!(169)),
        ("admin_idle_minutes", json!(4)),
        ("admin_max_failed_attempts", json!(0)),
        ("mailbox_max_failed_attempts", json!(21)),
        ("mailbox_idle_minutes", json!(1441)),
        ("min_admin_password_length", json!(7)),
        ("min_mailbox_password_length", json!(129)),
    ] {
        let mut payload = base.clone();
        payload[field] = value;
        let response = app
            .send_csrf(Method::PUT, "/api/v1/admin/security", Some(payload))
            .await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{field}: {:?}",
            response.json
        );
    }
    let saved = app
        .send_csrf(Method::PUT, "/api/v1/admin/security", Some(base.clone()))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["admin_session_hours"], 2);
    assert_eq!(saved.json["admin_idle_minutes"], 10);
    assert_eq!(saved.json["admin_max_failed_attempts"], 2);
    assert_eq!(saved.json["mailbox_session_hours"], 3);
    assert_eq!(saved.json["mailbox_idle_minutes"], 15);
    assert_eq!(saved.json["min_admin_password_length"], 16);
    assert_eq!(saved.json["min_mailbox_password_length"], 14);

    let short_admin = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Short Admin",
                "email": "short@example.com",
                "password": "12345678901234",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(short_admin.status, StatusCode::BAD_REQUEST);
    let new_admin = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Long Admin",
                "email": "long@example.com",
                "password": "1234567890123456",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(
        new_admin.status,
        StatusCode::CREATED,
        "{:?}",
        new_admin.json
    );

    let domain = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/domains",
            Some(json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(domain.status, StatusCode::CREATED);
    let short_mailbox = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "1234567890123",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(short_mailbox.status, StatusCode::BAD_REQUEST);
    let mailbox = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/mailboxes",
            Some(json!({
                "name": "alice",
                "domain_id": "d1",
                "password": "12345678901234",
                "quota_mb": 512
            })),
        )
        .await;
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    let short_reset = app
        .send_csrf(
            Method::PATCH,
            "/api/v1/admin/mailboxes/d1",
            Some(json!({ "password": "1234567890123" })),
        )
        .await;
    assert_eq!(short_reset.status, StatusCode::BAD_REQUEST);

    // Two failed mailbox logins lock the account under the configured threshold.
    for _ in 0..2 {
        let failed = app
            .send(
                Method::POST,
                "/api/v1/mail/auth/login",
                Some(json!({
                    "email": "alice@example.com",
                    "password": "wrong password 123"
                })),
                &[],
            )
            .await;
        assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    }
    let locked = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "12345678901234"
            })),
            &[],
        )
        .await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(locked.json["code"], "too_many_attempts");

    let loaded = app
        .send(Method::GET, "/api/v1/admin/security", None, &[])
        .await;
    assert_eq!(loaded.status, StatusCode::OK);
    assert_eq!(loaded.json["min_mailbox_password_length"], 14);
    assert_eq!(loaded.json["admin_max_failed_attempts"], 2);

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"security.updated"));
    let _ = fake;

    // A fresh admin login session gets the configured 2-hour absolute expiry.
    let login = app
        .send(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({
                "email": "admin@example.com",
                "password": "correct horse battery staple"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);
    let session_hours: f64 = sqlx::query_scalar(
        "SELECT (julianday(expires_at) - julianday('now')) * 24.0
         FROM admin_sessions ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert!(
        (1.8..=2.1).contains(&session_hours),
        "expected ~2h session expiry, got {session_hours}h"
    );

    // Two failed admin logins lock the account under the configured threshold.
    for _ in 0..2 {
        let failed = app
            .send(
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({
                    "email": "admin@example.com",
                    "password": "wrong password 123"
                })),
                &[],
            )
            .await;
        assert_eq!(failed.status, StatusCode::UNAUTHORIZED);
    }
    let admin_locked = app
        .send(
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({
                "email": "admin@example.com",
                "password": "correct horse battery staple"
            })),
            &[],
        )
        .await;
    assert_eq!(admin_locked.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn mailbox_filters_and_vacation_manage_sieve_script_and_vacation_response() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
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
    assert_eq!(mailbox.status, StatusCode::CREATED);
    {
        *fake.mail_folders.lock().expect("fake folders lock") = vec![
            json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
            json!({ "id": "f-junk", "name": "Junk Mail", "role": "junk" }),
            json!({ "id": "f-archive", "name": "Archive", "role": null }),
            json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
            json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
            json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
        ];
    }
    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({
                "email": "alice@example.com",
                "password": "mailbox password 123"
            })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);

    let vacation = app
        .send(Method::GET, "/api/v1/mail/vacation", None, &[])
        .await;
    assert_eq!(vacation.status, StatusCode::OK, "{:?}", vacation.json);
    assert_eq!(vacation.json["enabled"], false);
    let vacation_without_csrf = app
        .send(
            Method::PATCH,
            "/api/v1/mail/vacation",
            Some(json!({ "enabled": true, "text_body": "Away" })),
            &[],
        )
        .await;
    assert_eq!(vacation_without_csrf.status, StatusCode::FORBIDDEN);
    let vacation_empty = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/vacation",
            Some(json!({ "enabled": true, "subject": "Away", "text_body": "  " })),
        )
        .await;
    assert_eq!(vacation_empty.status, StatusCode::BAD_REQUEST);
    let vacation_long_subject = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/vacation",
            Some(json!({
                "enabled": true,
                "subject": "x".repeat(201),
                "text_body": "Away"
            })),
        )
        .await;
    assert_eq!(vacation_long_subject.status, StatusCode::BAD_REQUEST);
    let vacation_saved = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/vacation",
            Some(json!({
                "enabled": true,
                "subject": " Out of office ",
                "text_body": "I am away and will reply soon."
            })),
        )
        .await;
    assert_eq!(
        vacation_saved.status,
        StatusCode::OK,
        "{:?}",
        vacation_saved.json
    );
    assert_eq!(vacation_saved.json["enabled"], true);
    assert_eq!(vacation_saved.json["subject"], "Out of office");
    let vacation = app
        .send(Method::GET, "/api/v1/mail/vacation", None, &[])
        .await;
    assert_eq!(vacation.json["enabled"], true);
    assert_eq!(vacation.json["text_body"], "I am away and will reply soon.");

    let filters = app
        .send(Method::GET, "/api/v1/mail/filters", None, &[])
        .await;
    assert_eq!(filters.status, StatusCode::OK);
    assert_eq!(filters.json["items"].as_array().map(Vec::len), Some(0));
    assert_eq!(filters.json["script_name"], "dmail-filters");

    let filter_without_csrf = app
        .send(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({
                "from_contains": "boss@example.com",
                "action": "move",
                "target_mailbox": "Archive"
            })),
            &[],
        )
        .await;
    assert_eq!(filter_without_csrf.status, StatusCode::FORBIDDEN);
    let no_conditions = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({ "action": "mark_read" })),
        )
        .await;
    assert_eq!(no_conditions.status, StatusCode::BAD_REQUEST);
    let bad_action = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({ "from_contains": "x", "action": "forward" })),
        )
        .await;
    assert_eq!(bad_action.status, StatusCode::BAD_REQUEST);
    let missing_target = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({ "from_contains": "x", "action": "move" })),
        )
        .await;
    assert_eq!(missing_target.status, StatusCode::BAD_REQUEST);
    let unknown_target = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({
                "from_contains": "x",
                "action": "move",
                "target_mailbox": "Missing"
            })),
        )
        .await;
    assert_eq!(unknown_target.status, StatusCode::BAD_REQUEST);

    let boss = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({
                "name": " Boss ",
                "from_contains": " boss@example.com ",
                "subject_contains": "Urgent",
                "action": "move",
                "target_mailbox": "Archive"
            })),
        )
        .await;
    assert_eq!(boss.status, StatusCode::CREATED, "{:?}", boss.json);
    assert_eq!(boss.json["name"], "Boss");
    assert_eq!(boss.json["enabled"], true);
    assert_eq!(boss.json["action"], "move");
    assert_eq!(boss.json["target_mailbox"], "Archive");
    {
        let scripts = fake.sieve_scripts.lock().expect("fake sieve scripts lock");
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0]["name"], "dmail-filters");
        assert_eq!(scripts[0]["isActive"], true);
        let blob_id = scripts[0]["blobId"].as_str().unwrap().to_owned();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let content = blobs
            .iter()
            .find(|(id, _)| id == &blob_id)
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(content.contains("header :contains \"From\" \"boss@example.com\""));
        assert!(content.contains("header :contains \"Subject\" \"Urgent\""));
        assert!(content.contains("fileinto \"Archive\";"));
        assert!(content.contains("stop;"));
    }

    let invoice = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({
                "name": "Invoices",
                "body_contains": "invoice",
                "action": "mark_read"
            })),
        )
        .await;
    assert_eq!(invoice.status, StatusCode::CREATED, "{:?}", invoice.json);
    let invoice_id = invoice.json["id"].as_i64().unwrap();
    let boss_id = boss.json["id"].as_i64().unwrap();
    {
        let scripts = fake.sieve_scripts.lock().expect("fake sieve scripts lock");
        assert_eq!(scripts.len(), 1);
        let blob_id = scripts[0]["blobId"].as_str().unwrap().to_owned();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let content = blobs
            .iter()
            .find(|(id, _)| id == &blob_id)
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(content.contains("body :contains \"invoice\""));
        assert!(content.contains("addflag \"\\\\Seen\";"));
        assert!(content.contains("fileinto \"Archive\";"));
    }

    let label = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/labels",
            Some(json!({ "name": "Filtered" })),
        )
        .await;
    assert_eq!(label.status, StatusCode::CREATED, "{:?}", label.json);
    let label_id = label.json["id"].as_i64().unwrap();
    let label_keyword = label.json["keyword"].as_str().unwrap().to_owned();
    assert!(label_keyword.starts_with("dmail-label-"));

    let missing_label_target = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({ "from_contains": "alerts@example.com", "action": "label" })),
        )
        .await;
    assert_eq!(missing_label_target.status, StatusCode::BAD_REQUEST);
    let unknown_label = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({
                "from_contains": "alerts@example.com",
                "action": "label",
                "target_label_id": 9999
            })),
        )
        .await;
    assert_eq!(unknown_label.status, StatusCode::BAD_REQUEST);
    let label_filter = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/filters",
            Some(json!({
                "name": "Alert labels",
                "from_contains": "alerts@example.com",
                "action": "label",
                "target_label_id": label_id
            })),
        )
        .await;
    assert_eq!(
        label_filter.status,
        StatusCode::CREATED,
        "{:?}",
        label_filter.json
    );
    assert_eq!(label_filter.json["action"], "label");
    assert_eq!(label_filter.json["target_label_id"], label_id);
    assert!(label_filter.json.get("target_label_keyword").is_none());
    let label_filter_id = label_filter.json["id"].as_i64().unwrap();
    {
        let scripts = fake.sieve_scripts.lock().expect("fake sieve scripts lock");
        let blob_id = scripts[0]["blobId"].as_str().unwrap().to_owned();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let content = blobs
            .iter()
            .find(|(id, _)| id == &blob_id)
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(content.contains(&format!("addflag \"{label_keyword}\";")));
        assert!(content.contains("header :contains \"From\" \"alerts@example.com\""));
    }
    let label_in_use = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/labels/{label_id}"),
            None,
        )
        .await;
    assert_eq!(label_in_use.status, StatusCode::CONFLICT);
    assert_eq!(label_in_use.json["code"], "label_in_use");
    let deleted_label_filter = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/filters/{label_filter_id}"),
            None,
        )
        .await;
    assert_eq!(deleted_label_filter.status, StatusCode::NO_CONTENT);
    let deleted_label = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/labels/{label_id}"),
            None,
        )
        .await;
    assert_eq!(deleted_label.status, StatusCode::NO_CONTENT);

    let disabled = app
        .send_mail_csrf(
            Method::PATCH,
            &format!("/api/v1/mail/filters/{boss_id}"),
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK, "{:?}", disabled.json);
    assert_eq!(disabled.json["enabled"], false);
    {
        let scripts = fake.sieve_scripts.lock().expect("fake sieve scripts lock");
        let blob_id = scripts[0]["blobId"].as_str().unwrap().to_owned();
        let blobs = fake.blobs.lock().expect("fake blobs lock");
        let content = blobs
            .iter()
            .find(|(id, _)| id == &blob_id)
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(!content.contains("fileinto \"Archive\";"));
        assert!(content.contains("body :contains \"invoice\""));
    }

    let invalid_update = app
        .send_mail_csrf(
            Method::PATCH,
            &format!("/api/v1/mail/filters/{invoice_id}"),
            Some(json!({ "action": "forward" })),
        )
        .await;
    assert_eq!(invalid_update.status, StatusCode::BAD_REQUEST);
    let cleared_conditions = app
        .send_mail_csrf(
            Method::PATCH,
            &format!("/api/v1/mail/filters/{invoice_id}"),
            Some(json!({ "body_contains": "" })),
        )
        .await;
    assert_eq!(cleared_conditions.status, StatusCode::BAD_REQUEST);
    let missing_update = app
        .send_mail_csrf(
            Method::PATCH,
            "/api/v1/mail/filters/999",
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(missing_update.status, StatusCode::NOT_FOUND);

    let deleted = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/filters/{boss_id}"),
            None,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let deleted_missing = app
        .send_mail_csrf(
            Method::DELETE,
            &format!("/api/v1/mail/filters/{boss_id}"),
            None,
        )
        .await;
    assert_eq!(deleted_missing.status, StatusCode::NOT_FOUND);
    let filters = app
        .send(Method::GET, "/api/v1/mail/filters", None, &[])
        .await;
    assert_eq!(filters.json["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(filters.json["items"][0]["name"], "Invoices");

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    for expected in [
        "mail.vacation_updated",
        "mail.filter_created",
        "mail.filter_updated",
        "mail.filter_deleted",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action {expected}"
        );
    }
}

async fn wait_for_backup_run(app: &mut TestApp, run_id: i64) -> Value {
    for _ in 0..100 {
        let response = app
            .send(Method::GET, "/api/v1/admin/backups", None, &[])
            .await;
        assert_eq!(response.status, StatusCode::OK, "{:?}", response.json);
        if let Some(run) = response.json["runs"]
            .as_array()
            .and_then(|runs| runs.iter().find(|run| run["id"] == run_id))
            && run["status"] != "running"
        {
            return run.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("backup run {run_id} did not finish in time");
}

#[tokio::test]
async fn backup_local_run_snapshots_sqlite_prunes_retention_and_handles_failures() {
    let (stalwart_url, fake_stalwart) = spawn_fake_stalwart_with_state().await;
    let backup_root = temp_test_dir("backup-local");
    let mut app = TestApp::with_stalwart_and_backups(&stalwart_url, &backup_root).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let initial = app
        .send(Method::GET, "/api/v1/admin/backups", None, &[])
        .await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(initial.json["settings"]["enabled"], true);
    assert_eq!(initial.json["settings"]["target"], "local");
    assert_eq!(initial.json["settings"]["schedule_hours"], 6);
    assert_eq!(initial.json["settings"]["retention_count"], 28);
    assert_eq!(initial.json["settings"]["s3_secret_key_set"], false);
    assert_eq!(initial.json["settings"]["encryption_enabled"], false);
    assert_eq!(initial.json["settings"]["encryption_key_set"], false);
    assert_eq!(initial.json["runs"].as_array().map(Vec::len), Some(0));
    assert_eq!(initial.json["running"], false);
    assert!(initial.json["next_run_at"].is_string());

    for (field, value) in [
        ("schedule_hours", json!(0)),
        ("schedule_hours", json!(169)),
        ("retention_count", json!(0)),
        ("retention_count", json!(366)),
    ] {
        let mut payload = json!({
            "enabled": true,
            "target": "local",
            "schedule_hours": 6,
            "retention_count": 1
        });
        payload[field] = value;
        let invalid = app
            .send_csrf(Method::PUT, "/api/v1/admin/backups", Some(payload))
            .await;
        assert_eq!(
            invalid.status,
            StatusCode::BAD_REQUEST,
            "{field}: {:?}",
            invalid.json
        );
    }
    let no_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "local",
                "schedule_hours": 6,
                "retention_count": 1
            })),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "local",
                "schedule_hours": 6,
                "retention_count": 1
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["settings"]["schedule_hours"], 6);
    assert_eq!(saved.json["settings"]["retention_count"], 1);

    let started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{:?}", started.json);
    let first_run_id = started.json["id"].as_i64().expect("run id");
    assert_eq!(started.json["status"], "running");
    let first_run = wait_for_backup_run(&mut app, first_run_id).await;
    assert_eq!(first_run["status"], "success", "{first_run}");
    assert_eq!(first_run["target"], "local");
    assert_eq!(first_run["trigger"], "manual");
    let first_stalwart = first_run["stalwart_backup_name"]
        .as_str()
        .expect("stalwart backup name")
        .to_owned();
    assert!(first_stalwart.starts_with("backup-fake-"));
    let first_snapshot = first_run["sqlite_backup_name"]
        .as_str()
        .expect("sqlite snapshot name")
        .to_owned();
    assert!(first_run["stalwart_size_bytes"].as_i64().unwrap_or(0) > 0);
    assert!(first_run["sqlite_size_bytes"].as_i64().unwrap_or(0) > 0);
    assert_eq!(first_run["artifact_pruned"], false);
    let stalwart_dir = backup_root.join("stalwart").join(&first_stalwart);
    assert!(stalwart_dir.join("manifest.json").exists());
    let snapshot_path = backup_root.join("dmail").join(&first_snapshot);
    let snapshot_bytes = std::fs::read(&snapshot_path).expect("snapshot should exist");
    assert!(snapshot_bytes.starts_with(b"SQLite format 3\0"));
    let snapshot_options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&snapshot_path)
        .read_only(true);
    let snapshot_db = SqlitePool::connect_with(snapshot_options)
        .await
        .expect("snapshot should open");
    let snapshot_run_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM backup_runs WHERE id = ?")
            .bind(first_run_id)
            .fetch_one(&snapshot_db)
            .await
            .unwrap();
    assert_eq!(
        snapshot_run_rows, 0,
        "snapshot must not include its own in-progress run row"
    );
    let snapshot_admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&snapshot_db)
        .await
        .unwrap();
    assert_eq!(snapshot_admins, 1);
    snapshot_db.close().await;
    {
        let retention = fake_stalwart.data_retention.lock().expect("retention lock");
        assert_eq!(retention["backupTarget"]["@type"], "Disabled");
    }

    let second_started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(
        second_started.status,
        StatusCode::ACCEPTED,
        "{:?}",
        second_started.json
    );
    let second_run_id = second_started.json["id"].as_i64().expect("run id");
    let second_run = wait_for_backup_run(&mut app, second_run_id).await;
    assert_eq!(second_run["status"], "success", "{second_run}");
    let second_snapshot = second_run["sqlite_backup_name"]
        .as_str()
        .expect("second snapshot name")
        .to_owned();
    assert!(backup_root.join("dmail").join(&second_snapshot).exists());
    assert!(!snapshot_path.exists(), "old snapshot should be pruned");
    assert!(
        !stalwart_dir.exists(),
        "old local Stalwart backup should be pruned"
    );
    let dashboard = app
        .send(Method::GET, "/api/v1/admin/backups", None, &[])
        .await;
    let first_after_prune = dashboard.json["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|run| run["id"] == first_run_id)
        .cloned()
        .expect("first run remains in history");
    assert_eq!(first_after_prune["artifact_pruned"], true);

    *fake_stalwart
        .backup_fail_reason
        .lock()
        .expect("failure lock") = Some("simulated local backup failure".to_owned());
    let failed_started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(
        failed_started.status,
        StatusCode::ACCEPTED,
        "{:?}",
        failed_started.json
    );
    let failed_run_id = failed_started.json["id"].as_i64().expect("run id");
    let failed_run = wait_for_backup_run(&mut app, failed_run_id).await;
    assert_eq!(failed_run["status"], "failed", "{failed_run}");
    let error = failed_run["error"].as_str().unwrap_or_default();
    assert!(error.contains("simulated local backup failure"), "{error}");
    assert!(failed_run["stalwart_backup_name"].is_null());
    let snapshots: Vec<_> = std::fs::read_dir(backup_root.join("dmail"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(snapshots.len(), 1, "failed run should not leave a snapshot");
    {
        let retention = fake_stalwart.data_retention.lock().expect("retention lock");
        assert_eq!(retention["backupTarget"]["@type"], "Disabled");
    }

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"backup.settings_updated"));
    assert!(actions.contains(&"backup.completed"));
    assert!(actions.contains(&"backup.failed"));

    let created_admin = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Backup Operator",
                "email": "backup-operator@example.com",
                "password": "another correct horse battery",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(
        created_admin.status,
        StatusCode::CREATED,
        "{:?}",
        created_admin.json
    );
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let login = app
        .login_as(
            "backup-operator@example.com",
            "another correct horse battery",
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    complete_totp_enrollment(&mut app).await;
    let forbidden_get = app
        .send(Method::GET, "/api/v1/admin/backups", None, &[])
        .await;
    assert_eq!(forbidden_get.status, StatusCode::FORBIDDEN);
    let forbidden_put = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "local",
                "schedule_hours": 6,
                "retention_count": 1
            })),
        )
        .await;
    assert_eq!(forbidden_put.status, StatusCode::FORBIDDEN);
    let forbidden_run = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(forbidden_run.status, StatusCode::FORBIDDEN);
    let forbidden_test = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/test", Some(json!({})))
        .await;
    assert_eq!(forbidden_test.status, StatusCode::FORBIDDEN);

    let _ = std::fs::remove_dir_all(&backup_root);
}

#[tokio::test]
async fn backup_s3_settings_test_connection_run_and_prune_artifacts() {
    let (stalwart_url, fake_stalwart) = spawn_fake_stalwart_with_state().await;
    let (s3_endpoint, fake_s3) = spawn_fake_s3().await;
    let backup_root = temp_test_dir("backup-s3");
    let mut app = TestApp::with_stalwart_and_backups(&stalwart_url, &backup_root).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let invalid_bucket = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "s3",
                "schedule_hours": 6,
                "retention_count": 2,
                "s3_endpoint": s3_endpoint,
                "s3_region": "us-east-1",
                "s3_bucket": "Bad_Bucket",
                "s3_prefix": "team/mail",
                "s3_access_key": "test-access",
                "s3_secret_key": "super-secret-s3-key"
            })),
        )
        .await;
    assert_eq!(invalid_bucket.status, StatusCode::BAD_REQUEST);
    let invalid_prefix = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "s3",
                "schedule_hours": 6,
                "retention_count": 2,
                "s3_endpoint": s3_endpoint,
                "s3_region": "us-east-1",
                "s3_bucket": "dmail-test",
                "s3_prefix": "../escape",
                "s3_access_key": "test-access",
                "s3_secret_key": "super-secret-s3-key"
            })),
        )
        .await;
    assert_eq!(invalid_prefix.status, StatusCode::BAD_REQUEST);

    let payload = json!({
        "enabled": true,
        "target": "s3",
        "schedule_hours": 6,
        "retention_count": 2,
        "s3_endpoint": s3_endpoint,
        "s3_region": "us-east-1",
        "s3_bucket": "dmail-test",
        "s3_prefix": "team/mail",
        "s3_access_key": "test-access",
        "s3_secret_key": "super-secret-s3-key"
    });
    let saved = app
        .send_csrf(Method::PUT, "/api/v1/admin/backups", Some(payload.clone()))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["settings"]["target"], "s3");
    assert_eq!(saved.json["settings"]["s3_bucket"], "dmail-test");
    assert_eq!(saved.json["settings"]["s3_prefix"], "team/mail/");
    assert_eq!(saved.json["settings"]["s3_secret_key_set"], true);
    assert!(!saved.json.to_string().contains("super-secret-s3-key"));
    let encrypted: Option<String> =
        sqlx::query_scalar("SELECT s3_secret_key_encrypted FROM backup_settings WHERE id = 1")
            .fetch_one(&app.db)
            .await
            .unwrap();
    let encrypted = encrypted.expect("secret should be stored encrypted");
    assert!(encrypted.starts_with("v1:"));
    assert!(!encrypted.contains("super-secret-s3-key"));
    let fetched = app
        .send(Method::GET, "/api/v1/admin/backups", None, &[])
        .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert!(!fetched.json.to_string().contains("super-secret-s3-key"));
    assert!(!fetched.json.to_string().contains(&encrypted));

    let test_ok = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/backups/test",
            Some(json!({
                "s3_endpoint": s3_endpoint,
                "s3_region": "us-east-1",
                "s3_bucket": "dmail-test",
                "s3_access_key": "test-access"
            })),
        )
        .await;
    assert_eq!(test_ok.status, StatusCode::OK, "{:?}", test_ok.json);
    assert_eq!(test_ok.json["ok"], true, "{:?}", test_ok.json);
    assert!(
        test_ok.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("dmail-test")
    );
    {
        let auths = fake_s3.auth_headers.lock().expect("auth headers lock");
        assert!(!auths.is_empty());
        assert!(
            auths
                .iter()
                .all(|auth| auth.starts_with("AWS4-HMAC-SHA256 Credential=test-access/"))
        );
    }
    let test_failed = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/backups/test",
            Some(json!({
                "s3_endpoint": "http://127.0.0.1:1",
                "s3_region": "us-east-1",
                "s3_bucket": "dmail-test",
                "s3_access_key": "test-access",
                "s3_secret_key": "super-secret-s3-key"
            })),
        )
        .await;
    assert_eq!(test_failed.status, StatusCode::OK, "{:?}", test_failed.json);
    assert_eq!(test_failed.json["ok"], false);
    assert!(
        test_failed.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("failed")
    );

    let started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{:?}", started.json);
    let first_run_id = started.json["id"].as_i64().expect("run id");
    let first_run = wait_for_backup_run(&mut app, first_run_id).await;
    assert_eq!(first_run["status"], "success", "{first_run}");
    assert_eq!(first_run["target"], "s3");
    let first_stalwart = first_run["stalwart_backup_name"]
        .as_str()
        .expect("stalwart name");
    let first_snapshot_name = first_run["sqlite_backup_name"]
        .as_str()
        .expect("snapshot name");
    assert!(first_run["stalwart_size_bytes"].as_i64().unwrap_or(0) > 0);
    assert!(first_run["sqlite_size_bytes"].as_i64().unwrap_or(0) > 0);
    let first_manifest = format!("dmail-test/team/mail/stalwart/{first_stalwart}/manifest.json");
    let first_snapshot_key = format!("dmail-test/team/mail/dmail/{first_snapshot_name}");
    {
        let objects = fake_s3.objects.lock().expect("fake S3 objects lock");
        assert!(
            objects.contains_key(&first_manifest),
            "{:?}",
            objects.keys().collect::<Vec<_>>()
        );
        let snapshot = objects
            .get(&first_snapshot_key)
            .expect("snapshot should be uploaded");
        assert!(snapshot.starts_with(b"SQLite format 3\0"));
    }
    let local_snapshots: Vec<_> = std::fs::read_dir(backup_root.join("dmail"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        local_snapshots.is_empty(),
        "S3 snapshot should not remain locally"
    );
    {
        let retention = fake_stalwart.data_retention.lock().expect("retention lock");
        assert_eq!(retention["backupTarget"]["@type"], "Disabled");
    }

    let mut updated_payload = payload.clone();
    updated_payload["retention_count"] = json!(1);
    updated_payload["s3_secret_key"] = json!("");
    let updated = app
        .send_csrf(Method::PUT, "/api/v1/admin/backups", Some(updated_payload))
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    assert_eq!(updated.json["settings"]["retention_count"], 1);
    assert_eq!(updated.json["settings"]["s3_secret_key_set"], true);

    let second_started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(
        second_started.status,
        StatusCode::ACCEPTED,
        "{:?}",
        second_started.json
    );
    let second_run_id = second_started.json["id"].as_i64().expect("run id");
    let second_run = wait_for_backup_run(&mut app, second_run_id).await;
    assert_eq!(second_run["status"], "success", "{second_run}");
    let second_stalwart = second_run["stalwart_backup_name"]
        .as_str()
        .expect("stalwart name");
    let second_snapshot_name = second_run["sqlite_backup_name"]
        .as_str()
        .expect("snapshot name");
    {
        let objects = fake_s3.objects.lock().expect("fake S3 objects lock");
        let stale_keys: Vec<&String> = objects
            .keys()
            .filter(|key| key.contains(first_stalwart) || key.ends_with(first_snapshot_name))
            .collect();
        assert!(
            stale_keys.is_empty(),
            "old S3 artifacts should be pruned: {stale_keys:?}"
        );
        assert!(objects.contains_key(&format!(
            "dmail-test/team/mail/stalwart/{second_stalwart}/manifest.json"
        )));
        assert!(objects.contains_key(&format!(
            "dmail-test/team/mail/dmail/{second_snapshot_name}"
        )));
    }
    let dashboard = app
        .send(Method::GET, "/api/v1/admin/backups", None, &[])
        .await;
    let first_after_prune = dashboard.json["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|run| run["id"] == first_run_id)
        .cloned()
        .expect("first run in history");
    assert_eq!(first_after_prune["artifact_pruned"], true);
    let requests = fake_s3.requests.lock().expect("fake requests lock");
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("DELETE "))
    );
    let auths = fake_s3.auth_headers.lock().expect("auth headers lock");
    assert!(
        auths
            .iter()
            .any(|auth| auth.starts_with("AWS4-HMAC-SHA256 Credential=test-access/"))
    );
    let stray_key = auths
        .iter()
        .find(|auth| auth.contains("super-secret-s3-key"));
    assert!(stray_key.is_none());

    let _ = std::fs::remove_dir_all(&backup_root);
}

#[tokio::test]
async fn backup_encryption_encrypts_local_artifacts_and_restores_with_key() {
    let (stalwart_url, _fake_stalwart) = spawn_fake_stalwart_with_state().await;
    let backup_root = temp_test_dir("backup-encrypted-local");
    let mut app = TestApp::with_stalwart_and_backups(&stalwart_url, &backup_root).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let base_payload = json!({
        "enabled": true,
        "target": "local",
        "schedule_hours": 6,
        "retention_count": 2,
        "encryption_enabled": true
    });
    let missing_key = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(base_payload.clone()),
        )
        .await;
    assert_eq!(
        missing_key.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        missing_key.json
    );
    assert!(
        missing_key.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("64-character hex")
    );
    let mut bad_key_payload = base_payload.clone();
    bad_key_payload["encryption_key"] = json!("not-a-valid-hex-key");
    let bad_key = app
        .send_csrf(Method::PUT, "/api/v1/admin/backups", Some(bad_key_payload))
        .await;
    assert_eq!(
        bad_key.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        bad_key.json
    );

    let key_hex = "9f".repeat(32);
    let mut payload = base_payload;
    payload["encryption_key"] = json!(key_hex);
    let saved = app
        .send_csrf(Method::PUT, "/api/v1/admin/backups", Some(payload))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["settings"]["encryption_enabled"], true);
    assert_eq!(saved.json["settings"]["encryption_key_set"], true);
    assert!(!saved.json.to_string().contains(&key_hex));
    let stored_key: Option<String> =
        sqlx::query_scalar("SELECT encryption_key_encrypted FROM backup_settings WHERE id = 1")
            .fetch_one(&app.db)
            .await
            .unwrap();
    let stored_key = stored_key.expect("encryption key should be stored encrypted");
    assert!(stored_key.starts_with("v1:"));
    assert!(!stored_key.contains(&key_hex));
    let fetched = app
        .send(Method::GET, "/api/v1/admin/backups", None, &[])
        .await;
    assert!(!fetched.json.to_string().contains(&key_hex));
    assert!(!fetched.json.to_string().contains(&stored_key));

    let started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{:?}", started.json);
    let run_id = started.json["id"].as_i64().expect("run id");
    let run = wait_for_backup_run(&mut app, run_id).await;
    assert_eq!(run["status"], "success", "{run}");
    let stalwart_name = run["stalwart_backup_name"].as_str().expect("stalwart name");
    let snapshot_name = run["sqlite_backup_name"].as_str().expect("snapshot name");
    assert!(snapshot_name.ends_with(".db.enc"), "{snapshot_name}");
    let stalwart_dir = backup_root.join("stalwart").join(stalwart_name);
    assert!(stalwart_dir.join("manifest.json.enc").exists());
    assert!(stalwart_dir.join("data/chunk.bin.enc").exists());
    assert!(!stalwart_dir.join("manifest.json").exists());
    assert!(!stalwart_dir.join("data/chunk.bin").exists());
    let snapshot_path = backup_root.join("dmail").join(snapshot_name);
    let snapshot_bytes = std::fs::read(&snapshot_path).expect("snapshot should exist");
    assert!(snapshot_bytes.starts_with(b"DMENC1\0\0"));
    assert!(!snapshot_bytes.starts_with(b"SQLite format 3\0"));
    let decrypt_dir = backup_root.join("decrypted-stalwart");
    let (decrypted_bytes, files) = dmail_server::decrypt_stalwart_backup_directory(
        &stalwart_dir,
        &decrypt_dir,
        &dmail_server::parse_backup_key(&key_hex).unwrap(),
    )
    .await
    .expect("encrypted Stalwart backup should decrypt");
    assert_eq!(files, 2);
    assert!(decrypted_bytes > 0);
    assert_eq!(
        std::fs::read_to_string(decrypt_dir.join("manifest.json")).unwrap(),
        format!("{{\"name\":\"{stalwart_name}\"}}")
    );
    assert_eq!(
        std::fs::read(decrypt_dir.join("data/chunk.bin")).unwrap(),
        vec![7_u8; 32]
    );

    let wrong_key = dmail_server::parse_backup_key(&"11".repeat(32)).unwrap();
    let restore_dir = temp_test_dir("backup-encrypted-restore");
    let wrong_target = restore_dir.join("wrong.db");
    assert!(
        dmail_server::restore_sqlite_snapshot_with_key(
            &snapshot_path,
            &wrong_target,
            false,
            Some(&wrong_key)
        )
        .await
        .is_err()
    );
    assert!(!wrong_target.exists());
    let no_key_target = restore_dir.join("nokey.db");
    assert!(
        dmail_server::restore_sqlite_snapshot_with_key(&snapshot_path, &no_key_target, false, None)
            .await
            .is_err()
    );
    assert!(!no_key_target.exists());
    let restored_path = restore_dir.join("restored.db");
    let key = dmail_server::parse_backup_key(&key_hex).unwrap();
    let restored_bytes = dmail_server::restore_sqlite_snapshot_with_key(
        &snapshot_path,
        &restored_path,
        false,
        Some(&key),
    )
    .await
    .expect("encrypted SQLite snapshot should restore");
    assert!(restored_bytes > 0);
    let restored_bytes = std::fs::read(&restored_path).unwrap();
    assert!(restored_bytes.starts_with(b"SQLite format 3\0"));
    let pool = SqlitePool::connect(&format!("sqlite://{}", restored_path.display()))
        .await
        .expect("restored database should open");
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(admins, 1);
    pool.close().await;

    let _ = std::fs::remove_dir_all(&restore_dir);
    let _ = std::fs::remove_dir_all(&backup_root);
}

#[tokio::test]
async fn backup_encryption_stages_and_uploads_encrypted_s3_artifacts() {
    let (stalwart_url, _fake_stalwart) = spawn_fake_stalwart_with_state().await;
    let (s3_endpoint, fake_s3) = spawn_fake_s3().await;
    let backup_root = temp_test_dir("backup-encrypted-s3");
    let mut app = TestApp::with_stalwart_and_backups(&stalwart_url, &backup_root).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let key_hex = "c3".repeat(32);
    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "s3",
                "schedule_hours": 6,
                "retention_count": 1,
                "s3_endpoint": s3_endpoint,
                "s3_region": "us-east-1",
                "s3_bucket": "dmail-test",
                "s3_prefix": "team/enc",
                "s3_access_key": "test-access",
                "s3_secret_key": "super-secret-s3-key",
                "encryption_enabled": true,
                "encryption_key": key_hex
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);

    let started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{:?}", started.json);
    let run_id = started.json["id"].as_i64().expect("run id");
    let run = wait_for_backup_run(&mut app, run_id).await;
    assert_eq!(run["status"], "success", "{run}");
    let stalwart_name = run["stalwart_backup_name"].as_str().expect("stalwart name");
    let snapshot_name = run["sqlite_backup_name"].as_str().expect("snapshot name");
    assert!(snapshot_name.ends_with(".db.enc"), "{snapshot_name}");
    let manifest_key = format!("dmail-test/team/enc/stalwart/{stalwart_name}/manifest.json.enc");
    let chunk_key = format!("dmail-test/team/enc/stalwart/{stalwart_name}/data/chunk.bin.enc");
    let snapshot_key = format!("dmail-test/team/enc/dmail/{snapshot_name}");
    {
        let objects = fake_s3.objects.lock().expect("fake S3 objects lock");
        for key in [&manifest_key, &chunk_key, &snapshot_key] {
            let value = objects.get(key).unwrap_or_else(|| panic!("missing {key}"));
            assert!(value.starts_with(b"DMENC1\0\0"), "{key} is not encrypted");
        }
        assert!(
            !objects
                .keys()
                .any(|key| key.ends_with("manifest.json") || key.ends_with(".db")),
            "plaintext objects must not be uploaded: {:?}",
            objects.keys().collect::<Vec<_>>()
        );
    }
    assert!(
        !backup_root.join("stalwart").join(stalwart_name).exists(),
        "local staging directory should be removed after upload"
    );
    let _ = std::fs::remove_dir_all(&backup_root);
}

async fn wait_for_webhook_event(fake: &FakeWebhook, event: &str) -> Value {
    for _ in 0..80 {
        if let Some(payload) = fake
            .payloads
            .lock()
            .expect("fake webhook payload lock")
            .iter()
            .rev()
            .find(|payload| payload["event"] == event)
            .cloned()
        {
            return payload;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("webhook event {event} was not delivered");
}

async fn wait_for_notification_delivery(
    app: &mut TestApp,
    event: &str,
    channel: &str,
    expected_status: &str,
) -> Value {
    for _ in 0..80 {
        let dashboard = app
            .send(Method::GET, "/api/v1/admin/notifications", None, &[])
            .await;
        if let Some(delivery) = dashboard.json["deliveries"]
            .as_array()
            .and_then(|items| {
                items.iter().find(|delivery| {
                    delivery["event_type"] == event
                        && delivery["channel"] == channel
                        && delivery["status"] == expected_status
                })
            })
            .cloned()
        {
            return delivery;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("notification delivery {event}/{channel}/{expected_status} was not recorded");
}

#[tokio::test]
async fn notification_settings_validate_secret_and_superadmin_access() {
    let (stalwart_url, _fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let initial = app
        .send(Method::GET, "/api/v1/admin/notifications", None, &[])
        .await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(initial.json["settings"]["enabled"], false);
    assert_eq!(initial.json["settings"]["email_enabled"], false);
    assert_eq!(initial.json["settings"]["webhook_enabled"], false);
    assert_eq!(initial.json["settings"]["webhook_secret_set"], false);
    assert_eq!(initial.json["settings"]["disk_low_percent"], 10);
    assert_eq!(initial.json["settings"]["certificate_expiry_days"], 14);
    assert_eq!(initial.json["settings"]["queue_high_threshold"], 100);
    assert_eq!(initial.json["settings"]["cooldown_minutes"], 60);
    assert_eq!(initial.json["deliveries"].as_array().map(Vec::len), Some(0));

    let base = json!({
        "enabled": true,
        "email_enabled": true,
        "email_recipient": "admin@example.com",
        "email_sender": "alerts@example.com",
        "webhook_enabled": true,
        "webhook_url": "https://hooks.example.test/dmail?channel=ops",
        "webhook_secret": "super-secret-webhook-key",
        "disk_low_percent": 15,
        "certificate_expiry_days": 21,
        "queue_high_threshold": 42,
        "cooldown_minutes": 30
    });
    let mut no_channels = base.clone();
    no_channels["email_enabled"] = json!(false);
    no_channels["webhook_enabled"] = json!(false);
    let response = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(no_channels),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let mut no_recipient = base.clone();
    no_recipient["email_recipient"] = json!("");
    let response = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(no_recipient),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let mut bad_webhook = base.clone();
    bad_webhook["webhook_url"] = json!("http://169.254.169.254/latest/meta-data");
    let response = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(bad_webhook),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    for (field, value) in [
        ("disk_low_percent", json!(0)),
        ("certificate_expiry_days", json!(91)),
        ("queue_high_threshold", json!(0)),
        ("cooldown_minutes", json!(1441)),
    ] {
        let mut payload = base.clone();
        payload[field] = value;
        let response = app
            .send_csrf(Method::PUT, "/api/v1/admin/notifications", Some(payload))
            .await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST, "{field}");
    }
    let no_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(base.clone()),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let saved = app
        .send_csrf(Method::PUT, "/api/v1/admin/notifications", Some(base))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["settings"]["enabled"], true);
    assert_eq!(
        saved.json["settings"]["email_recipient"],
        "admin@example.com"
    );
    assert_eq!(saved.json["settings"]["email_sender"], "alerts@example.com");
    assert_eq!(saved.json["settings"]["webhook_secret_set"], true);
    assert_eq!(saved.json["settings"]["disk_low_percent"], 15);
    assert_eq!(saved.json["settings"]["queue_high_threshold"], 42);
    assert!(!saved.json.to_string().contains("super-secret-webhook-key"));
    let encrypted: Option<String> = sqlx::query_scalar(
        "SELECT webhook_secret_encrypted FROM notification_settings WHERE id = 1",
    )
    .fetch_one(&app.db)
    .await
    .unwrap();
    let encrypted = encrypted.expect("webhook secret should be encrypted at rest");
    assert!(encrypted.starts_with("v1:"));
    assert!(!encrypted.contains("super-secret-webhook-key"));
    let fetched = app
        .send(Method::GET, "/api/v1/admin/notifications", None, &[])
        .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert!(
        !fetched
            .json
            .to_string()
            .contains("super-secret-webhook-key")
    );
    assert!(!fetched.json.to_string().contains(&encrypted));

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"notification.settings_updated"));
    assert!(!audit.json.to_string().contains("super-secret-webhook-key"));

    let created_admin = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Notification Operator",
                "email": "notify-operator@example.com",
                "password": "another correct horse battery",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(created_admin.status, StatusCode::CREATED);
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let login = app
        .login_as(
            "notify-operator@example.com",
            "another correct horse battery",
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    complete_totp_enrollment(&mut app).await;
    let forbidden_get = app
        .send(Method::GET, "/api/v1/admin/notifications", None, &[])
        .await;
    assert_eq!(forbidden_get.status, StatusCode::FORBIDDEN);
    let forbidden_put = app
        .send_csrf(Method::PUT, "/api/v1/admin/notifications", Some(json!({})))
        .await;
    assert_eq!(forbidden_put.status, StatusCode::FORBIDDEN);
    let forbidden_test = app
        .send_csrf(Method::POST, "/api/v1/admin/notifications/test", None)
        .await;
    assert_eq!(forbidden_test.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn notification_webhook_delivers_signed_payload_retries_and_rejects_redirects() {
    let (stalwart_url, _fake) = spawn_fake_stalwart_with_state().await;
    let (webhook_url, fake_webhook) = spawn_fake_webhook().await;
    let settings = DoctorSettings {
        mail_hostname: Some("mail.example.test".to_owned()),
        dns_server: None,
    };
    let mut app = TestApp::with_stalwart_and_doctor(&stalwart_url, settings).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(json!({
                "enabled": true,
                "email_enabled": false,
                "webhook_enabled": true,
                "webhook_url": webhook_url,
                "webhook_secret": "signing-secret",
                "disk_low_percent": 10,
                "certificate_expiry_days": 14,
                "queue_high_threshold": 100,
                "cooldown_minutes": 60
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);

    let tested = app
        .send_csrf(Method::POST, "/api/v1/admin/notifications/test", None)
        .await;
    assert_eq!(tested.status, StatusCode::OK, "{:?}", tested.json);
    assert_eq!(tested.json["ok"], true);
    assert_eq!(tested.json["results"][0]["channel"], "webhook");
    assert_eq!(tested.json["results"][0]["attempts"], 1);
    {
        let payloads = fake_webhook.payloads.lock().expect("payload lock");
        assert_eq!(payloads.len(), 1);
        let payload = &payloads[0];
        assert_eq!(payload["event"], "test");
        assert_eq!(payload["severity"], "info");
        assert_eq!(payload["instance"], "mail.example.test");
        assert_eq!(payload["data"], json!({}));
        assert!(!payload.to_string().contains("signing-secret"));
        let keys: HashSet<&str> = payload
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for key in [
            "event",
            "severity",
            "title",
            "message",
            "timestamp",
            "instance",
            "data",
        ] {
            assert!(keys.contains(key), "missing payload key {key}");
        }
    }
    {
        let signatures = fake_webhook.signatures.lock().expect("signature lock");
        let signature = signatures[0].as_deref().expect("signature should be sent");
        assert!(signature.starts_with("sha256="));
        let events = fake_webhook.events.lock().expect("event header lock");
        assert_eq!(events[0].as_deref(), Some("test"));
        let raw_body = fake_webhook.raw_bodies.lock().unwrap()[0].clone();
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"signing-secret").unwrap();
        mac.update(raw_body.as_bytes());
        let expected = format!(
            "sha256={}",
            data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes())
        );
        assert_eq!(signature, expected);
    }

    fake_webhook
        .fail_remaining
        .store(2, std::sync::atomic::Ordering::SeqCst);
    let retried = app
        .send_csrf(Method::POST, "/api/v1/admin/notifications/test", None)
        .await;
    assert_eq!(retried.status, StatusCode::OK, "{:?}", retried.json);
    assert_eq!(retried.json["ok"], true);
    assert_eq!(retried.json["results"][0]["attempts"], 3);
    assert_eq!(fake_webhook.payloads.lock().unwrap().len(), 4);

    fake_webhook
        .redirect
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let redirected = app
        .send_csrf(Method::POST, "/api/v1/admin/notifications/test", None)
        .await;
    assert_eq!(redirected.status, StatusCode::OK, "{:?}", redirected.json);
    assert_eq!(redirected.json["ok"], false);
    assert_eq!(redirected.json["results"][0]["attempts"], 1);
    let error = redirected.json["results"][0]["error"]
        .as_str()
        .unwrap_or_default();
    assert!(error.contains("redirect"), "{error}");
    assert_eq!(fake_webhook.payloads.lock().unwrap().len(), 5);

    let dashboard = app
        .send(Method::GET, "/api/v1/admin/notifications", None, &[])
        .await;
    assert_eq!(dashboard.status, StatusCode::OK);
    let deliveries = dashboard.json["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 3);
    assert_eq!(deliveries[0]["event_type"], "test");
    assert_eq!(deliveries[0]["channel"], "webhook");
    assert_eq!(deliveries[0]["status"], "failed");
    assert_eq!(deliveries[0]["attempts"], 1);
    assert_eq!(deliveries[1]["status"], "success");
    assert_eq!(deliveries[1]["attempts"], 3);
}

#[tokio::test]
async fn notification_email_test_monitor_queue_cooldown_and_service_down() {
    let (stalwart_url, fake_stalwart) = spawn_fake_stalwart_with_state().await;
    let (smtp_host, smtp_port, fake_smtp) = spawn_fake_smtp().await;
    let doctor_settings = DoctorSettings {
        mail_hostname: Some("mail.example.test".to_owned()),
        dns_server: None,
    };
    let mut app = TestApp::with_stalwart_doctor_and_smtp(
        &stalwart_url,
        doctor_settings.clone(),
        smtp_host.clone(),
        smtp_port,
    )
    .await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(json!({
                "enabled": true,
                "email_enabled": true,
                "email_recipient": "admin@example.test",
                "email_sender": "alerts@example.test",
                "webhook_enabled": false,
                "disk_low_percent": 1,
                "certificate_expiry_days": 14,
                "queue_high_threshold": 2,
                "cooldown_minutes": 60
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);

    let tested = app
        .send_csrf(Method::POST, "/api/v1/admin/notifications/test", None)
        .await;
    assert_eq!(tested.status, StatusCode::OK, "{:?}", tested.json);
    assert_eq!(tested.json["ok"], true);
    assert_eq!(tested.json["results"][0]["channel"], "email");
    assert_eq!(tested.json["results"][0]["attempts"], 1);
    {
        let messages = fake_smtp.messages.lock().expect("smtp messages lock");
        assert_eq!(messages.len(), 1);
        let message = &messages[0];
        assert!(message.contains("From: Dmail Notifications <alerts@example.test>"));
        assert!(message.contains("To: <admin@example.test>"));
        assert!(message.contains("Subject: [Dmail] Dmail test notification"));
        assert!(message.contains("X-Dmail-Event: test"));
        assert!(message.contains("Dmail notification (info)"));
    }

    {
        let mut queued = fake_stalwart.queued.lock().expect("fake queue lock");
        for id in ["q1", "q2"] {
            queued.push(json!({
                "id": id,
                "createdAt": "2026-12-28T05:00:00Z",
                "nextRetry": "2026-12-28T05:05:00Z",
                "returnPath": "bounce@example.com",
                "size": 4096,
                "priority": 0,
                "recipients": {
                    "bob@example.net": {
                        "retryCount": 1,
                        "retryDue": "2026-12-28T05:05:00Z",
                        "notifyDue": "2026-12-28T05:06:00Z",
                        "queueName": "remote",
                        "status": {
                            "@type": "TemporaryFailure",
                            "errorType": "connectionError",
                            "errorMessage": "connection refused"
                        }
                    }
                }
            }));
        }
    }
    dmail_server::run_notification_monitor_tick(app.state.clone())
        .await
        .expect("monitor tick should succeed");
    let messages_after_queue = {
        let messages = fake_smtp.messages.lock().expect("smtp messages lock");
        assert!(messages.len() >= 2, "{messages:?}");
        let queue_message = messages.last().unwrap().clone();
        assert!(
            queue_message.contains("X-Dmail-Event: queue.high"),
            "{queue_message}"
        );
        assert!(queue_message.contains("Subject: [Dmail] Dmail mail queue is above threshold"));
        assert!(
            queue_message.contains("has 2 message(s)") || queue_message.contains("has 2 message")
        );
        messages.len()
    };
    dmail_server::run_notification_monitor_tick(app.state.clone())
        .await
        .expect("second monitor tick should succeed");
    assert_eq!(
        fake_smtp.messages.lock().expect("smtp messages lock").len(),
        messages_after_queue,
        "cooldown should suppress a duplicate queue alert"
    );
    let dashboard = app
        .send(Method::GET, "/api/v1/admin/notifications", None, &[])
        .await;
    assert!(
        dashboard.json["states"]
            .as_array()
            .unwrap()
            .iter()
            .any(|state| state["event_type"] == "queue.high" && state["last_status"] == "success")
    );

    let dead_stalwart = StalwartClient::new("http://127.0.0.1:1", "stalwart-test-token")
        .expect("dead Stalwart client should build");
    let dead_db = connect_in_memory_database().await.unwrap();
    let master_key = MasterKey::from_hex(MASTER_KEY_HEX).unwrap();
    let dead_state = AppState::new(
        dead_db.clone(),
        Some(SETUP_TOKEN.to_owned()),
        master_key,
        true,
    )
    .with_stalwart(Some(dead_stalwart))
    .with_doctor_settings(doctor_settings)
    .with_notification_smtp(smtp_host, smtp_port);
    let mut dead_app = TestApp {
        router: dmail_server::app(dead_state.clone(), None),
        db: dead_db,
        state: dead_state,
        cookies: HashMap::new(),
    };
    dead_app.setup_admin().await;
    dead_app.login_ok().await;
    complete_totp_enrollment(&mut dead_app).await;
    let dead_saved = dead_app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(json!({
                "enabled": true,
                "email_enabled": true,
                "email_recipient": "admin@example.test",
                "email_sender": "alerts@example.test",
                "webhook_enabled": false,
                "disk_low_percent": 1,
                "certificate_expiry_days": 14,
                "queue_high_threshold": 100,
                "cooldown_minutes": 60
            })),
        )
        .await;
    assert_eq!(dead_saved.status, StatusCode::OK, "{:?}", dead_saved.json);
    dmail_server::run_notification_monitor_tick(dead_app.state.clone())
        .await
        .expect("monitor tick should record service failure");
    let messages = fake_smtp.messages.lock().expect("smtp messages lock");
    let service_message = messages.last().unwrap();
    assert!(service_message.contains("X-Dmail-Event: service.down"));
    assert!(service_message.contains("Subject: [Dmail] Dmail could not reach Stalwart"));
    let _ = app;
}

#[tokio::test]
async fn backup_failure_triggers_webhook_notification_without_leaking_secrets() {
    let (stalwart_url, fake_stalwart) = spawn_fake_stalwart_with_state().await;
    let (webhook_url, fake_webhook) = spawn_fake_webhook().await;
    let backup_root = temp_test_dir("backup-notify");
    let mut app = TestApp::with_stalwart_and_backups(&stalwart_url, &backup_root).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(json!({
                "enabled": true,
                "email_enabled": false,
                "webhook_enabled": true,
                "webhook_url": webhook_url,
                "webhook_secret": "backup-webhook-secret",
                "disk_low_percent": 10,
                "certificate_expiry_days": 14,
                "queue_high_threshold": 100,
                "cooldown_minutes": 60
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    let backup_settings = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/backups",
            Some(json!({
                "enabled": true,
                "target": "local",
                "schedule_hours": 6,
                "retention_count": 1
            })),
        )
        .await;
    assert_eq!(
        backup_settings.status,
        StatusCode::OK,
        "{:?}",
        backup_settings.json
    );
    *fake_stalwart
        .backup_fail_reason
        .lock()
        .expect("failure lock") = Some("simulated backup outage".to_owned());
    let started = app
        .send_csrf(Method::POST, "/api/v1/admin/backups/run", None)
        .await;
    assert_eq!(started.status, StatusCode::ACCEPTED);
    let run_id = started.json["id"].as_i64().unwrap();
    let failed_run = wait_for_backup_run(&mut app, run_id).await;
    assert_eq!(failed_run["status"], "failed");

    let payload = wait_for_webhook_event(&fake_webhook, "backup.failed").await;
    assert_eq!(payload["severity"], "critical");
    assert_eq!(payload["data"]["run_id"], run_id);
    assert_eq!(payload["data"]["trigger"], "manual");
    assert_eq!(payload["data"]["target"], "local");
    assert!(
        payload["data"]["error"]
            .as_str()
            .unwrap_or_default()
            .contains("simulated backup outage")
    );
    assert!(!payload.to_string().contains("backup-webhook-secret"));
    let delivery =
        wait_for_notification_delivery(&mut app, "backup.failed", "webhook", "success").await;
    assert_eq!(delivery["event_type"], "backup.failed");
    let _ = std::fs::remove_dir_all(&backup_root);
}

#[tokio::test]
async fn antiabuse_settings_apply_to_stalwart_and_warn_on_queue() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    let defaults = app
        .send(Method::GET, "/api/v1/admin/antiabuse", None, &[])
        .await;
    assert_eq!(defaults.status, StatusCode::OK, "{:?}", defaults.json);
    assert_eq!(defaults.json["max_sends_per_hour_per_user"], 200);
    assert_eq!(defaults.json["max_sends_per_hour_per_domain"], 1000);
    assert_eq!(defaults.json["max_recipients"], 50);
    assert_eq!(defaults.json["max_message_size_mb"], 50);
    assert_eq!(defaults.json["max_attachment_size_mb"], 10);
    assert_eq!(defaults.json["max_attachments"], 10);
    assert_eq!(defaults.json["queue_total"], 0);
    assert_eq!(defaults.json["queue_warning_threshold"], 100);
    assert_eq!(defaults.json["queue_warning"], false);
    assert_eq!(defaults.json["public_registration"], false);

    let base = json!({
        "max_sends_per_hour_per_user": 3,
        "max_sends_per_hour_per_domain": 7,
        "max_recipients": 2,
        "max_message_size_mb": 5,
        "max_attachment_size_mb": 2,
        "max_attachments": 1
    });
    for (field, value) in [
        ("max_sends_per_hour_per_user", json!(0)),
        ("max_sends_per_hour_per_domain", json!(100001)),
        ("max_recipients", json!(0)),
        ("max_recipients", json!(1001)),
        ("max_message_size_mb", json!(0)),
        ("max_message_size_mb", json!(101)),
        ("max_attachment_size_mb", json!(0)),
        ("max_attachment_size_mb", json!(21)),
        ("max_attachments", json!(0)),
        ("max_attachments", json!(51)),
    ] {
        let mut payload = base.clone();
        payload[field] = value;
        let response = app
            .send_csrf(Method::PUT, "/api/v1/admin/antiabuse", Some(payload))
            .await;
        assert_eq!(
            response.status,
            StatusCode::BAD_REQUEST,
            "{field}: {:?}",
            response.json
        );
    }
    let mut relation_bad = base.clone();
    relation_bad["max_message_size_mb"] = json!(1);
    relation_bad["max_attachment_size_mb"] = json!(2);
    let response = app
        .send_csrf(Method::PUT, "/api/v1/admin/antiabuse", Some(relation_bad))
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    let no_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/antiabuse",
            Some(base.clone()),
            &[],
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let saved = app
        .send_csrf(Method::PUT, "/api/v1/admin/antiabuse", Some(base))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["max_sends_per_hour_per_user"], 3);
    assert_eq!(saved.json["max_sends_per_hour_per_domain"], 7);
    assert_eq!(saved.json["max_recipients"], 2);
    assert_eq!(saved.json["max_message_size_mb"], 5);
    assert_eq!(saved.json["max_attachment_size_mb"], 2);
    assert_eq!(saved.json["max_attachments"], 1);

    {
        let email_settings = fake.email_settings.lock().expect("email settings lock");
        assert_eq!(email_settings["maxMessageSize"], 5 * 1024 * 1024);
        assert_eq!(email_settings["maxAttachmentSize"], 2 * 1024 * 1024);
        let stage_rcpt = fake.stage_rcpt.lock().expect("stage rcpt lock");
        assert_eq!(stage_rcpt["maxRecipients"]["else"], "2");
        let stage_data = fake.stage_data.lock().expect("stage data lock");
        assert_eq!(
            stage_data["maxMessageSize"]["else"],
            (5 * 1024 * 1024).to_string()
        );
        let throttles = fake.inbound_throttles.lock().expect("throttles lock");
        assert_eq!(throttles.len(), 2);
        let user = throttles
            .iter()
            .find(|item| item["description"] == "Dmail: authenticated user send rate")
            .expect("user throttle");
        assert_eq!(user["key"]["authenticatedAs"], true);
        assert_eq!(user["match"]["else"], "!is_empty(authenticated_as)");
        assert_eq!(user["rate"]["count"], 3);
        assert_eq!(user["rate"]["period"], 3_600_000);
        let domain = throttles
            .iter()
            .find(|item| item["description"] == "Dmail: sender domain send rate")
            .expect("domain throttle");
        assert_eq!(domain["key"]["senderDomain"], true);
        assert_eq!(domain["rate"]["count"], 7);
    }
    assert!(fake.reload_count.load(std::sync::atomic::Ordering::SeqCst) >= 1);

    let throttle_ids: Vec<String> = fake
        .inbound_throttles
        .lock()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str().map(str::to_owned))
        .collect();
    let updated_payload = json!({
        "max_sends_per_hour_per_user": 4,
        "max_sends_per_hour_per_domain": 8,
        "max_recipients": 3,
        "max_message_size_mb": 6,
        "max_attachment_size_mb": 3,
        "max_attachments": 2
    });
    let updated = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/antiabuse",
            Some(updated_payload),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK, "{:?}", updated.json);
    {
        let throttles = fake.inbound_throttles.lock().expect("throttles lock");
        assert_eq!(
            throttles.len(),
            2,
            "update must not duplicate managed throttles"
        );
        let ids: Vec<String> = throttles
            .iter()
            .filter_map(|item| item["id"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(ids, throttle_ids);
        assert!(throttles.iter().any(|item| item["rate"]["count"] == 4));
        assert!(throttles.iter().any(|item| item["rate"]["count"] == 8));
    }

    sqlx::query("UPDATE notification_settings SET queue_high_threshold = 1 WHERE id = 1")
        .execute(&app.db)
        .await
        .unwrap();
    fake.queued.lock().expect("fake queue lock").push(json!({
        "id": "q1",
        "createdAt": "2026-12-28T05:00:00Z",
        "nextRetry": "2026-12-28T05:05:00Z",
        "returnPath": "bounce@example.com",
        "size": 1024,
        "priority": 0,
        "recipients": {
            "bob@example.net": {
                "retryCount": 0,
                "status": { "@type": "TemporaryFailure", "errorType": "connectionError", "errorMessage": "deferred" }
            }
        }
    }));
    let warning = app
        .send(Method::GET, "/api/v1/admin/antiabuse", None, &[])
        .await;
    assert_eq!(warning.status, StatusCode::OK);
    assert_eq!(warning.json["queue_total"], 1);
    assert_eq!(warning.json["queue_warning_threshold"], 1);
    assert_eq!(warning.json["queue_warning"], true);

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=50", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"antiabuse.updated"));

    let created_admin = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Limit Operator",
                "email": "limit-operator@example.com",
                "password": "another correct horse battery",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(created_admin.status, StatusCode::CREATED);
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let login = app
        .login_as(
            "limit-operator@example.com",
            "another correct horse battery",
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    complete_totp_enrollment(&mut app).await;
    let forbidden_get = app
        .send(Method::GET, "/api/v1/admin/antiabuse", None, &[])
        .await;
    assert_eq!(forbidden_get.status, StatusCode::FORBIDDEN);
    let forbidden_put = app
        .send_csrf(Method::PUT, "/api/v1/admin/antiabuse", Some(json!({})))
        .await;
    assert_eq!(forbidden_put.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn antiabuse_limits_apply_to_webmail_and_map_stalwart_rate_errors() {
    use base64::Engine as _;
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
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
    let mailbox = app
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
    assert_eq!(mailbox.status, StatusCode::CREATED, "{:?}", mailbox.json);
    *fake.identities.lock().expect("identities lock") = vec![json!({
        "id": "id1",
        "name": "Alice",
        "email": "alice@example.com"
    })];
    *fake.mail_folders.lock().expect("folders lock") = vec![
        json!({ "id": "f-inbox", "name": "Inbox", "role": "inbox" }),
        json!({ "id": "f-drafts", "name": "Drafts", "role": "drafts" }),
        json!({ "id": "f-sent", "name": "Sent Items", "role": "sent" }),
        json!({ "id": "f-trash", "name": "Deleted Items", "role": "trash" }),
    ];
    let login = app
        .send(
            Method::POST,
            "/api/v1/mail/auth/login",
            Some(json!({ "email": "alice@example.com", "password": "mailbox password 123" })),
            &[],
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.json);

    let limits = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/antiabuse",
            Some(json!({
                "max_sends_per_hour_per_user": 200,
                "max_sends_per_hour_per_domain": 1000,
                "max_recipients": 1,
                "max_message_size_mb": 2,
                "max_attachment_size_mb": 2,
                "max_attachments": 1
            })),
        )
        .await;
    assert_eq!(limits.status, StatusCode::OK, "{:?}", limits.json);

    let too_many = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "bob@example.net, carol@example.net",
                "text_body": "Hello"
            })),
        )
        .await;
    assert_eq!(
        too_many.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        too_many.json
    );
    assert!(
        too_many.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("at most 1 recipients")
    );
    assert!(fake.mail_submissions.lock().unwrap().is_empty());

    let draft_too_many = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/drafts",
            Some(json!({
                "to": "bob@example.net, carol@example.net",
                "text_body": "Draft"
            })),
        )
        .await;
    assert_eq!(
        draft_too_many.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        draft_too_many.json
    );

    let sent = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "bob@example.net", "text_body": "Hello" })),
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{:?}", sent.json);
    assert_eq!(fake.mail_submissions.lock().unwrap().len(), 1);

    let small = base64::engine::general_purpose::STANDARD.encode(b"a");
    let too_many_attachments = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "bob@example.net",
                "text_body": "Hello",
                "attachments": [
                    { "name": "a.txt", "content_type": "text/plain", "data_base64": small },
                    { "name": "b.txt", "content_type": "text/plain", "data_base64": small }
                ]
            })),
        )
        .await;
    assert_eq!(
        too_many_attachments.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        too_many_attachments.json
    );
    assert!(
        too_many_attachments.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("at most 1 attachments")
    );

    let big_attachment =
        base64::engine::general_purpose::STANDARD.encode(vec![b'a'; 2 * 1024 * 1024 + 16]);
    let too_big_attachment = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "bob@example.net",
                "text_body": "Hello",
                "attachments": [{
                    "name": "large.txt",
                    "content_type": "text/plain",
                    "data_base64": big_attachment
                }]
            })),
        )
        .await;
    assert_eq!(
        too_big_attachment.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        too_big_attachment.json
    );
    assert!(
        too_big_attachment.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("larger than 2 MB")
    );

    let message_limits = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/antiabuse",
            Some(json!({
                "max_sends_per_hour_per_user": 200,
                "max_sends_per_hour_per_domain": 1000,
                "max_recipients": 50,
                "max_message_size_mb": 2,
                "max_attachment_size_mb": 2,
                "max_attachments": 2
            })),
        )
        .await;
    assert_eq!(
        message_limits.status,
        StatusCode::OK,
        "{:?}",
        message_limits.json
    );
    let attachment_for_message_limit =
        base64::engine::general_purpose::STANDARD.encode(vec![b'a'; 1_900_000]);
    let too_big_message = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({
                "to": "bob@example.net",
                "text_body": "Hello",
                "attachments": [{
                    "name": "large.txt",
                    "content_type": "text/plain",
                    "data_base64": attachment_for_message_limit
                }]
            })),
        )
        .await;
    assert_eq!(
        too_big_message.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        too_big_message.json
    );
    assert!(
        too_big_message.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Message size exceeds the 2 MB limit")
    );

    *fake
        .submission_reject
        .lock()
        .expect("submission reject lock") =
        Some("452 4.4.5 Rate limit exceeded, try again later.".to_owned());
    let rate_limited = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "bob@example.net", "text_body": "Hello" })),
        )
        .await;
    assert_eq!(
        rate_limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        rate_limited.json
    );
    assert_eq!(rate_limited.json["code"], "send_rate_limited");
    assert!(
        rate_limited.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Sending rate limit reached")
    );

    *fake
        .submission_reject
        .lock()
        .expect("submission reject lock") = Some("455 4.5.3 Too many recipients.".to_owned());
    let recipient_error = app
        .send_mail_csrf(
            Method::POST,
            "/api/v1/mail/messages",
            Some(json!({ "to": "bob@example.net", "text_body": "Hello" })),
        )
        .await;
    assert_eq!(
        recipient_error.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        recipient_error.json
    );
    assert!(
        recipient_error.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Too many recipients")
    );
}

#[tokio::test]
async fn diagnostics_bundle_redacts_logs_secrets_and_emails() {
    let (stalwart_url, fake) = spawn_fake_stalwart_with_state().await;
    let mut app = TestApp::with_stalwart(&stalwart_url).await;
    let unauthenticated = app
        .send(Method::GET, "/api/v1/admin/diagnostics", None, &[])
        .await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);

    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(&mut app).await;

    fake.logs.lock().expect("fake logs lock").push(json!({
        "id": "l-diag",
        "timestamp": "2026-12-28T06:00:00Z",
        "level": "info",
        "event": "smtp.diag",
        "details": "Authorization: Bearer diag-bearer-secret password=diag-password user alice@example.com -----BEGIN PRIVATE KEY-----\nDIAGKEY\n-----END PRIVATE KEY-----" // synthetic redaction fixture; secret-scan: allow
    }));
    sqlx::query(
        "INSERT INTO audit_logs (actor_type, action, target_type, target_id, result, metadata)
         VALUES ('system', 'test.diag', 'test', '1', 'success', ?)",
    )
    .bind(r#"{"password":"audit-secret","email":"bob@example.com"}"#)
    .execute(&app.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_logs (actor_type, action, result, metadata)
         VALUES ('system', 'test.diag.cookie', 'success', 'Cookie: session=audit-cookie; token=audit-token')",
    )
    .execute(&app.db)
    .await
    .unwrap();

    let response = app
        .send(Method::GET, "/api/v1/admin/diagnostics", None, &[])
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.json);
    let bundle = &response.json;
    assert_eq!(bundle["bundle_version"], 1);
    assert_eq!(bundle["dmail"]["version"], "0.4.0-alpha.36");
    assert_eq!(bundle["dmail"]["setup_completed"], true);
    assert_eq!(bundle["dmail"]["stalwart_configured"], true);
    assert_eq!(bundle["counts"]["admins"], 1);
    assert!(bundle["system"].is_object());
    assert!(bundle["doctor"]["summary"].is_object());
    assert!(bundle["environment"].is_object());
    assert_eq!(bundle["environment"]["DMAIL_MASTER_KEY_SET"], "false");
    assert!(bundle["dmail_logs"].is_array());
    assert!(
        bundle["stalwart_logs"]
            .as_array()
            .is_some_and(|logs| !logs.is_empty())
    );
    assert!(bundle["redaction"]["rules"].is_array());
    let text = bundle.to_string();
    for forbidden in [
        "diag-bearer-secret",
        "diag-password",
        "DIAGKEY",
        "alice@example.com",
        "audit-secret",
        "audit-cookie",
        "audit-token",
        "bob@example.com",
        MASTER_KEY_HEX,
        "test-setup-token-0123456789abcdef",
        "stalwart-test-token",
    ] {
        assert!(!text.contains(forbidden), "diagnostics leaked: {forbidden}");
    }
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(text.contains("***@example.com"), "{text}");
    assert!(text.contains("test.diag"));
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_logs WHERE action = 'diagnostics.downloaded'")
            .fetch_all(&app.db)
            .await
            .unwrap();
    assert_eq!(actions.len(), 1);
}

// ---------------------------------------------------------------------------
// Update center test fixtures
// ---------------------------------------------------------------------------

type FakeGitHubRequest = (String, Option<String>);

#[derive(Clone, Default)]
struct FakeGitHub {
    base_url: Arc<Mutex<String>>,
    release: Arc<Mutex<Option<Value>>>,
    assets: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<Mutex<Vec<FakeGitHubRequest>>>,
    rate_limit_seconds: Arc<Mutex<Option<u64>>>,
    etag: Arc<Mutex<u64>>,
}

impl FakeGitHub {
    fn base_url(&self) -> String {
        self.base_url.lock().expect("fake github base lock").clone()
    }

    fn set_rate_limit(&self, seconds: Option<u64>) {
        *self
            .rate_limit_seconds
            .lock()
            .expect("fake github rate limit lock") = seconds;
    }

    fn request_count(&self) -> usize {
        self.requests
            .lock()
            .expect("fake github requests lock")
            .len()
    }

    fn last_request(&self) -> Option<(String, Option<String>)> {
        self.requests
            .lock()
            .expect("fake github requests lock")
            .last()
            .cloned()
    }
}

async fn fake_github_latest(
    AxumState(state): AxumState<FakeGitHub>,
    headers: HeaderMap,
) -> Response {
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state
        .requests
        .lock()
        .expect("fake github requests lock")
        .push((
            "/repos/danar112/Dmail-mail-server/releases/latest".to_owned(),
            if_none_match.clone(),
        ));
    if let Some(seconds) = *state
        .rate_limit_seconds
        .lock()
        .expect("fake github rate limit lock")
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(
                header::RETRY_AFTER,
                HeaderValue::from_str(&seconds.to_string()).expect("retry after"),
            )],
            "rate limited",
        )
            .into_response();
    }
    let etag_number = *state.etag.lock().expect("fake github etag lock");
    let etag = format!("\"fake-etag-{etag_number}\"");
    let release = state
        .release
        .lock()
        .expect("fake github release lock")
        .clone();
    let Some(release) = release else {
        return (
            StatusCode::NOT_FOUND,
            AxumJson(json!({ "message": "Not Found" })),
        )
            .into_response();
    };
    if if_none_match.as_deref() == Some(etag.as_str()) {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        response.headers_mut().insert(
            header::ETAG,
            HeaderValue::from_str(&etag).expect("etag header"),
        );
        return response;
    }
    let mut response = (StatusCode::OK, AxumJson(release)).into_response();
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag).expect("etag header"),
    );
    response
}

async fn fake_github_asset(
    AxumState(state): AxumState<FakeGitHub>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let name = uri
        .path()
        .strip_prefix("/assets/")
        .unwrap_or_default()
        .to_owned();
    state
        .requests
        .lock()
        .expect("fake github requests lock")
        .push((format!("/assets/{name}"), None));
    let asset = state
        .assets
        .lock()
        .expect("fake github assets lock")
        .get(&name)
        .cloned();
    match asset {
        Some(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            Bytes::from(bytes),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn spawn_fake_github() -> (String, FakeGitHub) {
    let fake = FakeGitHub::default();
    let router = Router::new()
        .route(
            "/repos/danar112/Dmail-mail-server/releases/latest",
            axum::routing::get(fake_github_latest),
        )
        .route("/assets/{name}", axum::routing::get(fake_github_asset))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fake GitHub should bind");
    let address = listener.local_addr().expect("fake GitHub address");
    let base_url = format!("http://{address}");
    *fake.base_url.lock().expect("fake github base lock") = base_url.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base_url, fake)
}

fn test_update_keypair() -> ring::signature::Ed25519KeyPair {
    use ring::signature::Ed25519KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("test update key should generate");
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("test update key should load")
}

fn test_manifest(
    version: &str,
    min_updater_version: &str,
    auto_update_safe: bool,
    migration_reversible: bool,
) -> ReleaseManifest {
    ReleaseManifest {
        schema_version: 1,
        product: "dmail".to_owned(),
        version: version.to_owned(),
        tag: format!("v{version}"),
        commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        image: "ghcr.io/danar112/dmail-mail-server".to_owned(),
        image_digest: format!("sha256:{}", "ab".repeat(32)),
        min_updater_version: min_updater_version.to_owned(),
        compose_schema: 1,
        stalwart: StalwartCompatibility {
            version: "1.3.2".to_owned(),
            image: "stalwartlabs/stalwart:v1.3.2".to_owned(),
            digest: format!("sha256:{}", "cd".repeat(32)),
        },
        auto_update_safe,
        migration_reversible,
    }
}

fn publish_fake_release(
    fake: &FakeGitHub,
    key_pair: &ring::signature::Ed25519KeyPair,
    manifest: &ReleaseManifest,
    notes: &str,
    tamper_signature: bool,
    tamper_checksum: bool,
) {
    use base64::Engine as _;
    use data_encoding::HEXLOWER;
    use sha2::{Digest, Sha256};

    let base_url = fake.base_url();
    let manifest_bytes = serde_json::to_vec_pretty(manifest).expect("manifest should serialize");
    let checksum = HEXLOWER.encode(&Sha256::digest(&manifest_bytes));
    let checksum_contents = if tamper_checksum {
        "0".repeat(64)
    } else {
        checksum.clone()
    };
    let mut signature = key_pair.sign(&manifest_bytes).as_ref().to_vec();
    if tamper_signature {
        signature[0] ^= 0xff;
    }
    let signature_contents = base64::engine::general_purpose::STANDARD.encode(signature);
    let tag = format!("v{}", manifest.version);
    let assets = HashMap::from([
        ("release.json".to_owned(), manifest_bytes),
        (
            "release.json.sha256".to_owned(),
            format!("{checksum_contents}  release.json\n").into_bytes(),
        ),
        (
            "release.json.sig".to_owned(),
            format!("{signature_contents}\n").into_bytes(),
        ),
    ]);
    *fake.assets.lock().expect("fake github assets lock") = assets;
    let asset_items = ["release.json", "release.json.sha256", "release.json.sig"]
        .into_iter()
        .map(|name| {
            json!({
                "name": name,
                "browser_download_url": format!("{base_url}/assets/{name}")
            })
        })
        .collect::<Vec<_>>();
    let release = json!({
        "tag_name": tag,
        "name": format!("Dmail {}", manifest.version),
        "body": notes,
        "html_url": format!("https://github.com/danar112/Dmail-mail-server/releases/tag/{tag}"),
        "published_at": "2026-12-29T00:00:00Z",
        "draft": false,
        "prerelease": false,
        "assets": asset_items
    });
    *fake.release.lock().expect("fake github release lock") = Some(release);
    let mut etag = fake.etag.lock().expect("fake github etag lock");
    *etag += 1;
}

struct FakeUpdater {
    dir: PathBuf,
    path: PathBuf,
    requests: Arc<Mutex<Vec<Value>>>,
    accept: Arc<std::sync::atomic::AtomicBool>,
    results: Arc<Mutex<HashMap<i64, Value>>>,
}

impl FakeUpdater {
    fn apply_requests(&self) -> Vec<Value> {
        self.requests
            .lock()
            .expect("fake updater requests lock")
            .iter()
            .filter(|request| request["command"] == "apply")
            .cloned()
            .collect()
    }

    fn all_requests(&self) -> Vec<Value> {
        self.requests
            .lock()
            .expect("fake updater requests lock")
            .clone()
    }

    fn set_run_result(&self, run_id: i64, result: Value) {
        self.results
            .lock()
            .expect("fake updater results lock")
            .insert(run_id, result);
    }
}

impl Drop for FakeUpdater {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn spawn_fake_updater(version: &str, accept: bool) -> FakeUpdater {
    let dir = temp_test_dir("updater-socket");
    let path = dir.join("updater.sock");
    let listener = tokio::net::UnixListener::bind(&path).expect("fake updater socket should bind");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let results = Arc::new(Mutex::new(HashMap::new()));
    let version = Arc::new(Mutex::new(version.to_owned()));
    let accept = Arc::new(std::sync::atomic::AtomicBool::new(accept));
    let requests_task = requests.clone();
    let results_task = results.clone();
    let version_task = version.clone();
    let accept_task = accept.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests = requests_task.clone();
            let results = results_task.clone();
            let version = version_task.clone();
            let accept = accept_task.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let request: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                requests
                    .lock()
                    .expect("fake updater requests lock")
                    .push(request.clone());
                let response = match request.get("command").and_then(Value::as_str) {
                    Some("status") => json!({
                        "ok": true,
                        "service": "dmail-updater",
                        "protocol": 1,
                        "version": version.lock().expect("fake updater version lock").clone(),
                        "busy": false
                    }),
                    Some("apply") => {
                        if accept.load(std::sync::atomic::Ordering::SeqCst) {
                            json!({ "ok": true, "accepted": true })
                        } else {
                            json!({
                                "ok": false,
                                "accepted": false,
                                "message": "simulated updater rejection"
                            })
                        }
                    }
                    Some("run_status") => {
                        let run_id = request.get("run_id").and_then(Value::as_i64).unwrap_or(0);
                        let stored = results
                            .lock()
                            .expect("fake updater results lock")
                            .get(&run_id)
                            .cloned();
                        json!({
                            "ok": true,
                            "found": stored.is_some(),
                            "run": stored.unwrap_or(Value::Null)
                        })
                    }
                    _ => json!({ "ok": false, "message": "unknown command" }),
                };
                let mut bytes = serde_json::to_vec(&response).expect("response should serialize");
                bytes.push(b'\n');
                let _ = write_half.write_all(&bytes).await;
                let _ = write_half.flush().await;
            });
        }
    });
    FakeUpdater {
        dir,
        path,
        requests,
        accept,
        results,
    }
}

fn update_settings_for(
    github_base: &str,
    key_pair: &ring::signature::Ed25519KeyPair,
    updater_socket: PathBuf,
) -> UpdateSettings {
    use ring::signature::KeyPair as _;
    UpdateSettings {
        github_api_base: github_base.to_owned(),
        public_key: key_pair.public_key().as_ref().to_vec(),
        updater_socket,
    }
}

fn missing_updater_socket(label: &str) -> PathBuf {
    temp_test_dir(label).join("missing.sock")
}

async fn wait_for_webhook_version(fake: &FakeWebhook, version: &str) -> Value {
    for _ in 0..80 {
        if let Some(payload) = fake
            .payloads
            .lock()
            .expect("fake webhook payload lock")
            .iter()
            .find(|payload| {
                payload["event"] == "update.available" && payload["data"]["version"] == version
            })
            .cloned()
        {
            return payload;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("update.available webhook for {version} was not delivered");
}

async fn authenticate_update_admin(app: &mut TestApp) {
    app.setup_admin().await;
    app.login_ok().await;
    complete_totp_enrollment(app).await;
}

#[tokio::test]
async fn update_center_policy_defaults_permissions_and_audit() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let settings = update_settings_for(
        &github_base,
        &key_pair,
        missing_updater_socket("update-policy-none"),
    );
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let initial = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(initial.status, StatusCode::OK, "{:?}", initial.json);
    assert_eq!(initial.json["current_version"], "0.4.0-alpha.36");
    assert_eq!(initial.json["update_available"], false);
    assert_eq!(initial.json["policy"]["enabled"], true);
    assert_eq!(initial.json["policy"]["mode"], "notify_only");
    assert_eq!(initial.json["policy"]["check_interval_hours"], 6);
    assert_eq!(initial.json["policy"]["maintenance_start_hour"], 3);
    assert_eq!(initial.json["policy"]["maintenance_end_hour"], 5);
    assert_eq!(initial.json["latest"], Value::Null);
    assert_eq!(initial.json["updater"]["available"], false);
    assert_eq!(initial.json["updater"]["status"], "unavailable");
    assert_eq!(initial.json["banner"]["visible"], false);
    assert_eq!(initial.json["manual_update"]["required"], false);
    assert_eq!(initial.json["runs"].as_array().map(Vec::len), Some(0));

    let checked = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{:?}", checked.json);
    assert_eq!(checked.json["state"]["last_check_status"], "up_to_date");
    assert_eq!(checked.json["latest"], Value::Null);
    assert_eq!(fake_github.request_count(), 1);

    let bad_interval = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "notify_only",
                "check_interval_hours": 0,
                "maintenance_start_hour": 3,
                "maintenance_end_hour": 5
            })),
        )
        .await;
    assert_eq!(bad_interval.status, StatusCode::BAD_REQUEST);
    let same_window = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "notify_only",
                "check_interval_hours": 6,
                "maintenance_start_hour": 5,
                "maintenance_end_hour": 5
            })),
        )
        .await;
    assert_eq!(same_window.status, StatusCode::BAD_REQUEST);
    let bad_mode = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "turbo",
                "check_interval_hours": 6,
                "maintenance_start_hour": 3,
                "maintenance_end_hour": 5
            })),
        )
        .await;
    assert_eq!(bad_mode.status, StatusCode::BAD_REQUEST);
    let missing_csrf = app
        .send(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "notify_only",
                "check_interval_hours": 6,
                "maintenance_start_hour": 3,
                "maintenance_end_hour": 5
            })),
            &[],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);

    let saved = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "auto_apply",
                "check_interval_hours": 12,
                "maintenance_start_hour": 22,
                "maintenance_end_hour": 2
            })),
        )
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{:?}", saved.json);
    assert_eq!(saved.json["policy"]["mode"], "auto_apply");
    assert_eq!(saved.json["policy"]["check_interval_hours"], 12);
    assert_eq!(saved.json["policy"]["maintenance_start_hour"], 22);
    assert_eq!(saved.json["policy"]["maintenance_end_hour"], 2);
    assert!(saved.json["policy"]["updated_at"].is_string());

    let created_admin = app
        .send_csrf(
            Method::POST,
            "/api/v1/admin/admins",
            Some(json!({
                "name": "Update Viewer",
                "email": "update-viewer@example.com",
                "password": "another correct horse battery",
                "role": "admin"
            })),
        )
        .await;
    assert_eq!(created_admin.status, StatusCode::CREATED);
    let logout = app
        .send_csrf(Method::POST, "/api/v1/auth/logout", None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let login = app
        .login_as("update-viewer@example.com", "another correct horse battery")
        .await;
    assert_eq!(login.status, StatusCode::OK);
    complete_totp_enrollment(&mut app).await;

    let read_only = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(read_only.status, StatusCode::OK, "{:?}", read_only.json);
    assert_eq!(read_only.json["policy"]["mode"], "auto_apply");
    let forbidden_policy = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "notify_only",
                "check_interval_hours": 6,
                "maintenance_start_hour": 3,
                "maintenance_end_hour": 5
            })),
        )
        .await;
    assert_eq!(forbidden_policy.status, StatusCode::FORBIDDEN);
    let forbidden_check = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(forbidden_check.status, StatusCode::FORBIDDEN);
    let forbidden_apply = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(forbidden_apply.status, StatusCode::FORBIDDEN);
    let forbidden_dismiss = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/dismiss", None)
        .await;
    assert_eq!(forbidden_dismiss.status, StatusCode::FORBIDDEN);

    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_logs")
        .fetch_all(&app.db)
        .await
        .expect("audit logs should read");
    assert!(actions.contains(&"update.policy_updated".to_owned()));
    assert!(actions.contains(&"update.checked".to_owned()));
}

#[tokio::test]
async fn update_check_verifies_manifest_etag_banner_and_manual_fallback() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let settings = update_settings_for(
        &github_base,
        &key_pair,
        missing_updater_socket("update-fallback-none"),
    );
    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    let notes = "## Dmail 0.4.0\n\n- Signed release example\n- <script>alert('xss')</script>";
    publish_fake_release(&fake_github, &key_pair, &manifest, notes, false, false);
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let checked = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{:?}", checked.json);
    let body = &checked.json;
    assert_eq!(body["update_available"], true);
    assert_eq!(body["latest"]["version"], "0.4.0");
    assert_eq!(body["latest"]["tag"], "v0.4.0");
    assert_eq!(body["latest"]["name"], "Dmail 0.4.0");
    assert_eq!(
        body["latest"]["release_url"],
        "https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0"
    );
    assert_eq!(body["latest"]["published_at"], "2026-12-29T00:00:00Z");
    assert!(
        body["latest"]["notes"]
            .as_str()
            .unwrap_or_default()
            .contains("<script>alert('xss')</script>")
    );
    assert_eq!(body["latest"]["eligible"], true);
    assert_eq!(body["latest"]["ineligibility_reason"], Value::Null);
    assert_eq!(body["latest"]["manifest"]["auto_update_safe"], true);
    assert_eq!(body["latest"]["manifest"]["migration_reversible"], true);
    assert_eq!(
        body["latest"]["manifest"]["image_digest"],
        format!("sha256:{}", "ab".repeat(32))
    );
    assert_eq!(body["latest"]["install_ready"], false);
    assert!(
        body["latest"]["install_block_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("dmail-updater")
    );
    assert_eq!(body["manual_update"]["required"], true);
    assert!(
        body["manual_update"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("dmail-updater")
    );
    assert_eq!(
        body["manual_update"]["instructions"]
            .as_array()
            .map(Vec::len),
        Some(5)
    );
    assert_eq!(body["banner"]["visible"], true);
    assert_eq!(body["banner"]["version"], "0.4.0");
    assert_eq!(body["state"]["last_check_status"], "success");
    assert_eq!(body["updater"]["available"], false);
    assert_eq!(body["runs"].as_array().map(Vec::len), Some(0));

    let first_requests = fake_github.request_count();
    assert!(first_requests >= 4);
    let manifest_requests = fake_github
        .requests
        .lock()
        .expect("fake github requests lock")
        .iter()
        .filter(|(path, _)| path.starts_with("/assets/"))
        .count();
    assert_eq!(manifest_requests, 3);

    let second = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(second.status, StatusCode::OK, "{:?}", second.json);
    assert_eq!(second.json["latest"]["version"], "0.4.0");
    assert_eq!(second.json["state"]["last_check_status"], "success");
    assert_eq!(fake_github.request_count(), first_requests + 1);
    let (last_path, last_if_none_match) = fake_github
        .last_request()
        .expect("fake GitHub should have a last request");
    assert_eq!(
        last_path,
        "/repos/danar112/Dmail-mail-server/releases/latest"
    );
    assert_eq!(last_if_none_match.as_deref(), Some("\"fake-etag-1\""));

    let dismissed = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/dismiss", None)
        .await;
    assert_eq!(dismissed.status, StatusCode::OK, "{:?}", dismissed.json);
    assert_eq!(dismissed.json["banner"]["visible"], false);
    assert_eq!(dismissed.json["banner"]["version"], Value::Null);
    assert_eq!(dismissed.json["state"]["banner_dismissed_version"], "0.4.0");

    let apply = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(apply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(apply.json["code"], "updater_unavailable");
    assert!(
        apply.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("dmail-updater")
    );
    let after_apply = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(after_apply.status, StatusCode::OK);
    assert_eq!(after_apply.json["runs"].as_array().map(Vec::len), Some(0));

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=100", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"update.checked"));
    assert!(actions.contains(&"update.banner_dismissed"));
    assert!(actions.contains(&"update.apply_blocked"));
}

#[tokio::test]
async fn update_rejects_tampered_checksum_signature_and_manual_only_releases() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let settings = update_settings_for(
        &github_base,
        &key_pair,
        missing_updater_socket("update-reject-none"),
    );
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(&fake_github, &key_pair, &manifest, "bad sig", true, false);
    let bad_sig = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(bad_sig.status, StatusCode::OK, "{:?}", bad_sig.json);
    assert_eq!(bad_sig.json["latest"]["version"], "0.4.0");
    assert_eq!(bad_sig.json["latest"]["eligible"], false);
    assert_eq!(bad_sig.json["latest"]["manifest"], Value::Null);
    assert!(
        bad_sig.json["latest"]["ineligibility_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("signature")
    );
    assert_eq!(bad_sig.json["manual_update"]["required"], true);
    assert_eq!(bad_sig.json["banner"]["visible"], true);

    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest,
        "bad checksum",
        false,
        true,
    );
    let bad_checksum = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(
        bad_checksum.status,
        StatusCode::OK,
        "{:?}",
        bad_checksum.json
    );
    assert_eq!(bad_checksum.json["latest"]["eligible"], false);
    assert!(
        bad_checksum.json["latest"]["ineligibility_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("checksum")
    );

    let manual_only = test_manifest("0.5.0", "0.4.0-alpha.9", false, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manual_only,
        "manual only",
        false,
        false,
    );
    let manual = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(manual.status, StatusCode::OK, "{:?}", manual.json);
    assert_eq!(manual.json["latest"]["version"], "0.5.0");
    assert_eq!(manual.json["latest"]["eligible"], false);
    assert_eq!(manual.json["latest"]["manifest"]["auto_update_safe"], false);
    assert!(
        manual.json["latest"]["ineligibility_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("manual")
    );

    let migration = test_manifest("0.5.1", "0.4.0-alpha.9", true, false);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &migration,
        "migration",
        false,
        false,
    );
    let migration_check = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(
        migration_check.status,
        StatusCode::OK,
        "{:?}",
        migration_check.json
    );
    assert_eq!(migration_check.json["latest"]["version"], "0.5.1");
    assert_eq!(migration_check.json["latest"]["eligible"], false);
    assert!(
        migration_check.json["latest"]["ineligibility_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("migrations")
    );

    let major = test_manifest("1.0.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(&fake_github, &key_pair, &major, "major", false, false);
    let major_check = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(major_check.status, StatusCode::OK, "{:?}", major_check.json);
    assert_eq!(major_check.json["latest"]["version"], "1.0.0");
    assert_eq!(major_check.json["latest"]["eligible"], false);
    assert!(
        major_check.json["latest"]["ineligibility_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("Major")
    );
    let blocked_apply = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(blocked_apply.status, StatusCode::CONFLICT);
    assert_eq!(blocked_apply.json["code"], "manual_update_required");
}

#[tokio::test]
async fn update_rate_limit_backoff_and_network_failure_are_nonfatal() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let settings = update_settings_for(
        &github_base,
        &key_pair,
        missing_updater_socket("update-rate-none"),
    );
    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest,
        "rate limit",
        false,
        false,
    );
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let first = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json);
    assert_eq!(first.json["latest"]["version"], "0.4.0");
    let requests_after_first = fake_github.request_count();

    fake_github.set_rate_limit(Some(120));
    let limited = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(limited.status, StatusCode::OK, "{:?}", limited.json);
    assert_eq!(limited.json["state"]["last_check_status"], "rate_limited");
    assert!(limited.json["state"]["backoff_until"].is_string());
    assert!(
        limited.json["state"]["last_check_error"]
            .as_str()
            .unwrap_or_default()
            .contains("429")
    );
    assert_eq!(limited.json["latest"]["version"], "0.4.0");
    let requests_after_limit = fake_github.request_count();
    assert_eq!(requests_after_limit, requests_after_first + 1);

    let blocked = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(blocked.json["code"], "update_rate_limited");
    assert_eq!(fake_github.request_count(), requests_after_limit);

    sqlx::query(
        "UPDATE update_state
         SET backoff_until = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 minute')
         WHERE id = 1",
    )
    .execute(&app.db)
    .await
    .expect("backoff update should work");
    fake_github.set_rate_limit(None);
    let recovered = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(recovered.status, StatusCode::OK, "{:?}", recovered.json);
    assert_eq!(recovered.json["state"]["last_check_status"], "success");
    assert_eq!(fake_github.request_count(), requests_after_limit + 1);

    let offline_key_pair = test_update_keypair();
    let offline_settings = update_settings_for(
        "http://127.0.0.1:1",
        &offline_key_pair,
        missing_updater_socket("update-offline-none"),
    );
    let mut offline_app = TestApp::with_updates(offline_settings).await;
    authenticate_update_admin(&mut offline_app).await;
    let offline = offline_app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(offline.status, StatusCode::OK, "{:?}", offline.json);
    assert_eq!(offline.json["state"]["last_check_status"], "error");
    assert!(
        offline.json["state"]["last_check_error"]
            .as_str()
            .unwrap_or_default()
            .contains("GitHub release request failed")
    );
    let overview = offline_app
        .send(Method::GET, "/api/v1/admin/overview", None, &[])
        .await;
    assert_eq!(overview.status, StatusCode::OK);
}

#[tokio::test]
async fn update_apply_requires_compatible_updater_and_records_run() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let updater = spawn_fake_updater("0.4.0-alpha.9", true).await;
    let settings = update_settings_for(&github_base, &key_pair, updater.path.clone());
    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest,
        "apply test",
        false,
        false,
    );
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let checked = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{:?}", checked.json);
    assert_eq!(checked.json["updater"]["available"], true);
    assert_eq!(checked.json["updater"]["version"], "0.4.0-alpha.9");
    assert_eq!(checked.json["latest"]["eligible"], true);
    assert_eq!(checked.json["latest"]["install_ready"], true);
    assert_eq!(checked.json["latest"]["install_block_reason"], Value::Null);
    assert_eq!(checked.json["manual_update"]["required"], false);
    assert_eq!(checked.json["banner"]["visible"], true);

    let applied = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.json);
    let runs = applied.json["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["from_version"], "0.4.0-alpha.36");
    assert_eq!(runs[0]["to_version"], "0.4.0");
    assert_eq!(runs[0]["trigger"], "manual");
    assert_eq!(runs[0]["status"], "requested");
    assert_eq!(runs[0]["signature_verified"], true);
    assert_eq!(
        runs[0]["image_digest"],
        format!("sha256:{}", "ab".repeat(32))
    );
    let first_run_id = runs[0]["id"].as_i64().expect("run id");
    let apply_requests = updater.apply_requests();
    assert_eq!(apply_requests.len(), 1);
    let payload = &apply_requests[0];
    assert_eq!(payload["command"], "apply");
    assert_eq!(payload["run_id"], first_run_id);
    assert_eq!(payload["version"], "0.4.0");
    assert_eq!(payload["tag"], "v0.4.0");
    assert_eq!(payload["image"], "ghcr.io/danar112/dmail-mail-server");
    assert_eq!(
        payload["image_digest"],
        format!("sha256:{}", "ab".repeat(32))
    );
    assert!(
        payload["manifest_url"]
            .as_str()
            .unwrap_or_default()
            .ends_with("/assets/release.json")
    );
    assert!(
        payload["manifest_sha256_url"]
            .as_str()
            .unwrap_or_default()
            .ends_with("/assets/release.json.sha256")
    );
    assert!(
        payload["manifest_signature_url"]
            .as_str()
            .unwrap_or_default()
            .ends_with("/assets/release.json.sig")
    );
    assert_eq!(payload["requested_by"], "manual");
    assert!(!payload.to_string().contains("private"));
    let status_requests = updater
        .all_requests()
        .into_iter()
        .filter(|request| request["command"] == "status")
        .count();
    assert!(status_requests >= 1);

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=100", None, &[])
        .await;
    let requested = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["action"] == "update.apply_requested")
        .cloned()
        .expect("apply request audit entry");
    assert_eq!(requested["result"], "success");
    assert_eq!(requested["target_id"], "0.4.0");

    let newer = test_manifest("0.4.1", "99.0.0", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &newer,
        "newer updater required",
        false,
        false,
    );
    let checked_newer = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(
        checked_newer.status,
        StatusCode::OK,
        "{:?}",
        checked_newer.json
    );
    assert_eq!(checked_newer.json["latest"]["eligible"], true);
    assert_eq!(checked_newer.json["latest"]["install_ready"], false);
    assert!(
        checked_newer.json["latest"]["install_block_reason"]
            .as_str()
            .unwrap_or_default()
            .contains("99.0.0")
    );
    let too_old = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(too_old.status, StatusCode::CONFLICT);
    assert_eq!(too_old.json["code"], "updater_version_too_old");

    updater
        .accept
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let compatible_again = test_manifest("0.4.2", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &compatible_again,
        "rejected",
        false,
        false,
    );
    let checked_again = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(
        checked_again.status,
        StatusCode::OK,
        "{:?}",
        checked_again.json
    );
    assert_eq!(checked_again.json["latest"]["install_ready"], true);
    let rejected = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(rejected.status, StatusCode::BAD_GATEWAY);
    assert_eq!(rejected.json["code"], "updater_error");
    assert!(
        rejected.json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("simulated updater rejection")
    );
    let after_reject = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    let rejected_runs = after_reject.json["runs"].as_array().expect("runs array");
    assert_eq!(rejected_runs.len(), 2);
    assert_eq!(rejected_runs[0]["to_version"], "0.4.2");
    assert_eq!(rejected_runs[0]["status"], "rejected");
    assert!(
        rejected_runs[0]["error"]
            .as_str()
            .unwrap_or_default()
            .contains("simulated updater rejection")
    );
}

#[tokio::test]
async fn update_scheduler_respects_interval_disable_and_backoff() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let settings = update_settings_for(
        &github_base,
        &key_pair,
        missing_updater_socket("update-scheduler-none"),
    );
    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest,
        "scheduled check",
        false,
        false,
    );
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("initial scheduler tick should succeed");
    let first = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json);
    assert_eq!(first.json["latest"]["version"], "0.4.0");
    let requests_after_check = fake_github.request_count();
    assert!(requests_after_check >= 4);

    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("second scheduler tick should succeed");
    assert_eq!(fake_github.request_count(), requests_after_check);

    sqlx::query("UPDATE update_policy SET enabled = 0 WHERE id = 1")
        .execute(&app.db)
        .await
        .expect("policy disable should work");
    sqlx::query(
        "UPDATE update_state
         SET last_checked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-7 hours')
         WHERE id = 1",
    )
    .execute(&app.db)
    .await
    .expect("last checked update should work");
    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("disabled scheduler tick should succeed");
    assert_eq!(fake_github.request_count(), requests_after_check);

    sqlx::query("UPDATE update_policy SET enabled = 1 WHERE id = 1")
        .execute(&app.db)
        .await
        .expect("policy enable should work");
    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("due scheduler tick should succeed");
    assert_eq!(fake_github.request_count(), requests_after_check + 1);
    let after_due = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(after_due.json["latest"]["version"], "0.4.0");

    sqlx::query(
        "UPDATE update_state
         SET last_checked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-7 hours'),
             backoff_until = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour')
         WHERE id = 1",
    )
    .execute(&app.db)
    .await
    .expect("backoff update should work");
    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("backoff scheduler tick should succeed");
    assert_eq!(fake_github.request_count(), requests_after_check + 1);
}

#[tokio::test]
async fn update_run_result_syncs_status_audit_and_notifications() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let updater = spawn_fake_updater("0.4.0-alpha.11", true).await;
    let (webhook_url, fake_webhook) = spawn_fake_webhook().await;
    let settings = update_settings_for(&github_base, &key_pair, updater.path.clone());
    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest,
        "rollback test",
        false,
        false,
    );
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let notifications = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(json!({
                "enabled": true,
                "email_enabled": false,
                "webhook_enabled": true,
                "webhook_url": webhook_url,
                "disk_low_percent": 10,
                "certificate_expiry_days": 14,
                "queue_high_threshold": 100,
                "cooldown_minutes": 60
            })),
        )
        .await;
    assert_eq!(
        notifications.status,
        StatusCode::OK,
        "{:?}",
        notifications.json
    );

    let checked = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{:?}", checked.json);
    let _ = wait_for_webhook_version(&fake_webhook, "0.4.0").await;
    let applied = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.json);
    let first_run_id = applied.json["runs"][0]["id"]
        .as_i64()
        .expect("first run id");
    updater.set_run_result(
        first_run_id,
        json!({
            "run_id": first_run_id,
            "status": "rolled_back",
            "finished_at": "2026-12-29T01:00:00Z",
            "duration_ms": 2500,
            "rollback_attempted": true,
            "rollback_succeeded": true,
            "error": "healthcheck failed after upgrade"
        }),
    );
    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("result sync tick should succeed");
    let after_rollback = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(after_rollback.status, StatusCode::OK);
    let run = &after_rollback.json["runs"][0];
    assert_eq!(run["id"], first_run_id);
    assert_eq!(run["status"], "rolled_back");
    assert_eq!(run["finished_at"], "2026-12-29T01:00:00Z");
    assert_eq!(run["duration_ms"], 2500);
    assert_eq!(run["rollback_attempted"], true);
    assert_eq!(run["rollback_succeeded"], true);
    assert_eq!(run["error"], "healthcheck failed after upgrade");
    let failed_payload = wait_for_webhook_event(&fake_webhook, "update.failed").await;
    assert_eq!(failed_payload["data"]["status"], "rolled_back");
    assert_eq!(failed_payload["data"]["rollback_attempted"], true);
    assert_eq!(failed_payload["data"]["rollback_succeeded"], true);
    assert_eq!(failed_payload["data"]["to_version"], "0.4.0");
    assert!(
        failed_payload["title"]
            .as_str()
            .unwrap_or_default()
            .contains("rolled back")
    );
    assert!(
        failed_payload["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Automatic rollback succeeded")
    );

    let manifest_two = test_manifest("0.4.1", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest_two,
        "success test",
        false,
        false,
    );
    let checked_two = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked_two.status, StatusCode::OK, "{:?}", checked_two.json);
    assert_eq!(checked_two.json["latest"]["version"], "0.4.1");
    let applied_two = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/apply", None)
        .await;
    assert_eq!(applied_two.status, StatusCode::OK, "{:?}", applied_two.json);
    let second_run_id = applied_two.json["runs"][0]["id"]
        .as_i64()
        .expect("second run id");
    updater.set_run_result(
        second_run_id,
        json!({
            "run_id": second_run_id,
            "status": "success",
            "finished_at": "2026-12-29T01:05:00Z",
            "duration_ms": 1500,
            "rollback_attempted": false,
            "rollback_succeeded": null,
            "error": null
        }),
    );
    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("success sync tick should succeed");
    let after_success = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    let run = &after_success.json["runs"][0];
    assert_eq!(run["id"], second_run_id);
    assert_eq!(run["to_version"], "0.4.1");
    assert_eq!(run["status"], "success");
    assert_eq!(run["duration_ms"], 1500);
    assert_eq!(run["rollback_attempted"], false);
    assert_eq!(run["rollback_succeeded"], Value::Null);
    assert_eq!(run["error"], Value::Null);
    let success_payload = wait_for_webhook_event(&fake_webhook, "update.success").await;
    assert_eq!(success_payload["data"]["to_version"], "0.4.1");
    assert_eq!(success_payload["data"]["status"], "success");

    let audit = app
        .send(Method::GET, "/api/v1/admin/audit-logs?limit=100", None, &[])
        .await;
    let actions: Vec<&str> = audit.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["action"].as_str())
        .collect();
    assert!(actions.contains(&"update.rolled_back"));
    assert!(actions.contains(&"update.completed"));
    let listed = updater.all_requests();
    assert!(
        listed
            .iter()
            .filter(|request| request["command"] == "run_status")
            .count()
            >= 2
    );
}

#[tokio::test]
async fn update_notification_once_per_version_and_auto_apply_scheduler() {
    let (github_base, fake_github) = spawn_fake_github().await;
    let key_pair = test_update_keypair();
    let updater = spawn_fake_updater("0.4.0-alpha.9", true).await;
    let (webhook_url, fake_webhook) = spawn_fake_webhook().await;
    let settings = update_settings_for(&github_base, &key_pair, updater.path.clone());
    let mut app = TestApp::with_updates(settings).await;
    authenticate_update_admin(&mut app).await;

    let notifications = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/notifications",
            Some(json!({
                "enabled": true,
                "email_enabled": false,
                "webhook_enabled": true,
                "webhook_url": webhook_url,
                "disk_low_percent": 10,
                "certificate_expiry_days": 14,
                "queue_high_threshold": 100,
                "cooldown_minutes": 60
            })),
        )
        .await;
    assert_eq!(
        notifications.status,
        StatusCode::OK,
        "{:?}",
        notifications.json
    );

    let manifest = test_manifest("0.4.0", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest,
        "first release",
        false,
        false,
    );
    let checked = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{:?}", checked.json);
    assert_eq!(checked.json["state"]["notified_version"], "0.4.0");
    let first_payload = wait_for_webhook_version(&fake_webhook, "0.4.0").await;
    assert_eq!(first_payload["data"]["eligible"], true);
    assert_eq!(
        first_payload["data"]["release_url"],
        "https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0"
    );
    assert!(!first_payload.to_string().contains("private"));
    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("update scheduler tick should succeed");
    let delivered_for_first = fake_webhook
        .payloads
        .lock()
        .expect("fake webhook payload lock")
        .iter()
        .filter(|payload| {
            payload["event"] == "update.available" && payload["data"]["version"] == "0.4.0"
        })
        .count();
    assert_eq!(delivered_for_first, 1);

    let manifest_two = test_manifest("0.4.1", "0.4.0-alpha.9", true, true);
    publish_fake_release(
        &fake_github,
        &key_pair,
        &manifest_two,
        "second release",
        false,
        false,
    );
    let checked_two = app
        .send_csrf(Method::POST, "/api/v1/admin/updates/check", None)
        .await;
    assert_eq!(checked_two.status, StatusCode::OK, "{:?}", checked_two.json);
    assert_eq!(checked_two.json["state"]["notified_version"], "0.4.1");
    let second_payload = wait_for_webhook_version(&fake_webhook, "0.4.1").await;
    assert_eq!(second_payload["event"], "update.available");
    let two_delivered = fake_webhook
        .payloads
        .lock()
        .expect("fake webhook payload lock")
        .iter()
        .filter(|payload| payload["event"] == "update.available")
        .count();
    assert_eq!(two_delivered, 2);

    let hour = ((SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
        % 86_400)
        / 3_600) as i64;
    let start = (hour + 23) % 24;
    let end = (hour + 1) % 24;
    let policy = app
        .send_csrf(
            Method::PUT,
            "/api/v1/admin/updates",
            Some(json!({
                "enabled": true,
                "mode": "auto_apply",
                "check_interval_hours": 24,
                "maintenance_start_hour": start,
                "maintenance_end_hour": end
            })),
        )
        .await;
    assert_eq!(policy.status, StatusCode::OK, "{:?}", policy.json);
    assert_eq!(policy.json["maintenance_window_open"], true);

    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("auto apply tick should succeed");
    let dashboard = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(dashboard.status, StatusCode::OK);
    let runs = dashboard.json["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["trigger"], "auto");
    assert_eq!(runs[0]["to_version"], "0.4.1");
    assert_eq!(runs[0]["status"], "requested");
    let apply_requests = updater.apply_requests();
    assert_eq!(apply_requests.len(), 1);
    assert_eq!(apply_requests[0]["requested_by"], "auto");
    let last_auto_version: Option<String> =
        sqlx::query_scalar("SELECT last_auto_apply_version FROM update_state WHERE id = 1")
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(last_auto_version.as_deref(), Some("0.4.1"));

    dmail_server::run_update_scheduler_tick(app.state.clone())
        .await
        .expect("second auto apply tick should succeed");
    let after_second = app
        .send(Method::GET, "/api/v1/admin/updates", None, &[])
        .await;
    assert_eq!(after_second.json["runs"].as_array().map(Vec::len), Some(1));
    assert_eq!(updater.apply_requests().len(), 1);
}
