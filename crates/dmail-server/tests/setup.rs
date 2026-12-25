use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use dmail_server::{AppState, MasterKey, app, connect_in_memory_database};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

const SETUP_TOKEN: &str = "test-setup-token-0123456789abcdef";
const SETUP_TOKEN_HEADER: &str = "x-dmail-setup-token";

async fn setup_test_app(token: Option<&str>) -> (Router, SqlitePool) {
    let db = connect_in_memory_database()
        .await
        .expect("in-memory database should initialize");
    let master_key =
        MasterKey::from_hex(&"22".repeat(32)).expect("test master key should be valid");
    let state = AppState::new(db.clone(), token.map(str::to_owned), master_key, true);
    (app(state, None), db)
}

async fn request_json(
    router: Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(SETUP_TOKEN_HEADER, token);
    }

    let request = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            builder
                .body(Body::from(value.to_string()))
                .expect("request should build")
        }
        None => builder.body(Body::empty()).expect("request should build"),
    };

    let response = router
        .oneshot(request)
        .await
        .expect("router should respond");

    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body should be readable")
        .to_bytes();
    let json = serde_json::from_slice(&bytes).expect("response body should be JSON");

    (status, json)
}

#[tokio::test]
async fn setup_status_reports_requirement_and_token_availability() {
    let (router, _) = setup_test_app(Some(SETUP_TOKEN)).await;
    let (status, json) =
        request_json(router, Method::GET, "/api/v1/setup/status", None, None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["setup_required"], true);
    assert_eq!(json["setup_available"], true);

    let (router, _) = setup_test_app(None).await;
    let (status, json) =
        request_json(router, Method::GET, "/api/v1/setup/status", None, None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["setup_required"], true);
    assert_eq!(json["setup_available"], false);
}

#[tokio::test]
async fn setup_rejects_missing_or_invalid_token() {
    let (router, db) = setup_test_app(Some(SETUP_TOKEN)).await;
    let body = json!({
        "name": "Danar Mubarak",
        "email": "admin@example.com",
        "password": "correct horse battery staple"
    });

    let (status, json) = request_json(
        router.clone(),
        Method::POST,
        "/api/v1/setup",
        None,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(json["code"], "invalid_setup_token");

    let (status, json) = request_json(
        router,
        Method::POST,
        "/api/v1/setup",
        Some("wrong-token-but-long-enough"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(json["code"], "invalid_setup_token");

    let setup_completed_at: Option<String> =
        sqlx::query_scalar("SELECT setup_completed_at FROM instance_state WHERE id = 1")
            .fetch_one(&db)
            .await
            .expect("instance state should exist");
    assert!(setup_completed_at.is_none());

    let admin_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&db)
        .await
        .expect("admin count should be readable");
    assert_eq!(admin_count, 0);
}

#[tokio::test]
async fn setup_is_unavailable_without_configured_token() {
    let (router, _) = setup_test_app(None).await;
    let (status, json) = request_json(
        router,
        Method::POST,
        "/api/v1/setup",
        Some(SETUP_TOKEN),
        Some(json!({
            "name": "Danar Mubarak",
            "email": "admin@example.com",
            "password": "correct horse battery staple"
        })),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json["code"], "setup_unavailable");
}

#[tokio::test]
async fn setup_creates_superadmin_and_closes_setup() {
    let (router, db) = setup_test_app(Some(SETUP_TOKEN)).await;
    let (status, json) = request_json(
        router.clone(),
        Method::POST,
        "/api/v1/setup",
        Some(SETUP_TOKEN),
        Some(json!({
            "name": "  Danar Mubarak  ",
            "email": "Admin@Example.COM",
            "password": "correct horse battery staple"
        })),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(json["admin"]["email"], "admin@example.com");
    assert_eq!(json["admin"]["name"], "Danar Mubarak");
    assert_eq!(json["admin"]["role"], "superadmin");
    let admin_id = json["admin"]["id"]
        .as_i64()
        .expect("admin id should be a number");
    assert!(admin_id > 0);

    let (email, password_hash, role): (String, String, String) =
        sqlx::query_as("SELECT email, password_hash, role FROM admins WHERE id = ?")
            .bind(admin_id)
            .fetch_one(&db)
            .await
            .expect("created admin should exist");
    assert_eq!(email, "admin@example.com");
    assert_eq!(role, "superadmin");
    assert!(password_hash.starts_with("$argon2id$"));
    assert_ne!(password_hash, "correct horse battery staple");

    let audit_action: String =
        sqlx::query_scalar("SELECT action FROM audit_logs WHERE target_id = ?")
            .bind(admin_id.to_string())
            .fetch_one(&db)
            .await
            .expect("setup audit entry should exist");
    assert_eq!(audit_action, "setup.completed");

    let (status, json) = request_json(
        router.clone(),
        Method::GET,
        "/api/v1/setup/status",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["setup_required"], false);
    assert_eq!(json["setup_available"], false);

    let (status, json) = request_json(
        router,
        Method::POST,
        "/api/v1/setup",
        Some(SETUP_TOKEN),
        Some(json!({
            "name": "Another Admin",
            "email": "second@example.com",
            "password": "another correct horse battery"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json["code"], "setup_already_completed");

    let admin_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&db)
        .await
        .expect("admin count should be readable");
    assert_eq!(admin_count, 1);
}

#[tokio::test]
async fn setup_validates_input_without_completing_setup() {
    let (router, db) = setup_test_app(Some(SETUP_TOKEN)).await;
    let invalid_payloads = [
        (
            json!({"name": "Danar", "email": "not-an-email", "password": "correct horse battery staple"}),
            "invalid email",
        ),
        (
            json!({"name": "Danar", "email": "admin@example.com", "password": "short"}),
            "short password",
        ),
        (
            json!({"name": "   ", "email": "admin@example.com", "password": "correct horse battery staple"}),
            "blank name",
        ),
        (
            json!({"name": "Danar", "email": "admin@example.com", "password": "admin@example.com"}),
            "password equal to email",
        ),
    ];

    for (payload, label) in invalid_payloads {
        let (status, json) = request_json(
            router.clone(),
            Method::POST,
            "/api/v1/setup",
            Some(SETUP_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        assert_eq!(json["code"], "validation_error", "{label}");
    }

    let (status, json) = request_json(
        router,
        Method::POST,
        "/api/v1/setup",
        Some(SETUP_TOKEN),
        Some(json!("not an object")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["code"], "validation_error");

    let setup_completed_at: Option<String> =
        sqlx::query_scalar("SELECT setup_completed_at FROM instance_state WHERE id = 1")
            .fetch_one(&db)
            .await
            .expect("instance state should exist");
    assert!(setup_completed_at.is_none());

    let admin_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admins")
        .fetch_one(&db)
        .await
        .expect("admin count should be readable");
    assert_eq!(admin_count, 0);
}
