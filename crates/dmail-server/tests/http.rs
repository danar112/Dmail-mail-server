use std::{
    fs,
    path::{Path, PathBuf},
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use dmail_server::{AppState, MasterKey, SERVICE_NAME, VERSION, app, connect_in_memory_database};
use http_body_util::BodyExt;
use tower::ServiceExt;

fn test_master_key() -> MasterKey {
    MasterKey::from_hex(&"11".repeat(32)).expect("test master key should be valid")
}

async fn test_app(web_dir: Option<PathBuf>) -> Router {
    let db = connect_in_memory_database()
        .await
        .expect("in-memory database should initialize");
    app(AppState::new(db, None, test_master_key(), true), web_dir)
}

async fn get_json(router: Router, path: &str) -> (StatusCode, serde_json::Value) {
    let response = router
        .oneshot(
            Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("router should respond");

    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body should be readable")
        .to_bytes();
    let json = serde_json::from_slice(&body).expect("response body should be JSON");

    (status, json)
}

async fn get_text(router: Router, path: &str) -> (StatusCode, String) {
    let response = router
        .oneshot(
            Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("router should respond");

    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body should be readable")
        .to_bytes();

    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn healthz_returns_ok() {
    let (status, json) = get_json(test_app(None).await, "/healthz").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "ok");
    assert_eq!(json["service"], SERVICE_NAME);
    assert_eq!(json["version"], VERSION);
}

#[tokio::test]
async fn meta_returns_service_information() {
    let (status, json) = get_json(test_app(None).await, "/api/v1/meta").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["name"], "Dmail");
    assert_eq!(json["description"], "Dmail Mail Server");
    assert_eq!(json["version"], VERSION);
}

#[tokio::test]
async fn unknown_api_route_returns_json_not_found() {
    let (status, json) = get_json(test_app(None).await, "/api/v1/does-not-exist").await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(json["code"], "not_found");
}

#[tokio::test]
async fn unknown_route_returns_not_found_without_web_client() {
    let (status, _) = get_text(test_app(None).await, "/does-not-exist").await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

struct TempWebDir {
    path: PathBuf,
}

impl TempWebDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("dmail-web-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("_app")).expect("temp web dir should be created");
        fs::write(
            path.join("index.html"),
            "<!doctype html><title>Dmail Test Index</title>",
        )
        .expect("index.html should be written");
        fs::write(
            path.join("200.html"),
            "<!doctype html><title>Dmail Test Fallback</title>",
        )
        .expect("200.html should be written");
        fs::write(path.join("_app/app.js"), "console.log('dmail');")
            .expect("asset should be written");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWebDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn web_client_serves_index_assets_and_spa_fallback() {
    let web = TempWebDir::new("spa");
    let router = test_app(Some(web.path().to_path_buf())).await;

    let (status, body) = get_text(router.clone(), "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Dmail Test Index"));

    let (status, body) = get_text(router.clone(), "/_app/app.js").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("console.log('dmail')"));

    let (status, body) = get_text(router.clone(), "/mail/inbox").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Dmail Test Fallback"));

    let (status, body) = get_json(router, "/api/unknown").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "not_found");
}
