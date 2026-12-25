use std::{
    fs,
    path::{Path, PathBuf},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use dmail_server::{SERVICE_NAME, VERSION, app, app_with_web_dir};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn get_json(path: &str) -> (StatusCode, serde_json::Value) {
    let response = app()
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

#[tokio::test]
async fn healthz_returns_ok() {
    let (status, json) = get_json("/healthz").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["status"], "ok");
    assert_eq!(json["service"], SERVICE_NAME);
    assert_eq!(json["version"], VERSION);
}

#[tokio::test]
async fn meta_returns_service_information() {
    let (status, json) = get_json("/api/v1/meta").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["name"], "Dmail");
    assert_eq!(json["description"], "Dmail Mail Server");
    assert_eq!(json["version"], VERSION);
}

#[tokio::test]
async fn unknown_route_returns_not_found_without_web_client() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/does-not-exist")
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("router should respond");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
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

async fn get_with_router(router: axum::Router, path: &str) -> (StatusCode, String) {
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
async fn web_client_serves_index_assets_and_spa_fallback() {
    let web = TempWebDir::new("spa");

    let (status, body) = get_with_router(app_with_web_dir(web.path()), "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Dmail Test Index"));

    let (status, body) = get_with_router(app_with_web_dir(web.path()), "/_app/app.js").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("console.log('dmail')"));

    let (status, body) = get_with_router(app_with_web_dir(web.path()), "/mail/inbox").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Dmail Test Fallback"));

    let (status, body) = get_with_router(app_with_web_dir(web.path()), "/api/unknown").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let json: serde_json::Value = serde_json::from_str(&body).expect("API 404 should be JSON");
    assert_eq!(json["code"], "not_found");
}
