use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use dmail_server::{SERVICE_NAME, VERSION, app};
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
async fn unknown_route_returns_not_found() {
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
