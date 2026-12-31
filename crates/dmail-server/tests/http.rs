use std::{
    fs,
    path::{Path, PathBuf},
};

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use dmail_server::{
    AppState, MasterKey, SERVICE_NAME, VERSION, app, connect_in_memory_database,
    doctor::DoctorSettings,
};
use http_body_util::BodyExt;
use tower::ServiceExt;

fn test_master_key() -> MasterKey {
    MasterKey::from_hex(&"11".repeat(32)).expect("test master key should be valid")
}

async fn test_app(web_dir: Option<PathBuf>) -> Router {
    test_app_with_doctor(web_dir, DoctorSettings::default()).await
}

async fn test_app_with_doctor(web_dir: Option<PathBuf>, settings: DoctorSettings) -> Router {
    let db = connect_in_memory_database()
        .await
        .expect("in-memory database should initialize");
    app(
        AppState::new(db, None, test_master_key(), true).with_doctor_settings(settings),
        web_dir,
    )
}

async fn send_text(
    router: Router,
    method: Method,
    uri: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = router
        .oneshot(
            builder
                .body(Body::from(body.to_owned()))
                .expect("request should build"),
        )
        .await
        .expect("router should respond");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body should be readable")
        .to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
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
async fn autoconfig_endpoints_serve_client_configuration() {
    let settings = DoctorSettings {
        mail_hostname: Some("mail.example.com".to_owned()),
        dns_server: None,
    };
    let router = test_app_with_doctor(None, settings).await;

    let (status, headers, body) = send_text(
        router.clone(),
        Method::GET,
        "/mail/config-v1.1.xml?emailaddress=user%2Btag%40example.com",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/xml; charset=utf-8")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("public, max-age=3600")
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert!(body.contains("<clientConfig version=\"1.1\">"));
    assert!(body.contains("<domain>example.com</domain>"));
    assert!(body.contains("<hostname>mail.example.com</hostname>"));
    for port in [
        "<port>993</port>",
        "<port>143</port>",
        "<port>995</port>",
        "<port>465</port>",
        "<port>587</port>",
    ] {
        assert!(body.contains(port), "missing {port}");
    }
    assert!(body.contains("<username>%EMAILADDRESS%</username>"));

    let (status, _, body) = send_text(
        router.clone(),
        Method::GET,
        "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=user@other.test",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<domain>other.test</domain>"));
    assert!(body.contains("<hostname>mail.example.com</hostname>"));

    let (status, _, body) = send_text(
        router.clone(),
        Method::GET,
        "/autoconfig/example.test/mail/config-v1.1.xml",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<domain>example.test</domain>"));

    let (status, _, body) = send_text(
        router.clone(),
        Method::GET,
        "/mail/config-v1.1.xml",
        "",
        &[("host", "autoconfig.example.test")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<domain>example.test</domain>"));

    let (status, _, body) = send_text(
        router.clone(),
        Method::GET,
        "/mail/config-v1.1.xml?emailaddress=not-an-email",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("valid email address"));

    let (status, _, _) = send_text(
        router.clone(),
        Method::GET,
        "/mail/config-v1.1.xml",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _, _) = send_text(
        router,
        Method::GET,
        "/autoconfig/bad_domain/mail/config-v1.1.xml",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn autodiscover_serves_outlook_pox_xml() {
    let settings = DoctorSettings {
        mail_hostname: Some("mail.example.com".to_owned()),
        dns_server: None,
    };
    let router = test_app_with_doctor(None, settings).await;
    let request = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress>jane+tag@example.com</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>"#;

    let (status, headers, body) = send_text(
        router.clone(),
        Method::POST,
        "/autodiscover/autodiscover.xml",
        request,
        &[("content-type", "text/xml")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/xml; charset=utf-8")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert!(
        body.contains("<AutoDiscoverSMTPAddress>jane+tag@example.com</AutoDiscoverSMTPAddress>")
    );
    assert!(body.contains("<LoginName>jane+tag@example.com</LoginName>"));
    assert!(body.contains("<Type>IMAP</Type>"));
    assert!(body.contains("<Type>SMTP</Type>"));
    assert!(body.contains("<Server>mail.example.com</Server>"));
    assert!(body.contains("<Port>993</Port>"));
    assert!(body.contains("<Port>465</Port>"));

    let (status, _, body) = send_text(
        router.clone(),
        Method::POST,
        "/Autodiscover/Autodiscover.xml",
        "<Autodiscover><Request><EMailAddress> user@example.com </EMailAddress></Request></Autodiscover>",
        &[("content-type", "text/xml")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<LoginName>user@example.com</LoginName>"));

    let (status, _, body) = send_text(
        router.clone(),
        Method::GET,
        "/autodiscover/autodiscover.xml?email=user@example.com",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<LoginName>user@example.com</LoginName>"));

    let (status, headers, body) = send_text(
        router.clone(),
        Method::POST,
        "/autodiscover/autodiscover.xml",
        "<Autodiscover><Request></Request></Autodiscover>",
        &[("content-type", "text/xml")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/xml; charset=utf-8")
    );
    assert!(body.contains("<Error>"));
    assert!(body.contains("EMailAddress"));

    let (status, _, _) = send_text(
        router.clone(),
        Method::GET,
        "/autodiscover/autodiscover.xml",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let oversized = format!(
        "<Autodiscover><Request><EMailAddress>user@example.com</EMailAddress>{}</Request></Autodiscover>",
        "x".repeat(17 * 1024)
    );
    let (status, _, _) = send_text(
        router,
        Method::POST,
        "/autodiscover/autodiscover.xml",
        &oversized,
        &[("content-type", "text/xml")],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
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

#[tokio::test]
async fn request_ids_are_generated_validated_and_echoed() {
    let router = test_app(None).await;

    let (status, headers, _) = send_text(
        router.clone(),
        Method::GET,
        "/healthz?token=should-not-be-logged",
        "",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let generated = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("generated request id header")
        .to_owned();
    assert!(dmail_server::logging::valid_request_id(&generated));
    assert!(generated.len() <= 64);

    let (status, headers, _) = send_text(
        router.clone(),
        Method::GET,
        "/healthz",
        "",
        &[("x-request-id", "client-request_123.abc")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("client-request_123.abc")
    );

    let (status, headers, _) = send_text(
        router.clone(),
        Method::GET,
        "/healthz",
        "",
        &[("x-request-id", "invalid id with spaces")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let replaced = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("invalid request id should be replaced");
    assert_ne!(replaced, "invalid id with spaces");
    assert!(dmail_server::logging::valid_request_id(replaced));

    let oversized = "a".repeat(65);
    let (status, headers, _) = send_text(
        router.clone(),
        Method::GET,
        "/healthz",
        "",
        &[("x-request-id", &oversized)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let replaced = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("oversized request id should be replaced");
    assert_ne!(replaced, oversized);
    assert!(dmail_server::logging::valid_request_id(replaced));

    let (status, headers, _) = send_text(
        router,
        Method::GET,
        "/api/v1/unknown",
        "",
        &[("x-request-id", "api-request-42")],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("api-request-42")
    );
}
#[tokio::test]
async fn security_headers_are_present_on_api_and_static_responses() {
    let web = TempWebDir::new("security headers");
    let router = test_app(Some(web.path().to_path_buf())).await;
    for path in ["/healthz", "/api/v1/meta", "/api/v1/does-not-exist", "/"] {
        let (status, headers, _) = send_text(router.clone(), Method::GET, path, "", &[]).await;
        assert!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "unexpected status {status} for {path}"
        );
        for (name, expected) in [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            (
                "permissions-policy",
                "camera=(), microphone=(), geolocation=()",
            ),
            (
                "strict-transport-security",
                "max-age=31536000; includeSubDomains",
            ),
            ("content-security-policy", "frame-ancestors 'none'"),
        ] {
            assert_eq!(
                headers.get(name).and_then(|value| value.to_str().ok()),
                Some(expected),
                "missing or wrong {name} on {path}"
            );
        }
    }
}
