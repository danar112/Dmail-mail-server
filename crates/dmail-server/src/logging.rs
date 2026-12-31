//! Structured operational logging and request correlation.
//!
//! Dmail emits either human-readable text logs (`DMAIL_LOG_FORMAT=text`) or
//! newline-delimited JSON (`DMAIL_LOG_FORMAT=json`, default). Every HTTP request
//! gets a validated or generated `X-Request-Id` that is echoed on the response
//! and attached to request spans. Request completion logs never include query
//! strings, request bodies, headers, cookies, or message content.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue, Method},
    middleware::Next,
    response::Response,
};
use tracing::Instrument;

use crate::crypto;

/// HTTP header used for request correlation in both directions.
pub const REQUEST_ID_HEADER: &str = "x-request-id";
const REQUEST_ID_HEADER_NAME: HeaderName = HeaderName::from_static(REQUEST_ID_HEADER);
const MAX_REQUEST_ID_LEN: usize = 64;
const MAX_LOGGED_PATH_CHARS: usize = 256;
const SLOW_REQUEST_THRESHOLD: Duration = Duration::from_millis(1000);

/// Output format for Dmail's tracing subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    /// Parse `DMAIL_LOG_FORMAT` (`json` default, or `text`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "json" => Ok(Self::Json),
            "text" | "plain" => Ok(Self::Text),
            other => Err(format!(
                "DMAIL_LOG_FORMAT must be `json` or `text` (got `{other}`)"
            )),
        }
    }

    /// Read the format from `DMAIL_LOG_FORMAT`; missing means JSON.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("DMAIL_LOG_FORMAT") {
            Ok(value) => Self::parse(&value),
            Err(std::env::VarError::NotPresent) => Ok(Self::Json),
            Err(error) => Err(format!("DMAIL_LOG_FORMAT is not valid UTF-8: {error}")),
        }
    }
}

/// Validate a client-supplied request ID before reflecting it into logs/headers.
pub fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REQUEST_ID_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Generate a request ID when the client did not provide a valid one.
pub fn generate_request_id() -> String {
    if let Ok(token) = crypto::generate_token() {
        return token;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    format!("req-{nanos:x}")
}

/// Request correlation ID attached to request extensions for handlers.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Axum middleware that validates/generates `X-Request-Id`, adds a request
/// span, logs completion without query/body data, and echoes the response header.
pub async fn request_context(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_request_id(value))
        .map(str::to_owned)
        .unwrap_or_else(generate_request_id);
    let method = request.method().clone();
    let path: String = request
        .uri()
        .path()
        .chars()
        .take(MAX_LOGGED_PATH_CHARS)
        .collect();
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    request
        .extensions_mut()
        .insert(RequestId(request_id.clone()));

    let span = tracing::info_span!(
        "http_request",
        request_id = %request_id,
        method = %method,
        path = %path,
        status = tracing::field::Empty,
        latency_ms = tracing::field::Empty,
    );
    let started = Instant::now();

    let mut response = next.run(request).instrument(span.clone()).await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = response.status();
    span.record("status", status.as_u16());
    span.record("latency_ms", latency_ms);

    let is_mutation = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    let is_api = path.starts_with("/api/");
    if status.is_server_error() {
        tracing::error!(
            parent: &span,
            request_id = %request_id,
            method = %method,
            path = %path,
            status = status.as_u16(),
            latency_ms,
            "request failed"
        );
    } else if status.is_client_error() {
        tracing::warn!(
            parent: &span,
            request_id = %request_id,
            method = %method,
            path = %path,
            status = status.as_u16(),
            latency_ms,
            "request rejected"
        );
    } else if (is_api && is_mutation) || started.elapsed() >= SLOW_REQUEST_THRESHOLD {
        tracing::info!(
            parent: &span,
            request_id = %request_id,
            method = %method,
            path = %path,
            status = status.as_u16(),
            latency_ms,
            "request completed"
        );
    } else {
        tracing::debug!(
            parent: &span,
            request_id = %request_id,
            method = %method,
            path = %path,
            status = status.as_u16(),
            latency_ms,
            "request completed"
        );
    }

    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(REQUEST_ID_HEADER_NAME, value);
    }
    response
}

/// Build a JSON tracing layer with flattened event fields for `.json` logs.
///
/// Kept here so the binary and the logging unit tests share one configuration.
pub fn json_format_layer<S>() -> impl tracing_subscriber::Layer<S> + Send + Sync
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_ansi(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut guard = self.0.lock().expect("buffer lock");
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuffer {
        type Writer = SharedBuffer;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn parses_log_formats() {
        assert_eq!(LogFormat::parse("").unwrap(), LogFormat::Json);
        assert_eq!(LogFormat::parse("json").unwrap(), LogFormat::Json);
        assert_eq!(LogFormat::parse(" JSON ").unwrap(), LogFormat::Json);
        assert_eq!(LogFormat::parse("text").unwrap(), LogFormat::Text);
        assert_eq!(LogFormat::parse("plain").unwrap(), LogFormat::Text);
        assert!(LogFormat::parse("xml").is_err());
    }

    #[test]
    fn validates_request_ids() {
        assert!(valid_request_id("abc-123_XYZ.9"));
        assert!(valid_request_id(&"a".repeat(MAX_REQUEST_ID_LEN)));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id(&"a".repeat(MAX_REQUEST_ID_LEN + 1)));
        assert!(!valid_request_id("has space"));
        assert!(!valid_request_id("line\nbreak"));
        assert!(!valid_request_id("slash/inside"));
        assert!(!valid_request_id("unicode-é"));
    }

    #[test]
    fn generates_valid_request_ids() {
        let first = generate_request_id();
        let second = generate_request_id();
        assert!(valid_request_id(&first), "{first}");
        assert!(valid_request_id(&second), "{second}");
        assert_ne!(first, second);
    }

    #[test]
    fn json_layer_emits_structured_fields() {
        let buffer = SharedBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_ansi(false)
            .with_writer(buffer)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                request_id = "req-123",
                latency_ms = 42_u64,
                status = 200_u16,
                "request completed"
            );
        });
        let output = String::from_utf8(writer.0.lock().expect("buffer lock").clone())
            .expect("json logs are UTF-8");
        let line = output.lines().next().expect("one JSON log line");
        let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON log");
        assert_eq!(value["level"], "INFO");
        assert_eq!(value["message"], "request completed");
        assert_eq!(value["request_id"], "req-123");
        assert_eq!(value["latency_ms"], 42);
        assert_eq!(value["status"], 200);
        assert!(value["timestamp"].is_string());
    }

    #[test]
    fn shared_json_layer_helper_compiles_with_registry() {
        // Verify the production helper is a valid layer type without installing
        // a global subscriber.
        let _layer = json_format_layer::<tracing_subscriber::Registry>();
    }
}
