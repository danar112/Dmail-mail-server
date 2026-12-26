//! Safe outbound relay connectivity test.
//!
//! Performs a real SMTP conversation with the configured relay, verifies TLS
//! certificates, and optionally authenticates with AUTH PLAIN or AUTH LOGIN.
//! Error messages never include the relay password or base64 auth payloads.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};

const RELAY_TEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// TLS mode for the outbound relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayTls {
    Starttls,
    Implicit,
}

impl RelayTls {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starttls => "starttls",
            Self::Implicit => "implicit",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "starttls" => Some(Self::Starttls),
            "implicit" => Some(Self::Implicit),
            _ => None,
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Starttls => 587,
            Self::Implicit => 465,
        }
    }
}

/// Inputs for a relay connectivity test.
pub struct RelayTestConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub tls: RelayTls,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub ehlo_domain: &'a str,
}

/// Successful relay test details.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RelayTestOutcome {
    pub tls: bool,
    pub authenticated: bool,
    pub mechanism: Option<String>,
}

/// Actionable, secret-free relay test failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayTestError {
    message: String,
}

impl RelayTestError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for RelayTestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for RelayTestError {}

/// Connect to a configured relay and verify TLS and optional SMTP authentication.
pub async fn test_relay_connection(
    config: &RelayTestConfig<'_>,
) -> Result<RelayTestOutcome, RelayTestError> {
    timeout(RELAY_TEST_TIMEOUT, test_inner(config))
        .await
        .map_err(|_| {
            RelayTestError::new(
                "Relay connection test timed out after 20 seconds. Check the host, port, firewall, and TLS mode.",
            )
        })?
}

async fn test_inner(config: &RelayTestConfig<'_>) -> Result<RelayTestOutcome, RelayTestError> {
    let host = config.host.trim();
    if host.is_empty() {
        return Err(RelayTestError::new("Enter a relay hostname or IP address."));
    }
    let ehlo_domain = if config.ehlo_domain.trim().is_empty() {
        "localhost"
    } else {
        config.ehlo_domain.trim()
    };
    let connector = build_tls_connector()?;
    let tcp = TcpStream::connect((host, config.port))
        .await
        .map_err(|error| {
            RelayTestError::new(format!(
                "Could not connect to relay {host}:{}: {}",
                config.port,
                clean_text(&error.to_string())
            ))
        })?;
    let _ = tcp.set_nodelay(true);

    let (mut io, capabilities) = match config.tls {
        RelayTls::Implicit => {
            let tls = tls_handshake(&connector, host, tcp).await?;
            let mut io = SmtpIo::new(RelayStream::Tls(Box::new(tls)));
            let greeting = io.read_response().await?;
            ensure_code(&greeting, 220, "greeting")?;
            let capabilities = send_ehlo(&mut io, ehlo_domain).await?;
            (io, capabilities)
        }
        RelayTls::Starttls => {
            let mut io = SmtpIo::new(RelayStream::Plain(tcp));
            let greeting = io.read_response().await?;
            ensure_code(&greeting, 220, "greeting")?;
            let _initial_capabilities = send_ehlo(&mut io, ehlo_domain).await?;
            let starttls = send_command(&mut io, "STARTTLS").await?;
            if starttls.code != 220 {
                return Err(RelayTestError::new(format!(
                    "Relay did not accept STARTTLS ({}). Check the TLS mode or use implicit TLS on port 465.",
                    format_response(&starttls)
                )));
            }
            if !io.buffer_is_empty() {
                return Err(RelayTestError::new(
                    "Relay sent unexpected data after STARTTLS was accepted.",
                ));
            }
            let tcp = match io.into_stream() {
                RelayStream::Plain(tcp) => tcp,
                RelayStream::Tls(_) => {
                    return Err(RelayTestError::new("Internal relay test error."));
                }
            };
            let tls = tls_handshake(&connector, host, tcp).await?;
            let mut io = SmtpIo::new(RelayStream::Tls(Box::new(tls)));
            let capabilities = send_ehlo(&mut io, ehlo_domain).await?;
            (io, capabilities)
        }
    };

    let (authenticated, mechanism) = match (config.username, config.password) {
        (Some(username), Some(password)) if !username.is_empty() => {
            let mechanism = authenticate(&mut io, &capabilities, username, password).await?;
            (true, Some(mechanism))
        }
        _ => (false, None),
    };

    let _ = io.write_line("QUIT").await;
    Ok(RelayTestOutcome {
        tls: true,
        authenticated,
        mechanism,
    })
}

#[allow(deprecated)]
fn build_tls_connector() -> Result<TlsConnector, RelayTestError> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        return Err(RelayTestError::new(
            "No trusted CA certificates are available for TLS verification. Install ca-certificates in the Dmail container.",
        ));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| RelayTestError::new(format!("Could not initialize TLS: {error}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn tls_handshake(
    connector: &TlsConnector,
    host: &str,
    tcp: TcpStream,
) -> Result<TlsStream<TcpStream>, RelayTestError> {
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| {
        RelayTestError::new(format!(
            "Relay host `{host}` is not a valid TLS server name."
        ))
    })?;
    connector.connect(server_name, tcp).await.map_err(|error| {
        RelayTestError::new(format!(
            "TLS handshake with {host} failed: {}",
            clean_text(&error.to_string())
        ))
    })
}

async fn send_ehlo(
    io: &mut SmtpIo<RelayStream>,
    domain: &str,
) -> Result<Vec<String>, RelayTestError> {
    let response = send_command(io, &format!("EHLO {domain}")).await?;
    ensure_code(&response, 250, "EHLO")?;
    let mut capabilities = Vec::new();
    for line in &response.lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        capabilities.push(trimmed.to_owned());
    }
    let mut mechanisms = Vec::new();
    for line in &capabilities {
        let upper = line.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("AUTH ") {
            for mechanism in rest.split_whitespace() {
                if !mechanisms.iter().any(|existing| existing == mechanism) {
                    mechanisms.push(mechanism.to_owned());
                }
            }
        } else if let Some(rest) = upper.strip_prefix("AUTH=") {
            for mechanism in rest.split_whitespace() {
                if !mechanisms.iter().any(|existing| existing == mechanism) {
                    mechanisms.push(mechanism.to_owned());
                }
            }
        }
    }
    Ok(mechanisms)
}

async fn authenticate(
    io: &mut SmtpIo<RelayStream>,
    mechanisms: &[String],
    username: &str,
    password: &str,
) -> Result<String, RelayTestError> {
    let has_plain = mechanisms.iter().any(|item| item == "PLAIN");
    let has_login = mechanisms.iter().any(|item| item == "LOGIN");
    if !has_plain && !has_login {
        if mechanisms.is_empty() {
            return Err(RelayTestError::new(
                "Relay did not advertise AUTH after EHLO. Disable relay authentication or verify the TLS mode and that the relay allows AUTH.",
            ));
        }
        return Err(RelayTestError::new(format!(
            "Relay does not offer a supported AUTH mechanism (offered: {}). Dmail supports PLAIN and LOGIN.",
            mechanisms.join(", ")
        )));
    }

    if has_plain {
        let mut payload = Vec::with_capacity(username.len() + password.len() + 2);
        payload.push(0);
        payload.extend_from_slice(username.as_bytes());
        payload.push(0);
        payload.extend_from_slice(password.as_bytes());
        let encoded = STANDARD.encode(payload);
        let mut response = send_raw_command(io, &format!("AUTH PLAIN {encoded}")).await?;
        if response.code == 334 {
            response = send_raw_command(io, &encoded).await?;
        }
        if response.code != 235 {
            return Err(auth_rejected(&response));
        }
        return Ok("PLAIN".to_owned());
    }

    let response = send_command(io, "AUTH LOGIN").await?;
    if response.code != 334 {
        return Err(auth_rejected(&response));
    }
    let response = send_raw_command(io, &STANDARD.encode(username.as_bytes())).await?;
    if response.code != 334 {
        return Err(auth_rejected(&response));
    }
    let response = send_raw_command(io, &STANDARD.encode(password.as_bytes())).await?;
    if response.code != 235 {
        return Err(auth_rejected(&response));
    }
    Ok("LOGIN".to_owned())
}

fn auth_rejected(response: &SmtpResponse) -> RelayTestError {
    RelayTestError::new(format!(
        "Relay rejected authentication ({}). Check the relay username and password.",
        format_response(response)
    ))
}

async fn send_command(
    io: &mut SmtpIo<RelayStream>,
    command: &str,
) -> Result<SmtpResponse, RelayTestError> {
    io.write_line(command).await?;
    io.read_response().await
}

async fn send_raw_command(
    io: &mut SmtpIo<RelayStream>,
    command: &str,
) -> Result<SmtpResponse, RelayTestError> {
    io.write_line(command).await?;
    io.read_response().await
}

fn ensure_code(response: &SmtpResponse, expected: u16, stage: &str) -> Result<(), RelayTestError> {
    if response.code == expected {
        Ok(())
    } else {
        Err(RelayTestError::new(format!(
            "Relay rejected {stage}: {}",
            format_response(response)
        )))
    }
}

fn format_response(response: &SmtpResponse) -> String {
    if response.text.is_empty() {
        response.code.to_string()
    } else {
        format!("{} {}", response.code, response.text)
    }
}

fn clean_text(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(240)
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SmtpResponse {
    code: u16,
    text: String,
    lines: Vec<String>,
}

struct ParsedResponse {
    response: SmtpResponse,
    consumed: usize,
}

fn parse_smtp_response(buffer: &[u8]) -> Result<Option<ParsedResponse>, RelayTestError> {
    let mut position = 0;
    let mut lines = Vec::new();
    loop {
        let Some(relative_end) = buffer[position..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            return Ok(None);
        };
        let line = &buffer[position..position + relative_end];
        position += relative_end + 2;
        if line.len() < 3 {
            return Err(RelayTestError::new("Relay sent a malformed SMTP response."));
        }
        let code = std::str::from_utf8(&line[..3])
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|code| (100..=599).contains(code))
            .ok_or_else(|| {
                RelayTestError::new("Relay sent an SMTP response with an invalid status code.")
            })?;
        let text = String::from_utf8_lossy(&line[3..]).into_owned();
        let separator = text.chars().next();
        let continuation = separator == Some('-');
        let line_text = text
            .strip_prefix('-')
            .or_else(|| text.strip_prefix(' '))
            .unwrap_or(&text);
        lines.push(clean_text(line_text));
        if lines.len() > 100 || position > MAX_RESPONSE_BYTES {
            return Err(RelayTestError::new(
                "Relay sent an overly long SMTP response.",
            ));
        }
        if !continuation {
            let first_line = lines.first().cloned().unwrap_or_default();
            let joined = if lines.len() == 1 {
                first_line
            } else {
                lines
                    .iter()
                    .filter(|line| !line.is_empty())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            return Ok(Some(ParsedResponse {
                response: SmtpResponse {
                    code,
                    text: clean_text(&joined),
                    lines,
                },
                consumed: position,
            }));
        }
    }
}

struct SmtpIo<S> {
    stream: S,
    buffer: Vec<u8>,
}

impl<S> SmtpIo<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    fn buffer_is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    fn into_stream(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SmtpIo<S> {
    async fn write_line(&mut self, line: &str) -> Result<(), RelayTestError> {
        self.stream
            .write_all(line.as_bytes())
            .await
            .map_err(|error| {
                RelayTestError::new(format!(
                    "Could not send data to relay: {}",
                    clean_text(&error.to_string())
                ))
            })?;
        self.stream.write_all(b"\r\n").await.map_err(|error| {
            RelayTestError::new(format!(
                "Could not send data to relay: {}",
                clean_text(&error.to_string())
            ))
        })?;
        self.stream.flush().await.map_err(|error| {
            RelayTestError::new(format!(
                "Could not send data to relay: {}",
                clean_text(&error.to_string())
            ))
        })
    }

    async fn read_response(&mut self) -> Result<SmtpResponse, RelayTestError> {
        loop {
            if let Some(parsed) = parse_smtp_response(&self.buffer)? {
                self.buffer.drain(..parsed.consumed);
                return Ok(parsed.response);
            }
            if self.buffer.len() > MAX_RESPONSE_BYTES {
                return Err(RelayTestError::new(
                    "Relay sent an overly long SMTP response.",
                ));
            }
            let mut chunk = [0_u8; 2048];
            let read = self.stream.read(&mut chunk).await.map_err(|error| {
                RelayTestError::new(format!(
                    "Could not read from relay: {}",
                    clean_text(&error.to_string())
                ))
            })?;
            if read == 0 {
                return Err(RelayTestError::new(
                    "Relay closed the connection unexpectedly.",
                ));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

enum RelayStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_multiline_smtp_responses() {
        let parsed = parse_smtp_response(
            b"250-mail.example.com\r\n250-AUTH PLAIN LOGIN\r\n250 STARTTLS\r\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed.response.code, 250);
        assert_eq!(parsed.response.lines.len(), 3);
        assert_eq!(parsed.response.lines[1], "AUTH PLAIN LOGIN");
        assert_eq!(parsed.consumed, 58);

        assert!(parse_smtp_response(b"250-partial").unwrap().is_none());
        assert!(parse_smtp_response(b"999 bad\r\n").is_err());
        assert!(parse_smtp_response(b"x\r\n").is_err());
    }

    #[test]
    fn formats_and_cleans_server_text() {
        assert_eq!(
            format_response(&SmtpResponse {
                code: 535,
                text: "5.7.8 Authentication failed".to_owned(),
                lines: vec![],
            }),
            "535 5.7.8 Authentication failed"
        );
        assert_eq!(clean_text("bad\ncontrol\rtext"), "bad control text");
    }

    #[test]
    fn tls_default_ports_and_names_are_stable() {
        assert_eq!(RelayTls::Starttls.as_str(), "starttls");
        assert_eq!(RelayTls::Implicit.as_str(), "implicit");
        assert_eq!(RelayTls::Starttls.default_port(), 587);
        assert_eq!(RelayTls::Implicit.default_port(), 465);
        assert_eq!(RelayTls::from_db("starttls"), Some(RelayTls::Starttls));
        assert_eq!(RelayTls::from_db("none"), None);
    }
}
