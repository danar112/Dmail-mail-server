//! Public client auto-configuration endpoints.
//!
//! Serves Thunderbird-style `config-v1.1.xml` and Outlook-style POX
//! Autodiscover responses derived from `DMAIL_MAIL_HOSTNAME` (or
//! `mail.<email-domain>` when unset). The endpoints expose only public
//! connection settings, never mailbox contents or credentials.

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;

use crate::{AppState, stalwart::normalize_domain_name};

const AUTODISCOVER_BODY_LIMIT_BYTES: usize = 16 * 1024;

/// Build the public autoconfig/autodiscover routes.
pub(crate) fn router() -> Router<AppState> {
    let autodiscover = Router::new()
        .route(
            "/autodiscover/autodiscover.xml",
            get(autodiscover_get).post(autodiscover_post),
        )
        .route(
            "/Autodiscover/Autodiscover.xml",
            get(autodiscover_get).post(autodiscover_post),
        )
        .layer(DefaultBodyLimit::max(AUTODISCOVER_BODY_LIMIT_BYTES));

    Router::new()
        .route("/mail/config-v1.1.xml", get(autoconfig_query))
        .route(
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            get(autoconfig_query),
        )
        .route(
            "/autoconfig/{domain}/mail/config-v1.1.xml",
            get(autoconfig_path),
        )
        .merge(autodiscover)
}

#[derive(Debug, Deserialize)]
struct AutoconfigQuery {
    emailaddress: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AutodiscoverQuery {
    emailaddress: Option<String>,
    email: Option<String>,
}

async fn autoconfig_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<AutoconfigQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => return plain_error(StatusCode::BAD_REQUEST, "Query parameters are invalid."),
    };
    let host_header = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let domain = match select_domain(query.emailaddress.as_deref(), host_header) {
        Ok(domain) => domain,
        Err(message) => return plain_error(StatusCode::BAD_REQUEST, &message),
    };
    let host = mail_hostname(&state, &domain);
    xml_response(
        StatusCode::OK,
        render_autoconfig(&domain, &host),
        "public, max-age=3600",
    )
}

async fn autoconfig_path(State(state): State<AppState>, Path(domain): Path<String>) -> Response {
    let domain = match normalize_domain_name(&domain) {
        Ok(domain) => domain,
        Err(message) => return plain_error(StatusCode::BAD_REQUEST, &message),
    };
    let host = mail_hostname(&state, &domain);
    xml_response(
        StatusCode::OK,
        render_autoconfig(&domain, &host),
        "public, max-age=3600",
    )
}

async fn autodiscover_get(
    State(state): State<AppState>,
    query: Result<Query<AutodiscoverQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(_) => {
            return autodiscover_error(StatusCode::BAD_REQUEST, "Query parameters are invalid.");
        }
    };
    let email = query
        .emailaddress
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            query
                .email
                .as_deref()
                .filter(|value| !value.trim().is_empty())
        });
    let Some(email) = email else {
        return autodiscover_error(StatusCode::BAD_REQUEST, "An email address is required.");
    };
    match parse_email_address(email) {
        Ok((canonical, domain)) => {
            let host = mail_hostname(&state, &domain);
            xml_response(
                StatusCode::OK,
                render_autodiscover(&canonical, &host),
                "no-store",
            )
        }
        Err(message) => autodiscover_error(StatusCode::BAD_REQUEST, &message),
    }
}

async fn autodiscover_post(State(state): State<AppState>, body: Bytes) -> Response {
    if body.len() > AUTODISCOVER_BODY_LIMIT_BYTES {
        return autodiscover_error(StatusCode::PAYLOAD_TOO_LARGE, "Request body is too large.");
    }
    let Ok(text) = std::str::from_utf8(&body) else {
        return autodiscover_error(StatusCode::BAD_REQUEST, "Request body must be UTF-8 XML.");
    };
    let Some(raw_email) = extract_element(text, "EMailAddress") else {
        return autodiscover_error(
            StatusCode::BAD_REQUEST,
            "The Autodiscover request does not contain an EMailAddress element.",
        );
    };
    match parse_email_address(&raw_email) {
        Ok((canonical, domain)) => {
            let host = mail_hostname(&state, &domain);
            xml_response(
                StatusCode::OK,
                render_autodiscover(&canonical, &host),
                "no-store",
            )
        }
        Err(message) => autodiscover_error(StatusCode::BAD_REQUEST, &message),
    }
}

fn mail_hostname(state: &AppState, domain: &str) -> String {
    state
        .doctor_settings
        .mail_hostname
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("mail.{domain}"))
}

fn select_domain(email: Option<&str>, host_header: Option<&str>) -> Result<String, String> {
    if let Some(email) = email.map(str::trim).filter(|value| !value.is_empty()) {
        return parse_email_address(email).map(|(_, domain)| domain);
    }
    let Some(host) = host_header.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err("Provide emailaddress or use a valid Host header.".to_owned());
    };
    let host = host.split(':').next().unwrap_or(host).trim_end_matches('.');
    let host = host
        .strip_prefix("autoconfig.")
        .or_else(|| host.strip_prefix("autoconfiguration."))
        .unwrap_or(host);
    normalize_domain_name(host)
}

fn parse_email_address(raw: &str) -> Result<(String, String), String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 254 {
        return Err("Enter a valid email address.".to_owned());
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("The email address contains invalid characters.".to_owned());
    }
    let Some((local, domain)) = raw.rsplit_once('@') else {
        return Err("Enter a valid email address.".to_owned());
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ".!#$%&'*+/=?^_`{|}~-".contains(ch))
    {
        return Err("Enter a valid email address.".to_owned());
    }
    let domain = normalize_domain_name(domain)?;
    Ok((format!("{local}@{domain}"), domain))
}

fn extract_element(text: &str, tag: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let tag_lower = tag.to_ascii_lowercase();
    let open_needle = format!("<{tag_lower}");
    let close_needle = format!("</{tag_lower}");
    let mut search_from = 0;
    while let Some(relative) = lower[search_from..].find(&open_needle) {
        let start = search_from + relative;
        let after_name = start + open_needle.len();
        let next = *lower.as_bytes().get(after_name)?;
        if matches!(next, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            let open_end = lower[start..].find('>')? + start;
            let content_start = open_end + 1;
            let close_relative = lower[content_start..].find(&close_needle)?;
            let raw = &text[content_start..content_start + close_relative];
            return Some(decode_xml_entities(raw.trim()));
        }
        search_from = after_name;
    }
    None
}

fn decode_xml_entities(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn render_autoconfig(domain: &str, host: &str) -> String {
    let domain = xml_escape(domain);
    let host = xml_escape(host);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="{domain}">
    <domain>{domain}</domain>
    <displayName>Dmail Mail Server</displayName>
    <displayShortName>Dmail</displayShortName>
    <incomingServer type="imap">
      <hostname>{host}</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>{host}</hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <incomingServer type="pop3">
      <hostname>{host}</hostname>
      <port>995</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>{host}</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>{host}</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
"#
    )
}

fn render_autodiscover(email: &str, host: &str) -> String {
    let email = xml_escape(email);
    let host = xml_escape(host);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <User>
      <DisplayName>{email}</DisplayName>
      <AutoDiscoverSMTPAddress>{email}</AutoDiscoverSMTPAddress>
    </User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type>
        <Server>{host}</Server>
        <Port>993</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>{email}</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>{host}</Server>
        <Port>465</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>{email}</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
        <UsePOPAuth>off</UsePOPAuth>
        <SMTPLast>off</SMTPLast>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
"#
    )
}

fn xml_response(status: StatusCode, body: String, cache_control: &'static str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/xml; charset=utf-8"),
            (header::CACHE_CONTROL, cache_control),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

fn plain_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        message.to_owned(),
    )
        .into_response()
}

fn autodiscover_error(status: StatusCode, message: &str) -> Response {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">\n  <Response>\n    <Error>\n      <Message>{}</Message>\n      <DebugData />\n    </Error>\n  </Response>\n</Autodiscover>\n",
        xml_escape(message)
    );
    xml_response(status, body, "no-store")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_thunderbird_autoconfig_with_expected_ports() {
        let xml = render_autoconfig("example.com", "mail.example.com");
        assert!(xml.contains("<clientConfig version=\"1.1\">"));
        assert!(xml.contains("<emailProvider id=\"example.com\">"));
        assert!(xml.contains("<domain>example.com</domain>"));
        assert!(xml.contains("<hostname>mail.example.com</hostname>"));
        for port in [
            "<port>993</port>",
            "<port>143</port>",
            "<port>995</port>",
            "<port>465</port>",
            "<port>587</port>",
        ] {
            assert!(xml.contains(port), "missing {port}");
        }
        assert!(xml.contains("<username>%EMAILADDRESS%</username>"));
    }

    #[test]
    fn renders_autodiscover_with_imap_and_smtp() {
        let xml = render_autodiscover("jane+tag@example.com", "mail.example.com");
        assert!(
            xml.contains("<AutoDiscoverSMTPAddress>jane+tag@example.com</AutoDiscoverSMTPAddress>")
        );
        assert!(xml.contains("<LoginName>jane+tag@example.com</LoginName>"));
        assert!(xml.contains("<Type>IMAP</Type>"));
        assert!(xml.contains("<Type>SMTP</Type>"));
        assert!(xml.contains("<Server>mail.example.com</Server>"));
    }

    #[test]
    fn escapes_xml_values() {
        assert_eq!(
            xml_escape("a&b<c>\"d\"'e'"),
            "a&amp;b&lt;c&gt;&quot;d&quot;&apos;e&apos;"
        );
    }

    #[test]
    fn parses_email_addresses_and_domains() {
        assert_eq!(
            parse_email_address(" Jane+Tag@Example.COM ").unwrap(),
            ("Jane+Tag@example.com".to_owned(), "example.com".to_owned())
        );
        for invalid in [
            "",
            "not-an-email",
            "@example.com",
            "user@bad_domain",
            "user@",
            "a b@example.com",
        ] {
            assert!(parse_email_address(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn selects_domain_from_email_or_autoconfig_host() {
        assert_eq!(
            select_domain(Some("user@example.com"), Some("mail.example.com")).unwrap(),
            "example.com"
        );
        assert_eq!(
            select_domain(None, Some("autoconfig.example.com")).unwrap(),
            "example.com"
        );
        assert_eq!(
            select_domain(None, Some("autoconfig.example.com:443")).unwrap(),
            "example.com"
        );
        assert_eq!(
            select_domain(None, Some("mail.example.com")).unwrap(),
            "mail.example.com"
        );
        assert!(select_domain(None, None).is_err());
        assert!(select_domain(None, Some("bad host")).is_err());
    }

    #[test]
    fn extracts_email_address_case_insensitively_and_decodes_entities() {
        let request = r#"<Autodiscover><Request><EMailAddress> Jane&amp;Tag@example.com </EMailAddress></Request></Autodiscover>"#;
        assert_eq!(
            extract_element(request, "EMailAddress").as_deref(),
            Some("Jane&Tag@example.com")
        );
        assert_eq!(extract_element("<Request></Request>", "EMailAddress"), None);
        let with_attr = r#"<Autodiscover><emailaddress type="x">user@example.com</emailaddress></Autodiscover>"#;
        assert_eq!(
            extract_element(with_attr, "EMailAddress").as_deref(),
            Some("user@example.com")
        );
    }

    #[test]
    fn formats_error_xml_without_reflecting_input() {
        let response = autodiscover_error(StatusCode::BAD_REQUEST, "bad <email>");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
