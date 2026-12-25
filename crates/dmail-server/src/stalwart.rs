//! Minimal Stalwart JMAP management client.
//!
//! Dmail talks to Stalwart only through its official JMAP management API at
//! `/jmap/`. Mailboxes, messages, calendars, and contacts are never read from or
//! written to Stalwart's database directly.

use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};

const JMAP_CORE: &str = "urn:ietf:params:jmap:core";
const STALWART_JMAP: &str = "urn:stalwart:jmap";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StalwartError {
    InvalidConfiguration(String),
    Transport(String),
    Unauthorized,
    Http(u16),
    InvalidResponse(String),
    Rejected {
        kind: String,
        description: Option<String>,
    },
}

impl std::fmt::Display for StalwartError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(formatter, "invalid Stalwart configuration: {message}")
            }
            Self::Transport(message) => write!(formatter, "Stalwart request failed: {message}"),
            Self::Unauthorized => {
                formatter.write_str("Stalwart rejected the management credentials")
            }
            Self::Http(status) => write!(formatter, "Stalwart returned HTTP {status}"),
            Self::InvalidResponse(message) => {
                write!(formatter, "invalid Stalwart response: {message}")
            }
            Self::Rejected { kind, description } => match description {
                Some(description) => {
                    write!(
                        formatter,
                        "Stalwart rejected the request ({kind}): {description}"
                    )
                }
                None => write!(formatter, "Stalwart rejected the request ({kind})"),
            },
        }
    }
}

impl std::error::Error for StalwartError {}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Domain {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub description: Option<String>,
    pub aliases: Vec<String>,
    pub catch_all: Option<String>,
    pub created_at: Option<String>,
    pub dns_zone_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mailbox {
    pub id: String,
    pub name: String,
    pub email: String,
    pub domain_id: String,
    pub description: Option<String>,
    pub used_disk_quota: u64,
    pub max_disk_quota: Option<u64>,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct NewMailbox<'a> {
    pub name: &'a str,
    pub domain_id: &'a str,
    pub password: &'a str,
    pub description: Option<&'a str>,
    pub quota_bytes: u64,
}

#[derive(Clone)]
pub struct StalwartClient {
    base_url: String,
    token: String,
    http: Client,
}

impl std::fmt::Debug for StalwartClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StalwartClient")
            .field("base_url", &self.base_url)
            .field("token", &"[redacted]")
            .finish()
    }
}

impl StalwartClient {
    pub fn new(base_url: &str, token: &str) -> Result<Self, StalwartError> {
        let base_url = base_url.trim().trim_end_matches('/').to_owned();
        let parsed = reqwest::Url::parse(&base_url).map_err(|_| {
            StalwartError::InvalidConfiguration("DMAIL_STALWART_URL is not a valid URL".to_owned())
        })?;

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(StalwartError::InvalidConfiguration(
                "DMAIL_STALWART_URL must use http or https".to_owned(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(StalwartError::InvalidConfiguration(
                "DMAIL_STALWART_URL must not contain credentials".to_owned(),
            ));
        }
        if token.trim().is_empty() {
            return Err(StalwartError::InvalidConfiguration(
                "DMAIL_STALWART_TOKEN must not be empty".to_owned(),
            ));
        }

        let http = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| StalwartError::Transport(error.to_string()))?;

        Ok(Self {
            base_url,
            token: token.trim().to_owned(),
            http,
        })
    }

    /// List all domains known to Stalwart.
    pub async fn list_domains(&self) -> Result<Vec<Domain>, StalwartError> {
        let query = self.call("x:Domain/query", json!({})).await?;
        let ids = extract_ids(&query, "Domain/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let get = self.call("x:Domain/get", json!({ "ids": ids })).await?;
        let list = get
            .get("list")
            .and_then(Value::as_array)
            .ok_or_else(|| StalwartError::InvalidResponse("Domain/get has no list".to_owned()))?;

        list.iter().map(parse_domain).collect()
    }

    /// Create a domain in Stalwart and return the stored object.
    pub async fn create_domain(&self, name: &str) -> Result<Domain, StalwartError> {
        let payload = self
            .call(
                "x:Domain/set",
                json!({
                    "create": {
                        "new1": {
                            "name": name,
                            "aliases": {},
                            "certificateManagement": { "@type": "Manual" },
                            "dnsManagement": { "@type": "Manual" },
                            "subAddressing": { "@type": "Enabled" }
                        }
                    }
                }),
            )
            .await?;

        if let Some(error) = set_error(&payload, "new1") {
            return Err(error);
        }

        let id = created_id(&payload, "new1", "Domain/set")?;
        let get = self.call("x:Domain/get", json!({ "ids": [id] })).await?;
        let domain = get
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .ok_or_else(|| {
                StalwartError::InvalidResponse(
                    "Domain/get returned no object after creation".to_owned(),
                )
            })?;

        parse_domain(domain)
    }

    /// List all user mailboxes. Administrator and group accounts are excluded.
    pub async fn list_mailboxes(&self) -> Result<Vec<Mailbox>, StalwartError> {
        let query = self.call("x:Account/query", json!({})).await?;
        let ids = extract_ids(&query, "Account/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let get = self.call("x:Account/get", json!({ "ids": ids })).await?;
        let list = get
            .get("list")
            .and_then(Value::as_array)
            .ok_or_else(|| StalwartError::InvalidResponse("Account/get has no list".to_owned()))?;

        Ok(list.iter().filter_map(parse_mailbox).collect())
    }

    /// Create a user mailbox in Stalwart and return the stored object.
    pub async fn create_mailbox(&self, mailbox: NewMailbox<'_>) -> Result<Mailbox, StalwartError> {
        let mut user = json!({
            "@type": "User",
            "name": mailbox.name,
            "domainId": mailbox.domain_id,
            "credentials": {
                "0": { "@type": "Password", "secret": mailbox.password }
            },
            "roles": { "@type": "User" },
            "permissions": { "@type": "Inherit" },
            "quotas": { "maxDiskQuota": mailbox.quota_bytes },
            "encryptionAtRest": { "@type": "Disabled" }
        });
        if let Some(description) = mailbox.description {
            user["description"] = json!(description);
        }

        let payload = self
            .call(
                "x:Account/set",
                json!({
                    "create": { "u1": user }
                }),
            )
            .await?;

        if let Some(error) = set_error(&payload, "u1") {
            return Err(error);
        }

        let id = created_id(&payload, "u1", "Account/set")?;
        let get = self.call("x:Account/get", json!({ "ids": [id] })).await?;
        let user = get
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .ok_or_else(|| {
                StalwartError::InvalidResponse(
                    "Account/get returned no object after creation".to_owned(),
                )
            })?;

        parse_mailbox(user).ok_or_else(|| {
            StalwartError::InvalidResponse("created account is not a user mailbox".to_owned())
        })
    }

    async fn call(&self, method: &str, arguments: Value) -> Result<Value, StalwartError> {
        let url = format!("{}/jmap/", self.base_url);
        let request_body = json!({
            "using": [JMAP_CORE, STALWART_JMAP],
            "methodCalls": [[method, arguments, "c0"]]
        });

        let response = self
            .http
            .post(url)
            .bearer_auth(&self.token)
            .json(&request_body)
            .send()
            .await
            .map_err(|error| StalwartError::Transport(error.to_string()))?;

        let status = response.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(StalwartError::Unauthorized);
        }
        if !status.is_success() {
            return Err(StalwartError::Http(status.as_u16()));
        }

        let value: Value = response
            .json()
            .await
            .map_err(|_| StalwartError::InvalidResponse("response body is not JSON".to_owned()))?;
        let method_response = value
            .get("methodResponses")
            .and_then(Value::as_array)
            .and_then(|responses| responses.first())
            .and_then(Value::as_array)
            .ok_or_else(|| {
                StalwartError::InvalidResponse("missing methodResponses entry".to_owned())
            })?;

        let response_method = method_response
            .first()
            .and_then(Value::as_str)
            .unwrap_or_default();
        let payload = method_response.get(1).cloned().unwrap_or(Value::Null);

        if response_method == "error" {
            let kind = payload
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("error")
                .to_owned();
            let description = payload
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned);
            return Err(StalwartError::Rejected { kind, description });
        }
        if response_method != method {
            return Err(StalwartError::InvalidResponse(format!(
                "expected `{method}`, received `{response_method}`"
            )));
        }

        Ok(payload)
    }
}

/// Normalize and validate a public domain name for Stalwart.
pub fn normalize_domain_name(raw: &str) -> Result<String, String> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return Err("Enter a domain name.".to_owned());
    }
    if name.len() > 253 {
        return Err("Domain name must be at most 253 characters.".to_owned());
    }
    if !name.contains('.') {
        return Err(
            "Domain name must contain at least one dot, for example example.com.".to_owned(),
        );
    }

    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("Each domain label must be between 1 and 63 characters.".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("Domain labels cannot start or end with a hyphen.".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(
                "Domain names may only contain letters, digits, hyphens, and dots (ASCII)."
                    .to_owned(),
            );
        }
    }

    Ok(name)
}

/// Normalize and validate a mailbox local part.
pub fn normalize_mailbox_name(raw: &str) -> Result<String, String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Err("Enter a mailbox name.".to_owned());
    }
    if name.len() > 64 {
        return Err("Mailbox name must be at most 64 characters.".to_owned());
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err("Mailbox name cannot start or end with a dot or contain two dots.".to_owned());
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    }) {
        return Err(
            "Mailbox names may only contain letters, digits, dots, underscores, and hyphens."
                .to_owned(),
        );
    }
    Ok(name)
}

fn extract_ids(payload: &Value, method: &str) -> Result<Vec<String>, StalwartError> {
    let ids = payload
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| StalwartError::InvalidResponse(format!("{method} has no ids")))?;

    Ok(ids
        .iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect())
}

fn created_id(payload: &Value, key: &str, method: &str) -> Result<String, StalwartError> {
    payload
        .get("created")
        .and_then(|value| value.get(key))
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| StalwartError::InvalidResponse(format!("{method} returned no created id")))
}

fn set_error(payload: &Value, key: &str) -> Option<StalwartError> {
    let error = payload.get("notCreated")?.get(key)?;
    let kind = error
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let description = error
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(StalwartError::Rejected { kind, description })
}

fn parse_mailbox(value: &Value) -> Option<Mailbox> {
    if value.get("@type").and_then(Value::as_str) != Some("User") {
        return None;
    }
    if value
        .get("roles")
        .and_then(|roles| roles.get("@type"))
        .and_then(Value::as_str)
        != Some("User")
    {
        return None;
    }

    let id = value.get("id")?.as_str()?.to_owned();
    let name = value.get("name")?.as_str()?.to_owned();
    let domain_id = value.get("domainId")?.as_str()?.to_owned();
    let email = value
        .get("emailAddress")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{name}@?"));

    Some(Mailbox {
        id,
        name,
        email,
        domain_id,
        description: value
            .get("description")
            .and_then(Value::as_str)
            .filter(|description| !description.is_empty())
            .map(str::to_owned),
        used_disk_quota: value
            .get("usedDiskQuota")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        max_disk_quota: value
            .get("quotas")
            .and_then(|quotas| quotas.get("maxDiskQuota"))
            .and_then(Value::as_u64),
        created_at: value
            .get("createdAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn parse_domain(value: &Value) -> Result<Domain, StalwartError> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("domain has no id".to_owned()))?
        .to_owned();
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("domain has no name".to_owned()))?
        .to_owned();

    let aliases = value
        .get("aliases")
        .and_then(Value::as_object)
        .map(|aliases| aliases.keys().cloned().collect())
        .unwrap_or_default();

    Ok(Domain {
        id,
        name,
        enabled: value.get("enable").and_then(Value::as_bool).unwrap_or(true),
        description: value
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned),
        aliases,
        catch_all: value
            .get("catchAllAddress")
            .and_then(Value::as_str)
            .map(str::to_owned),
        created_at: value
            .get("createdAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        dns_zone_file: value
            .get("dnsZoneFile")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_domain_names() {
        assert_eq!(
            normalize_domain_name(" Example.COM. ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_domain_name("mail.sub.example.co.id").unwrap(),
            "mail.sub.example.co.id"
        );
    }

    #[test]
    fn normalizes_valid_mailbox_names() {
        assert_eq!(
            normalize_mailbox_name(" Alice.Smith ").unwrap(),
            "alice.smith"
        );
        assert_eq!(normalize_mailbox_name("support_1").unwrap(), "support_1");
    }

    #[test]
    fn rejects_invalid_mailbox_names() {
        for input in [
            "",
            ".alice",
            "alice.",
            "a..b",
            "alice smith",
            "alice@example.com",
            "ali/ce",
        ] {
            assert!(
                normalize_mailbox_name(input).is_err(),
                "{input:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_domain_names() {
        for input in [
            "",
            "localhost",
            "example",
            "-example.com",
            "example-.com",
            "exa mple.com",
            "example..com",
            "exämple.com",
        ] {
            assert!(
                normalize_domain_name(input).is_err(),
                "{input:?} should be rejected"
            );
        }
    }
}
