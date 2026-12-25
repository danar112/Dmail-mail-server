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
        let ids = extract_ids(&query)?;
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

        if let Some(error) = payload
            .get("notCreated")
            .and_then(|value| value.get("new1"))
        {
            let kind = error
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let description = error
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned);
            return Err(StalwartError::Rejected { kind, description });
        }

        let id = payload
            .get("created")
            .and_then(|value| value.get("new1"))
            .and_then(|value| value.get("id"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                StalwartError::InvalidResponse("Domain/set returned no created id".to_owned())
            })?
            .to_owned();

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

fn extract_ids(payload: &Value) -> Result<Vec<String>, StalwartError> {
    let ids = payload
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| StalwartError::InvalidResponse("Domain/query has no ids".to_owned()))?;

    Ok(ids
        .iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect())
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
