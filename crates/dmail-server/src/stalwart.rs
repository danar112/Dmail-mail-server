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
pub struct MailboxAlias {
    pub key: String,
    pub name: String,
    pub domain_id: String,
    pub description: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mailbox {
    pub id: String,
    pub name: String,
    pub email: String,
    pub domain_id: String,
    pub description: Option<String>,
    pub active: bool,
    pub used_disk_quota: u64,
    pub max_disk_quota: Option<u64>,
    pub aliases: Vec<MailboxAlias>,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MailingList {
    pub id: String,
    pub name: String,
    pub email: String,
    pub domain_id: String,
    pub description: Option<String>,
    pub recipients: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct NewMailingList<'a> {
    pub name: &'a str,
    pub domain_id: &'a str,
    pub description: Option<&'a str>,
    pub recipients: &'a [String],
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MailingListChanges<'a> {
    pub description: Option<Option<&'a str>>,
    pub recipients: Option<&'a [String]>,
}

#[derive(Debug, Clone, Copy)]
pub struct NewMailbox<'a> {
    pub name: &'a str,
    pub domain_id: &'a str,
    pub password: &'a str,
    pub description: Option<&'a str>,
    pub quota_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MailboxChanges<'a> {
    pub password: Option<&'a str>,
    pub quota_bytes: Option<u64>,
    pub active: Option<bool>,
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

    /// Read the date reported by Stalwart's HTTP server for a clock sanity check.
    pub async fn server_time(&self) -> Result<std::time::SystemTime, StalwartError> {
        let response = self
            .http
            .get(&self.base_url)
            .send()
            .await
            .map_err(|error| StalwartError::Transport(error.to_string()))?;
        let date = response
            .headers()
            .get(reqwest::header::DATE)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                StalwartError::InvalidResponse("response has no Date header".to_owned())
            })?;
        parse_http_date(date).ok_or_else(|| {
            StalwartError::InvalidResponse("response Date header could not be parsed".to_owned())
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

    /// Update a mailbox's password, quota, or active state.
    pub async fn update_mailbox(
        &self,
        id: &str,
        changes: MailboxChanges<'_>,
    ) -> Result<Mailbox, StalwartError> {
        let current = self.get_account(id).await?.ok_or_else(mailbox_not_found)?;
        if parse_mailbox(&current).is_none() {
            return Err(mailbox_not_found());
        }

        let mut patch = serde_json::Map::new();

        if let Some(password) = changes.password {
            let credential_key = current
                .get("credentials")
                .and_then(Value::as_object)
                .and_then(|credentials| {
                    credentials
                        .iter()
                        .find(|(_, credential)| {
                            credential.get("@type").and_then(Value::as_str) == Some("Password")
                        })
                        .map(|(key, _)| key.clone())
                })
                .ok_or_else(|| StalwartError::Rejected {
                    kind: "noPasswordCredential".to_owned(),
                    description: Some(
                        "This mailbox has no password credential managed by Stalwart.".to_owned(),
                    ),
                })?;
            patch.insert(
                format!("credentials/{credential_key}/secret"),
                json!(password),
            );
        }

        if let Some(quota_bytes) = changes.quota_bytes {
            patch.insert("quotas/maxDiskQuota".to_owned(), json!(quota_bytes));
        }

        if let Some(active) = changes.active {
            if active {
                patch.insert("permissions".to_owned(), json!({ "@type": "Inherit" }));
            } else {
                patch.insert(
                    "permissions".to_owned(),
                    json!({
                        "@type": "Merge",
                        "enabledPermissions": {},
                        "disabledPermissions": {
                            "authenticate": true,
                            "emailReceive": true,
                            "emailSend": true
                        }
                    }),
                );
            }
        }

        if patch.is_empty() {
            return Err(StalwartError::InvalidConfiguration(
                "no mailbox changes were requested".to_owned(),
            ));
        }

        let mut update = serde_json::Map::new();
        update.insert(id.to_owned(), Value::Object(patch));
        let payload = self
            .call("x:Account/set", json!({ "update": Value::Object(update) }))
            .await?;

        if let Some(error) = payload.get("notUpdated").and_then(|value| value.get(id)) {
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
        if payload
            .get("updated")
            .and_then(|value| value.get(id))
            .is_none()
        {
            return Err(StalwartError::InvalidResponse(
                "Account/set returned no updated entry".to_owned(),
            ));
        }

        let updated = self.get_account(id).await?.ok_or_else(mailbox_not_found)?;
        parse_mailbox(&updated).ok_or_else(|| {
            StalwartError::InvalidResponse("updated account is not a user mailbox".to_owned())
        })
    }

    /// Delete a mailbox from Stalwart.
    pub async fn delete_mailbox(&self, id: &str) -> Result<(), StalwartError> {
        let Some(current) = self.get_account(id).await? else {
            return Err(mailbox_not_found());
        };
        if parse_mailbox(&current).is_none() {
            return Err(mailbox_not_found());
        }

        let payload = self
            .call("x:Account/set", json!({ "destroy": [id] }))
            .await?;

        if let Some(error) = payload.get("notDestroyed").and_then(|value| value.get(id)) {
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

        let destroyed = payload
            .get("destroyed")
            .and_then(Value::as_array)
            .is_some_and(|destroyed| destroyed.iter().any(|value| value == id));
        if !destroyed {
            return Err(StalwartError::InvalidResponse(
                "Account/set did not confirm mailbox deletion".to_owned(),
            ));
        }

        Ok(())
    }

    /// Add an alias address to an existing mailbox account.
    pub async fn add_mailbox_alias(
        &self,
        account_id: &str,
        name: &str,
        domain_id: &str,
        description: Option<&str>,
    ) -> Result<Mailbox, StalwartError> {
        let current = self
            .get_account(account_id)
            .await?
            .ok_or_else(mailbox_not_found)?;
        let mailbox = parse_mailbox(&current).ok_or_else(mailbox_not_found)?;

        if mailbox
            .aliases
            .iter()
            .any(|alias| alias.name.eq_ignore_ascii_case(name) && alias.domain_id == domain_id)
        {
            return Err(StalwartError::Rejected {
                kind: "duplicateAlias".to_owned(),
                description: Some("This mailbox already has that alias address.".to_owned()),
            });
        }

        let next_key = next_alias_key(&current);
        let mut alias = serde_json::Map::new();
        alias.insert("enable".to_owned(), json!(true));
        alias.insert("name".to_owned(), json!(name));
        alias.insert("domainId".to_owned(), json!(domain_id));
        if let Some(description) = description {
            alias.insert("description".to_owned(), json!(description));
        }

        let mut patch = serde_json::Map::new();
        patch.insert(format!("aliases/{next_key}"), Value::Object(alias));
        let mut update = serde_json::Map::new();
        update.insert(account_id.to_owned(), Value::Object(patch));
        self.apply_account_patch(account_id, update).await?;

        let updated = self
            .get_account(account_id)
            .await?
            .ok_or_else(mailbox_not_found)?;
        parse_mailbox(&updated).ok_or_else(|| {
            StalwartError::InvalidResponse("updated account is not a user mailbox".to_owned())
        })
    }

    /// Remove an alias from a mailbox account by its Stalwart map key.
    pub async fn delete_mailbox_alias(
        &self,
        account_id: &str,
        alias_key: &str,
    ) -> Result<Mailbox, StalwartError> {
        let current = self
            .get_account(account_id)
            .await?
            .ok_or_else(mailbox_not_found)?;
        let mailbox = parse_mailbox(&current).ok_or_else(mailbox_not_found)?;
        if !mailbox.aliases.iter().any(|alias| alias.key == alias_key) {
            return Err(StalwartError::Rejected {
                kind: "notFound".to_owned(),
                description: Some("Alias not found on this mailbox.".to_owned()),
            });
        }

        let mut patch = serde_json::Map::new();
        patch.insert(format!("aliases/{alias_key}"), Value::Null);
        let mut update = serde_json::Map::new();
        update.insert(account_id.to_owned(), Value::Object(patch));
        self.apply_account_patch(account_id, update).await?;

        let updated = self
            .get_account(account_id)
            .await?
            .ok_or_else(mailbox_not_found)?;
        parse_mailbox(&updated).ok_or_else(|| {
            StalwartError::InvalidResponse("updated account is not a user mailbox".to_owned())
        })
    }

    async fn apply_account_patch(
        &self,
        account_id: &str,
        update: serde_json::Map<String, Value>,
    ) -> Result<(), StalwartError> {
        let payload = self
            .call("x:Account/set", json!({ "update": Value::Object(update) }))
            .await?;
        check_update_result(&payload, account_id, "Account/set")
    }

    /// Set or clear the catch-all address for a domain.
    pub async fn set_domain_catch_all(
        &self,
        domain_id: &str,
        address: Option<&str>,
    ) -> Result<Domain, StalwartError> {
        let mut update = serde_json::Map::new();
        update.insert(domain_id.to_owned(), json!({ "catchAllAddress": address }));
        let payload = self
            .call("x:Domain/set", json!({ "update": Value::Object(update) }))
            .await?;
        if let Some(error) = payload
            .get("notUpdated")
            .and_then(|value| value.get(domain_id))
        {
            return Err(rejected_error(error));
        }
        if payload
            .get("updated")
            .and_then(|value| value.get(domain_id))
            .is_none()
        {
            return Err(StalwartError::InvalidResponse(
                "Domain/set returned no updated entry".to_owned(),
            ));
        }

        let get = self
            .call("x:Domain/get", json!({ "ids": [domain_id] }))
            .await?;
        let domain = get
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .ok_or_else(|| StalwartError::Rejected {
                kind: "notFound".to_owned(),
                description: Some("Domain not found.".to_owned()),
            })?;
        parse_domain(domain)
    }

    /// List mailing lists (distribution groups) from Stalwart.
    pub async fn list_mailing_lists(&self) -> Result<Vec<MailingList>, StalwartError> {
        let query = self.call("x:MailingList/query", json!({})).await?;
        let ids = extract_ids(&query, "MailingList/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let get = self
            .call("x:MailingList/get", json!({ "ids": ids }))
            .await?;
        let list = get.get("list").and_then(Value::as_array).ok_or_else(|| {
            StalwartError::InvalidResponse("MailingList/get has no list".to_owned())
        })?;
        list.iter().map(parse_mailing_list).collect()
    }

    /// Create a mailing list in Stalwart and return the stored object.
    pub async fn create_mailing_list(
        &self,
        list: NewMailingList<'_>,
    ) -> Result<MailingList, StalwartError> {
        let mut new_list = json!({
            "name": list.name,
            "domainId": list.domain_id,
            "recipients": recipients_map(list.recipients),
            "aliases": {}
        });
        if let Some(description) = list.description {
            new_list["description"] = json!(description);
        }

        let payload = self
            .call("x:MailingList/set", json!({ "create": { "m1": new_list } }))
            .await?;
        if let Some(error) = set_error(&payload, "m1") {
            return Err(error);
        }
        let id = created_id(&payload, "m1", "MailingList/set")?;
        self.get_mailing_list_required(&id).await
    }

    /// Update the recipients and/or description of a mailing list.
    pub async fn update_mailing_list(
        &self,
        id: &str,
        changes: MailingListChanges<'_>,
    ) -> Result<MailingList, StalwartError> {
        // Ensure the list exists so a missing id maps to a clear conflict.
        self.get_mailing_list_required(id).await?;

        let mut patch = serde_json::Map::new();
        if let Some(recipients) = changes.recipients {
            patch.insert("recipients".to_owned(), json!(recipients_map(recipients)));
        }
        if let Some(description) = changes.description {
            patch.insert("description".to_owned(), json!(description));
        }
        if patch.is_empty() {
            return Err(StalwartError::InvalidConfiguration(
                "no mailing list changes were requested".to_owned(),
            ));
        }

        let mut update = serde_json::Map::new();
        update.insert(id.to_owned(), Value::Object(patch));
        let payload = self
            .call(
                "x:MailingList/set",
                json!({ "update": Value::Object(update) }),
            )
            .await?;
        check_update_result(&payload, id, "MailingList/set")?;

        self.get_mailing_list_required(id).await
    }

    /// Delete a mailing list from Stalwart.
    pub async fn delete_mailing_list(&self, id: &str) -> Result<(), StalwartError> {
        self.get_mailing_list_required(id).await?;
        let payload = self
            .call("x:MailingList/set", json!({ "destroy": [id] }))
            .await?;
        if let Some(error) = payload.get("notDestroyed").and_then(|value| value.get(id)) {
            return Err(rejected_error(error));
        }
        let destroyed = payload
            .get("destroyed")
            .and_then(Value::as_array)
            .is_some_and(|destroyed| destroyed.iter().any(|value| value == id));
        if !destroyed {
            return Err(StalwartError::InvalidResponse(
                "MailingList/set did not confirm deletion".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get_mailing_list_required(&self, id: &str) -> Result<MailingList, StalwartError> {
        let get = self
            .call("x:MailingList/get", json!({ "ids": [id] }))
            .await?;
        let value = get
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .ok_or_else(|| StalwartError::Rejected {
                kind: "notFound".to_owned(),
                description: Some("Mailing list not found.".to_owned()),
            })?;
        parse_mailing_list(value)
    }

    async fn get_account(&self, id: &str) -> Result<Option<Value>, StalwartError> {
        let get = self.call("x:Account/get", json!({ "ids": [id] })).await?;
        Ok(get
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .cloned())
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

/// Normalize and validate a full email address.
pub fn normalize_email_address(raw: &str) -> Result<String, String> {
    let address = raw.trim().to_ascii_lowercase();
    if address.is_empty() {
        return Err("Enter an email address.".to_owned());
    }
    if address.len() > 254 {
        return Err("Email address must be at most 254 characters.".to_owned());
    }
    let Some((local, domain)) = address.split_once('@') else {
        return Err("Enter a valid email address, for example alice@example.com.".to_owned());
    };
    if domain.contains('@') {
        return Err("Enter a valid email address with a single @ symbol.".to_owned());
    }
    if local.is_empty() || local.len() > 64 {
        return Err("The part before @ must be between 1 and 64 characters.".to_owned());
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(
            "The part before @ cannot start or end with a dot or contain two dots.".to_owned(),
        );
    }
    if !local.bytes().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(
                byte,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    }) {
        return Err(
            "The part before @ contains characters that are not allowed in an email address."
                .to_owned(),
        );
    }
    let domain = normalize_domain_name(domain)?;
    Ok(format!("{local}@{domain}"))
}

fn recipients_map(recipients: &[String]) -> Value {
    let mut map = serde_json::Map::new();
    for recipient in recipients {
        map.insert(recipient.clone(), Value::Bool(true));
    }
    Value::Object(map)
}

fn rejected_error(error: &Value) -> StalwartError {
    let kind = error
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let description = error
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned);
    StalwartError::Rejected { kind, description }
}

fn check_update_result(payload: &Value, id: &str, method: &str) -> Result<(), StalwartError> {
    if let Some(error) = payload.get("notUpdated").and_then(|value| value.get(id)) {
        return Err(rejected_error(error));
    }
    if payload
        .get("updated")
        .and_then(|value| value.get(id))
        .is_none()
    {
        return Err(StalwartError::InvalidResponse(format!(
            "{method} returned no updated entry"
        )));
    }
    Ok(())
}

fn next_alias_key(account: &Value) -> usize {
    let used: Vec<usize> = account
        .get("aliases")
        .and_then(Value::as_object)
        .map(|aliases| {
            aliases
                .keys()
                .filter_map(|key| key.parse::<usize>().ok())
                .collect()
        })
        .unwrap_or_default();
    (0..)
        .find(|candidate| !used.contains(candidate))
        .unwrap_or(0)
}

fn parse_http_date(value: &str) -> Option<std::time::SystemTime> {
    // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    let (_, rest) = value.split_once(", ")?;
    let mut parts = rest.split_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let mut time = parts.next()?.split(':');
    let hour: u64 = time.next()?.parse().ok()?;
    let minute: u64 = time.next()?.parse().ok()?;
    let second: u64 = time.next()?.parse().ok()?;
    if parts.next()? != "GMT" || day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(
        days as u64 * 86_400 + hour * 3_600 + minute * 60 + second,
    ))
}

pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    // Howard Hinnant's civil-date algorithm; month is 1..=12.
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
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

fn mailbox_not_found() -> StalwartError {
    StalwartError::Rejected {
        kind: "notFound".to_owned(),
        description: Some("Mailbox not found.".to_owned()),
    }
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
        active: mailbox_is_active(value),
        used_disk_quota: value
            .get("usedDiskQuota")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        max_disk_quota: value
            .get("quotas")
            .and_then(|quotas| quotas.get("maxDiskQuota"))
            .and_then(Value::as_u64),
        aliases: parse_mailbox_aliases(value),
        created_at: value
            .get("createdAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn parse_mailbox_aliases(value: &Value) -> Vec<MailboxAlias> {
    let mut aliases: Vec<MailboxAlias> = value
        .get("aliases")
        .and_then(Value::as_object)
        .map(|aliases| {
            aliases
                .iter()
                .filter_map(|(key, alias)| {
                    Some(MailboxAlias {
                        key: key.clone(),
                        name: alias.get("name")?.as_str()?.to_owned(),
                        domain_id: alias.get("domainId")?.as_str()?.to_owned(),
                        description: alias
                            .get("description")
                            .and_then(Value::as_str)
                            .filter(|description| !description.is_empty())
                            .map(str::to_owned),
                        enabled: alias.get("enable").and_then(Value::as_bool).unwrap_or(true),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    aliases.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.domain_id.cmp(&right.domain_id))
    });
    aliases
}

fn parse_mailing_list(value: &Value) -> Result<MailingList, StalwartError> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("mailing list has no id".to_owned()))?
        .to_owned();
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("mailing list has no name".to_owned()))?
        .to_owned();
    let domain_id = value
        .get("domainId")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("mailing list has no domainId".to_owned()))?
        .to_owned();
    let email = value
        .get("emailAddress")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{name}@?"));
    let mut recipients: Vec<String> = value
        .get("recipients")
        .and_then(Value::as_object)
        .map(|recipients| {
            recipients
                .iter()
                .filter(|(_, enabled)| enabled.as_bool().unwrap_or(true))
                .map(|(address, _)| address.clone())
                .collect()
        })
        .unwrap_or_default();
    recipients.sort();
    Ok(MailingList {
        id,
        name,
        email,
        domain_id,
        description: value
            .get("description")
            .and_then(Value::as_str)
            .filter(|description| !description.is_empty())
            .map(str::to_owned),
        recipients,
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

fn mailbox_is_active(value: &Value) -> bool {
    let disabled = value
        .get("permissions")
        .and_then(|permissions| permissions.get("disabledPermissions"));

    !["authenticate", "emailReceive", "emailSend"]
        .iter()
        .any(|permission| {
            disabled
                .and_then(|disabled| disabled.get(*permission))
                .and_then(Value::as_bool)
                == Some(true)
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
    fn normalizes_and_validates_email_addresses() {
        assert_eq!(
            normalize_email_address(" Support+Team@Example.COM ").unwrap(),
            "support+team@example.com"
        );
        for input in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "alice@@example.com",
            "alice@example",
            ".alice@example.com",
            "alice..smith@example.com",
            "alice smith@example.com",
        ] {
            assert!(
                normalize_email_address(input).is_err(),
                "{input:?} should be rejected"
            );
        }
    }

    #[test]
    fn parses_http_dates() {
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT")
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_secs()),
            Some(784_111_777)
        );
        assert!(parse_http_date("not a date").is_none());
        assert!(parse_http_date("Sun, 06 Foo 1994 08:49:37 GMT").is_none());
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
