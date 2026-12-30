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
pub struct DkimSignatureInfo {
    pub id: String,
    pub selector: String,
    pub key_type: String,
    pub stage: String,
    pub created_at: Option<String>,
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
pub struct AppPasswordInfo {
    pub id: String,
    pub description: String,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CreatedAppPassword {
    pub id: String,
    pub secret: String,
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MtaRouteInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub description: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub implicit_tls: bool,
    pub auth_kind: Option<String>,
    pub username: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct RelayRouteConfig<'a> {
    pub name: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub implicit_tls: bool,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpamSettingsConfig {
    pub enabled: bool,
    pub score_spam: f64,
    pub score_reject: f64,
    pub score_discard: f64,
    pub trust_contacts: bool,
    pub trust_replies: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupTargetConfig {
    Disabled,
    FileSystem {
        path: String,
    },
    S3 {
        bucket: String,
        endpoint: String,
        region: String,
        access_key: String,
        secret_key: String,
        key_prefix: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupTaskState {
    Pending,
    Retry { reason: Option<String> },
    Stalled { reason: Option<String> },
    Failed { reason: Option<String> },
    Unknown(String),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogEntry {
    pub id: String,
    pub timestamp: String,
    pub level: String,
    pub event: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QueuedRecipient {
    pub address: String,
    pub status: String,
    pub retry_count: u64,
    pub retry_due: Option<String>,
    pub next_notify: Option<String>,
    pub queue_name: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QueuedMessage {
    pub id: String,
    pub created_at: Option<String>,
    pub next_retry: Option<String>,
    pub return_path: String,
    pub size: u64,
    pub priority: i64,
    pub recipients: Vec<QueuedRecipient>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct QueuedMessagePage {
    pub total: usize,
    pub items: Vec<QueuedMessage>,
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

/// Per-user JMAP client authenticated with a mailbox's short-lived app password.
#[derive(Clone)]
pub struct UserJmap {
    base_url: String,
    email: String,
    app_password: String,
    http: Client,
}

impl std::fmt::Debug for UserJmap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UserJmap")
            .field("base_url", &self.base_url)
            .field("email", &self.email)
            .field("app_password", &"[redacted]")
            .finish()
    }
}

impl StalwartClient {
    /// Build a per-user JMAP mail client using the mailbox email and its app password.
    pub fn user_jmap(&self, email: &str, app_password: &str) -> UserJmap {
        UserJmap {
            base_url: self.base_url.clone(),
            email: email.to_owned(),
            app_password: app_password.to_owned(),
            http: self.http.clone(),
        }
    }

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

    /// List MTA routes configured in Stalwart.
    pub async fn list_mta_routes(&self) -> Result<Vec<MtaRouteInfo>, StalwartError> {
        let query = self.call("x:MtaRoute/query", json!({})).await?;
        let ids = extract_ids(&query, "MtaRoute/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let get = self.call("x:MtaRoute/get", json!({ "ids": ids })).await?;
        let list = get
            .get("list")
            .and_then(Value::as_array)
            .ok_or_else(|| StalwartError::InvalidResponse("MtaRoute/get has no list".to_owned()))?;
        list.iter().map(parse_mta_route).collect()
    }

    async fn find_mta_route(&self, name: &str) -> Result<Option<MtaRouteInfo>, StalwartError> {
        Ok(self
            .list_mta_routes()
            .await?
            .into_iter()
            .find(|route| route.name == name))
    }

    /// Create or update the named outbound relay route.
    pub async fn upsert_relay_route(
        &self,
        config: RelayRouteConfig<'_>,
    ) -> Result<MtaRouteInfo, StalwartError> {
        if config.username.is_some() != config.password.is_some() {
            return Err(StalwartError::InvalidConfiguration(
                "relay username and password must be configured together".to_owned(),
            ));
        }
        let auth = match (config.username, config.password) {
            (Some(username), Some(password)) => json!({
                "@type": "Basic",
                "username": username,
                "secret": { "@type": "Value", "secret": password }
            }),
            _ => json!({ "@type": "None" }),
        };
        let relay_fields = json!({
            "host": config.host,
            "port": config.port,
            "protocol": "smtp",
            "implicitTls": config.implicit_tls,
            "allowInvalidCerts": false,
            "description": "Dmail outbound relay",
            "auth": auth
        });

        let existing = self.find_mta_route(config.name).await?;
        match existing {
            Some(route) => {
                if route.kind != "Relay" {
                    return Err(StalwartError::Rejected {
                        kind: "conflict".to_owned(),
                        description: Some(format!(
                            "A non-relay MTA route named `{}` already exists in Stalwart.",
                            config.name
                        )),
                    });
                }
                let mut update = serde_json::Map::new();
                update.insert(route.id.clone(), relay_fields);
                let payload = self
                    .call("x:MtaRoute/set", json!({ "update": Value::Object(update) }))
                    .await?;
                check_update_result(&payload, &route.id, "MtaRoute/set")?;
                self.find_mta_route(config.name)
                    .await?
                    .ok_or_else(mta_route_not_found)
            }
            None => {
                let mut create = serde_json::Map::new();
                create.insert("@type".to_owned(), Value::String("Relay".to_owned()));
                create.insert("name".to_owned(), Value::String(config.name.to_owned()));
                if let Value::Object(fields) = relay_fields {
                    create.extend(fields);
                }
                let payload = self
                    .call(
                        "x:MtaRoute/set",
                        json!({ "create": { "r1": Value::Object(create) } }),
                    )
                    .await?;
                if let Some(error) = set_error(&payload, "r1") {
                    return Err(error);
                }
                created_id(&payload, "r1", "MtaRoute/set")?;
                self.find_mta_route(config.name)
                    .await?
                    .ok_or_else(mta_route_not_found)
            }
        }
    }

    /// Delete the named relay route if it exists.
    pub async fn delete_relay_route(&self, name: &str) -> Result<(), StalwartError> {
        let Some(route) = self.find_mta_route(name).await? else {
            return Ok(());
        };
        if route.kind != "Relay" {
            return Err(StalwartError::Rejected {
                kind: "conflict".to_owned(),
                description: Some(format!(
                    "A non-relay MTA route named `{name}` already exists in Stalwart."
                )),
            });
        }
        let payload = self
            .call("x:MtaRoute/set", json!({ "destroy": [route.id] }))
            .await?;
        if let Some(error) = payload
            .get("notDestroyed")
            .and_then(|value| value.get(&route.id))
        {
            return Err(rejected_error(error));
        }
        let destroyed = payload
            .get("destroyed")
            .and_then(Value::as_array)
            .is_some_and(|destroyed| destroyed.iter().any(|value| value == &route.id));
        if !destroyed {
            return Err(StalwartError::InvalidResponse(
                "MtaRoute/set did not confirm relay deletion".to_owned(),
            ));
        }
        Ok(())
    }

    /// Read global spam filter settings from Stalwart.
    pub async fn get_spam_settings(&self) -> Result<SpamSettingsConfig, StalwartError> {
        let payload = self
            .call("x:SpamSettings/get", json!({ "ids": ["singleton"] }))
            .await?;
        let settings = payload
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .ok_or_else(|| {
                StalwartError::InvalidResponse("SpamSettings/get has no singleton".to_owned())
            })?;
        Ok(SpamSettingsConfig {
            enabled: settings
                .get("enable")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            score_spam: settings
                .get("scoreSpam")
                .and_then(Value::as_f64)
                .unwrap_or(5.0),
            score_reject: settings
                .get("scoreReject")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            score_discard: settings
                .get("scoreDiscard")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            trust_contacts: settings
                .get("trustContacts")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            trust_replies: settings
                .get("trustReplies")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        })
    }

    /// Update global spam filter settings in Stalwart.
    pub async fn update_spam_settings(
        &self,
        settings: &SpamSettingsConfig,
    ) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:SpamSettings/set",
                json!({
                    "update": {
                        "singleton": {
                            "enable": settings.enabled,
                            "scoreSpam": settings.score_spam,
                            "scoreReject": settings.score_reject,
                            "scoreDiscard": settings.score_discard,
                            "trustContacts": settings.trust_contacts,
                            "trustReplies": settings.trust_replies
                        }
                    }
                }),
            )
            .await?;
        check_update_result(&payload, "singleton", "SpamSettings/set")
    }

    /// Create an in-memory lookup key entry and return its Stalwart id.
    pub async fn create_lookup_key(
        &self,
        namespace: &str,
        key: &str,
        is_glob_pattern: bool,
    ) -> Result<String, StalwartError> {
        let payload = self
            .call(
                "x:MemoryLookupKey/set",
                json!({
                    "create": {
                        "k1": {
                            "namespace": namespace,
                            "key": key,
                            "isGlobPattern": is_glob_pattern
                        }
                    }
                }),
            )
            .await?;
        if let Some(error) = set_error(&payload, "k1") {
            return Err(error);
        }
        created_id(&payload, "k1", "MemoryLookupKey/set")
    }

    /// Delete an in-memory lookup key entry by its Stalwart id.
    pub async fn delete_lookup_key(&self, id: &str) -> Result<(), StalwartError> {
        let payload = self
            .call("x:MemoryLookupKey/set", json!({ "destroy": [id] }))
            .await?;
        if let Some(error) = payload.get("notDestroyed").and_then(|value| value.get(id)) {
            if error.get("type").and_then(Value::as_str) == Some("notFound") {
                return Ok(());
            }
            return Err(rejected_error(error));
        }
        let destroyed = payload
            .get("destroyed")
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|value| value.as_str() == Some(id)));
        if !destroyed {
            return Err(StalwartError::InvalidResponse(
                "MemoryLookupKey/set did not confirm key deletion".to_owned(),
            ));
        }
        Ok(())
    }

    /// Ask Stalwart to rebuild its in-memory lookup lists.
    pub async fn reload_lookup_stores(&self) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:Action/set",
                json!({ "create": { "r": { "@type": "ReloadLookupStores" } } }),
            )
            .await?;
        if let Some(error) = set_error(&payload, "r") {
            return Err(error);
        }
        if payload
            .get("created")
            .and_then(|value| value.get("r"))
            .is_none()
        {
            return Err(StalwartError::InvalidResponse(
                "Action/set did not confirm ReloadLookupStores".to_owned(),
            ));
        }
        Ok(())
    }

    /// Ask Stalwart to reload compiled settings after changing MTA routes or strategies.
    pub async fn reload_settings(&self) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:Action/set",
                json!({ "create": { "r": { "@type": "ReloadSettings" } } }),
            )
            .await?;
        if let Some(error) = set_error(&payload, "r") {
            return Err(error);
        }
        if payload
            .get("created")
            .and_then(|value| value.get("r"))
            .is_none()
        {
            return Err(StalwartError::InvalidResponse(
                "Action/set did not confirm ReloadSettings".to_owned(),
            ));
        }
        Ok(())
    }

    /// Configure, or disable, Stalwart's native data-store backup target.
    pub async fn set_backup_target(
        &self,
        target: &BackupTargetConfig,
    ) -> Result<(), StalwartError> {
        let target_value = match target {
            BackupTargetConfig::Disabled => json!({ "@type": "Disabled" }),
            BackupTargetConfig::FileSystem { path } => json!({
                "@type": "FileSystem",
                "path": path
            }),
            BackupTargetConfig::S3 {
                bucket,
                endpoint,
                region,
                access_key,
                secret_key,
                key_prefix,
            } => {
                let mut value = json!({
                    "@type": "S3",
                    "bucket": bucket,
                    "region": {
                        "@type": "Custom",
                        "url": endpoint,
                        "region": region
                    },
                    "accessKeyId": { "@type": "Value", "value": access_key },
                    "secretKey": { "@type": "Value", "secret": secret_key },
                    "sessionToken": { "@type": "None" }
                });
                if !key_prefix.is_empty() {
                    value["keyPrefix"] = json!(key_prefix);
                }
                value
            }
        };
        let payload = self
            .call(
                "x:DataRetention/set",
                json!({ "update": { "singleton": { "backupTarget": target_value } } }),
            )
            .await?;
        check_update_result(&payload, "singleton", "DataRetention/set")
    }

    /// Create a Stalwart StoreMaintenance backup task and return its task id.
    pub async fn create_backup_task(&self) -> Result<String, StalwartError> {
        let due =
            crate::doctor::format_rfc3339(std::time::SystemTime::now() - Duration::from_secs(1));
        let payload = self
            .call(
                "x:Task/set",
                json!({
                    "create": {
                        "b1": {
                            "@type": "StoreMaintenance",
                            "maintenanceType": "backup",
                            "status": { "@type": "Pending", "due": due }
                        }
                    }
                }),
            )
            .await?;
        if let Some(error) = set_error(&payload, "b1") {
            return Err(error);
        }
        created_id(&payload, "b1", "Task/set")
    }

    /// Fetch a Stalwart task's status. A missing task means it completed and was removed.
    pub async fn get_backup_task(
        &self,
        id: &str,
    ) -> Result<Option<BackupTaskState>, StalwartError> {
        let payload = self.call("x:Task/get", json!({ "ids": [id] })).await?;
        let Some(task) = payload
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
        else {
            return Ok(None);
        };
        let status = task.get("status").cloned().unwrap_or(Value::Null);
        let kind = status
            .get("@type")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        let reason = status
            .get("failureReason")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(Some(match kind {
            "Pending" => BackupTaskState::Pending,
            "Retry" => BackupTaskState::Retry { reason },
            "Stalled" => BackupTaskState::Stalled { reason },
            "Failed" => BackupTaskState::Failed { reason },
            other => BackupTaskState::Unknown(other.to_owned()),
        }))
    }

    /// Delete a Stalwart task, treating an already-missing task as success.
    pub async fn destroy_task(&self, id: &str) -> Result<(), StalwartError> {
        let payload = self.call("x:Task/set", json!({ "destroy": [id] })).await?;
        if let Some(error) = payload.get("notDestroyed").and_then(|value| value.get(id)) {
            if error.get("type").and_then(Value::as_str) == Some("notFound") {
                return Ok(());
            }
            return Err(rejected_error(error));
        }
        Ok(())
    }

    /// Update stored-email message and attachment size limits.
    pub async fn set_email_limits(
        &self,
        max_message_size: u64,
        max_attachment_size: u64,
    ) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:Email/set",
                json!({
                    "update": {
                        "singleton": {
                            "maxMessageSize": max_message_size,
                            "maxAttachmentSize": max_attachment_size
                        }
                    }
                }),
            )
            .await?;
        check_update_result(&payload, "singleton", "Email/set")
    }

    /// Set the SMTP/Submission RCPT TO maximum recipients expression.
    pub async fn set_mta_max_recipients(&self, max_recipients: u64) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:MtaStageRcpt/set",
                json!({
                    "update": {
                        "singleton": {
                            "maxRecipients": { "else": max_recipients.to_string() }
                        }
                    }
                }),
            )
            .await?;
        check_update_result(&payload, "singleton", "MtaStageRcpt/set")
    }

    /// Set the SMTP/Submission DATA stage maximum message size expression.
    pub async fn set_mta_max_message_size(
        &self,
        max_message_size: u64,
    ) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:MtaStageData/set",
                json!({
                    "update": {
                        "singleton": {
                            "maxMessageSize": { "else": max_message_size.to_string() }
                        }
                    }
                }),
            )
            .await?;
        check_update_result(&payload, "singleton", "MtaStageData/set")
    }

    /// Create or update a Dmail-managed Stalwart inbound throttle by description.
    pub async fn upsert_inbound_throttle(
        &self,
        description: &str,
        key: Value,
        match_expression: Value,
        count: u64,
        period_ms: u64,
    ) -> Result<String, StalwartError> {
        let query = self.call("x:MtaInboundThrottle/query", json!({})).await?;
        let ids = query
            .get("ids")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let existing_id = if ids.is_empty() {
            None
        } else {
            let get = self
                .call("x:MtaInboundThrottle/get", json!({ "ids": ids }))
                .await?;
            get.get("list")
                .and_then(Value::as_array)
                .and_then(|list| {
                    list.iter().find(|item| {
                        item.get("description").and_then(Value::as_str) == Some(description)
                    })
                })
                .and_then(|item| item.get("id").and_then(Value::as_str))
                .map(str::to_owned)
        };
        let fields = json!({
            "description": description,
            "enable": true,
            "key": key,
            "match": match_expression,
            "rate": { "count": count, "period": period_ms }
        });
        if let Some(id) = existing_id {
            let mut update = serde_json::Map::new();
            update.insert(id.clone(), fields);
            let payload = self
                .call("x:MtaInboundThrottle/set", json!({ "update": update }))
                .await?;
            if let Some(error) = payload.get("notUpdated").and_then(|value| value.get(&id)) {
                return Err(rejected_error(error));
            }
            if payload
                .get("updated")
                .and_then(|value| value.get(&id))
                .is_none()
            {
                return Err(StalwartError::InvalidResponse(
                    "MtaInboundThrottle/set returned no updated entry".to_owned(),
                ));
            }
            Ok(id)
        } else {
            let payload = self
                .call(
                    "x:MtaInboundThrottle/set",
                    json!({ "create": { "t1": fields } }),
                )
                .await?;
            if let Some(error) = set_error(&payload, "t1") {
                return Err(error);
            }
            created_id(&payload, "t1", "MtaInboundThrottle/set")
        }
    }

    /// Switch Stalwart's outbound route expression between direct MX delivery and a relay.
    pub async fn set_outbound_route_relay(
        &self,
        relay_name: Option<&str>,
    ) -> Result<(), StalwartError> {
        let fallback = match relay_name {
            Some(name) => format!("'{name}'"),
            None => "'mx'".to_owned(),
        };
        let route = json!({
            "match": {
                "0": {
                    "if": "is_local_domain(rcpt_domain)",
                    "then": "'local'"
                }
            },
            "else": fallback
        });
        let payload = self
            .call(
                "x:MtaOutboundStrategy/set",
                json!({ "update": { "singleton": { "route": route } } }),
            )
            .await?;
        check_update_result(&payload, "singleton", "MtaOutboundStrategy/set")
    }

    /// Read recent Stalwart log entries, newest first.
    pub async fn list_logs(
        &self,
        search: Option<&str>,
        level: Option<&str>,
        limit: usize,
    ) -> Result<Vec<LogEntry>, StalwartError> {
        let mut arguments = serde_json::Map::new();
        arguments.insert("limit".to_owned(), json!(limit));
        let mut filter = serde_json::Map::new();
        if let Some(search) = search.map(str::trim).filter(|value| !value.is_empty()) {
            filter.insert("text".to_owned(), json!(search));
        }
        if let Some(level) = level.map(str::trim).filter(|value| !value.is_empty()) {
            filter.insert("level".to_owned(), json!(level));
        }
        if !filter.is_empty() {
            arguments.insert("filter".to_owned(), Value::Object(filter));
        }
        let query = self.call("x:Log/query", Value::Object(arguments)).await?;
        let ids = extract_ids(&query, "Log/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let get = self.call("x:Log/get", json!({ "ids": ids })).await?;
        let list = get
            .get("list")
            .and_then(Value::as_array)
            .ok_or_else(|| StalwartError::InvalidResponse("Log/get has no list".to_owned()))?;
        let mut entries = list
            .iter()
            .map(parse_log_entry)
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by(|left, right| right.timestamp.cmp(&left.timestamp));
        Ok(entries)
    }

    /// List queued outbound messages with optional text search and pagination.
    pub async fn list_queued_messages(
        &self,
        search: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<QueuedMessagePage, StalwartError> {
        let arguments = match search.map(str::trim).filter(|value| !value.is_empty()) {
            Some(search) => json!({ "filter": { "text": search } }),
            None => json!({}),
        };
        let query = self.call("x:QueuedMessage/query", arguments).await?;
        let ids = extract_ids(&query, "QueuedMessage/query")?;
        let total = ids.len();
        let page_ids: Vec<String> = ids.into_iter().skip(offset).take(limit).collect();
        if page_ids.is_empty() {
            return Ok(QueuedMessagePage {
                total,
                items: Vec::new(),
            });
        }
        let get = self
            .call("x:QueuedMessage/get", json!({ "ids": page_ids }))
            .await?;
        let list = get.get("list").and_then(Value::as_array).ok_or_else(|| {
            StalwartError::InvalidResponse("QueuedMessage/get has no list".to_owned())
        })?;
        let mut items = list
            .iter()
            .map(parse_queued_message)
            .collect::<Result<Vec<_>, _>>()?;
        items.sort_by(|left, right| left.created_at.cmp(&right.created_at));
        Ok(QueuedMessagePage { total, items })
    }

    async fn get_queued_message_raw(&self, id: &str) -> Result<Option<Value>, StalwartError> {
        let get = self
            .call("x:QueuedMessage/get", json!({ "ids": [id] }))
            .await?;
        Ok(get
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .cloned())
    }

    /// Reschedule all non-delivered recipients of a queued message for immediate delivery.
    pub async fn retry_queued_message(&self, id: &str) -> Result<QueuedMessage, StalwartError> {
        let Some(current) = self.get_queued_message_raw(id).await? else {
            return Err(queued_message_not_found());
        };

        let permanent: Vec<String> = current
            .get("recipients")
            .and_then(Value::as_object)
            .map(|recipients| {
                recipients
                    .iter()
                    .filter(|(_, recipient)| {
                        recipient
                            .get("status")
                            .and_then(|status| status.get("@type"))
                            .and_then(Value::as_str)
                            == Some("PermanentFailure")
                    })
                    .map(|(address, _)| address.clone())
                    .collect()
            })
            .unwrap_or_default();

        if !permanent.is_empty() {
            let mut patch = serde_json::Map::new();
            for address in permanent {
                patch.insert(
                    format!("recipients/{address}/status"),
                    json!({ "@type": "Scheduled" }),
                );
            }
            let mut update = serde_json::Map::new();
            update.insert(id.to_owned(), Value::Object(patch));
            let payload = self
                .call(
                    "x:QueuedMessage/set",
                    json!({ "update": Value::Object(update) }),
                )
                .await?;
            check_update_result(&payload, id, "QueuedMessage/set")?;
        }

        let now = crate::doctor::format_rfc3339(std::time::SystemTime::now());
        let payload = self
            .call(
                "x:QueuedMessage/set",
                json!({ "update": { id: { "nextRetry": now } } }),
            )
            .await?;
        check_update_result(&payload, id, "QueuedMessage/set")?;

        let updated = self
            .get_queued_message_raw(id)
            .await?
            .ok_or_else(queued_message_not_found)?;
        parse_queued_message(&updated)
    }

    /// Delete a queued outbound message and cancel all its recipients.
    pub async fn delete_queued_message(&self, id: &str) -> Result<(), StalwartError> {
        let payload = self
            .call("x:QueuedMessage/set", json!({ "destroy": [id] }))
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
                "QueuedMessage/set did not confirm deletion".to_owned(),
            ));
        }
        Ok(())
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

    /// Fetch a single domain by its Stalwart id.
    pub async fn get_domain(&self, domain_id: &str) -> Result<Option<Domain>, StalwartError> {
        let get = self
            .call("x:Domain/get", json!({ "ids": [domain_id] }))
            .await?;
        let list = get
            .get("list")
            .and_then(Value::as_array)
            .ok_or_else(|| StalwartError::InvalidResponse("Domain/get has no list".to_owned()))?;
        let Some(domain) = list.first() else {
            return Ok(None);
        };
        parse_domain(domain).map(Some)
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

    /// List DKIM signatures for one domain without requesting private keys.
    pub async fn list_dkim_signatures(
        &self,
        domain_id: &str,
    ) -> Result<Vec<DkimSignatureInfo>, StalwartError> {
        let query = self.call("x:DkimSignature/query", json!({})).await?;
        let ids = extract_ids(&query, "DkimSignature/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let get = self
            .call(
                "x:DkimSignature/get",
                json!({
                    "ids": ids,
                    "properties": ["id", "selector", "stage", "@type", "domainId", "createdAt"]
                }),
            )
            .await?;
        let list = get.get("list").and_then(Value::as_array).ok_or_else(|| {
            StalwartError::InvalidResponse("DkimSignature/get has no list".to_owned())
        })?;
        list.iter()
            .filter(|value| value.get("domainId").and_then(Value::as_str) == Some(domain_id))
            .map(parse_dkim_signature)
            .collect()
    }

    /// Create a new active DKIM signature for a domain.
    pub async fn create_dkim_signature(
        &self,
        domain_id: &str,
        key_type: &str,
        selector: &str,
        private_key_pem: &str,
    ) -> Result<DkimSignatureInfo, StalwartError> {
        let payload = self
            .call(
                "x:DkimSignature/set",
                json!({
                    "create": {
                        "dkim1": {
                            "@type": key_type,
                            "domainId": domain_id,
                            "selector": selector,
                            "privateKey": {
                                "@type": "Text",
                                "secret": private_key_pem
                            }
                        }
                    }
                }),
            )
            .await?;
        if let Some(error) = set_error(&payload, "dkim1") {
            return Err(error);
        }
        let id = created_id(&payload, "dkim1", "DkimSignature/set")?;
        Ok(DkimSignatureInfo {
            id,
            selector: selector.to_owned(),
            key_type: key_type.to_owned(),
            stage: "active".to_owned(),
            created_at: None,
        })
    }

    /// Move one or more DKIM signatures to a lifecycle stage.
    pub async fn update_dkim_stage(
        &self,
        ids: &[String],
        stage: &str,
    ) -> Result<(), StalwartError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut update = serde_json::Map::new();
        for id in ids {
            update.insert(id.clone(), json!({ "stage": stage }));
        }
        let payload = self
            .call("x:DkimSignature/set", json!({ "update": update }))
            .await?;
        for id in ids {
            check_update_result(&payload, id, "DkimSignature/set")?;
        }
        Ok(())
    }

    /// Delete DKIM signatures by id.
    pub async fn destroy_dkim_signatures(&self, ids: &[String]) -> Result<(), StalwartError> {
        if ids.is_empty() {
            return Ok(());
        }
        let payload = self
            .call("x:DkimSignature/set", json!({ "destroy": ids }))
            .await?;
        if let Some(errors) = payload.get("notDestroyed").and_then(Value::as_object) {
            for id in ids {
                if let Some(error) = errors.get(id)
                    && error.get("type").and_then(Value::as_str) != Some("notFound")
                {
                    return Err(rejected_error(error));
                }
            }
        }
        let destroyed = payload
            .get("destroyed")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for id in ids {
            let listed = destroyed
                .iter()
                .any(|value| value.as_str() == Some(id.as_str()));
            let not_found = payload
                .get("notDestroyed")
                .and_then(|value| value.get(id))
                .and_then(|error| error.get("type"))
                .and_then(Value::as_str)
                == Some("notFound");
            if !listed && !not_found {
                return Err(StalwartError::InvalidResponse(
                    "DkimSignature/set did not confirm deletion".to_owned(),
                ));
            }
        }
        Ok(())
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
            "quotas": {
                "maxDiskQuota": mailbox.quota_bytes,
                "maxAppPasswords": 100
            },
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

    /// Find a user mailbox by its full email address.
    pub async fn find_mailbox_by_email(
        &self,
        email: &str,
    ) -> Result<Option<Mailbox>, StalwartError> {
        Ok(self
            .list_mailboxes()
            .await?
            .into_iter()
            .find(|mailbox| mailbox.email.eq_ignore_ascii_case(email)))
    }

    /// Fetch a user mailbox by its Stalwart account id.
    pub async fn get_mailbox(&self, id: &str) -> Result<Option<Mailbox>, StalwartError> {
        let Some(account) = self.get_account(id).await? else {
            return Ok(None);
        };
        Ok(parse_mailbox(&account))
    }

    /// Check a mailbox's password without exposing it to Stalwart's bearer client.
    pub async fn verify_mailbox_password(
        &self,
        email: &str,
        password: &str,
    ) -> Result<bool, StalwartError> {
        let response = self
            .http
            .get(format!("{}/jmap/session", self.base_url))
            .basic_auth(email, Some(password))
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| StalwartError::Transport(error.to_string()))?;
        let status = response.status();
        if status.is_success() {
            Ok(true)
        } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            Ok(false)
        } else {
            Err(StalwartError::Http(status.as_u16()))
        }
    }

    /// Update a mailbox's display name (Stalwart description field).
    pub async fn update_mailbox_description(
        &self,
        id: &str,
        description: Option<&str>,
    ) -> Result<Mailbox, StalwartError> {
        let current = self.get_account(id).await?.ok_or_else(mailbox_not_found)?;
        if parse_mailbox(&current).is_none() {
            return Err(mailbox_not_found());
        }
        let mut patch = serde_json::Map::new();
        patch.insert("description".to_owned(), json!(description));
        let mut update = serde_json::Map::new();
        update.insert(id.to_owned(), Value::Object(patch));
        self.apply_account_patch(id, update).await?;
        let updated = self.get_account(id).await?.ok_or_else(mailbox_not_found)?;
        parse_mailbox(&updated).ok_or_else(|| {
            StalwartError::InvalidResponse("updated account is not a user mailbox".to_owned())
        })
    }

    /// Ensure a mailbox has enough app-password quota for user credentials and web sessions.
    pub async fn ensure_app_password_quota(
        &self,
        id: &str,
        minimum: u64,
    ) -> Result<(), StalwartError> {
        let Some(account) = self.get_account(id).await? else {
            return Err(mailbox_not_found());
        };
        if parse_mailbox(&account).is_none() {
            return Err(mailbox_not_found());
        }
        let current = account
            .get("quotas")
            .and_then(|quotas| quotas.get("maxAppPasswords"))
            .and_then(Value::as_u64);
        if current.is_some_and(|value| value >= minimum) {
            return Ok(());
        }
        let mut patch = serde_json::Map::new();
        patch.insert("quotas/maxAppPasswords".to_owned(), json!(minimum));
        let mut update = serde_json::Map::new();
        update.insert(id.to_owned(), Value::Object(patch));
        self.apply_account_patch(id, update).await
    }

    /// Create an app password for a mailbox and return its one-time secret.
    pub async fn create_app_password(
        &self,
        account_id: &str,
        description: &str,
        expires_at: Option<&str>,
    ) -> Result<CreatedAppPassword, StalwartError> {
        let mut credential = serde_json::Map::new();
        credential.insert("description".to_owned(), json!(description));
        credential.insert("permissions".to_owned(), json!({ "@type": "Inherit" }));
        credential.insert("allowedIps".to_owned(), json!({}));
        if let Some(expires_at) = expires_at {
            credential.insert("expiresAt".to_owned(), json!(expires_at));
        }
        let payload = self
            .call(
                "x:AppPassword/set",
                json!({
                    "accountId": account_id,
                    "create": { "a1": Value::Object(credential) }
                }),
            )
            .await?;
        if let Some(error) = set_error(&payload, "a1") {
            return Err(error);
        }
        let created = payload
            .get("created")
            .and_then(|value| value.get("a1"))
            .ok_or_else(|| {
                StalwartError::InvalidResponse(
                    "AppPassword/set returned no created entry".to_owned(),
                )
            })?;
        let id = created
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                StalwartError::InvalidResponse("created app password has no id".to_owned())
            })?
            .to_owned();
        let secret = created
            .get("secret")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                StalwartError::InvalidResponse("created app password has no secret".to_owned())
            })?
            .to_owned();
        Ok(CreatedAppPassword { id, secret })
    }

    /// List app passwords for a mailbox (secrets are never returned).
    pub async fn list_app_passwords(
        &self,
        account_id: &str,
    ) -> Result<Vec<AppPasswordInfo>, StalwartError> {
        let query = self
            .call("x:AppPassword/query", json!({ "accountId": account_id }))
            .await?;
        let ids = extract_ids(&query, "AppPassword/query")?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let get = self
            .call(
                "x:AppPassword/get",
                json!({ "accountId": account_id, "ids": ids }),
            )
            .await?;
        let list = get.get("list").and_then(Value::as_array).ok_or_else(|| {
            StalwartError::InvalidResponse("AppPassword/get has no list".to_owned())
        })?;
        let mut passwords = list
            .iter()
            .map(|value| AppPasswordInfo {
                id: value
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                description: value
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                created_at: value
                    .get("createdAt")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                expires_at: value
                    .get("expiresAt")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
            .collect::<Vec<_>>();
        passwords.sort_by(|left, right| right.created_at.cmp(&left.created_at));
        Ok(passwords)
    }

    /// Delete an app password from a mailbox.
    pub async fn delete_app_password(
        &self,
        account_id: &str,
        id: &str,
    ) -> Result<(), StalwartError> {
        let payload = self
            .call(
                "x:AppPassword/set",
                json!({ "accountId": account_id, "destroy": [id] }),
            )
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
                "AppPassword/set did not confirm deletion".to_owned(),
            ));
        }
        Ok(())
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

impl UserJmap {
    /// Call one standard JMAP method as the mailbox user.
    pub async fn call(&self, method: &str, arguments: Value) -> Result<Value, StalwartError> {
        let url = format!("{}/jmap/", self.base_url);
        let request_body = json!({
            "using": [
                JMAP_CORE,
                "urn:ietf:params:jmap:mail",
                "urn:ietf:params:jmap:submission",
                "urn:ietf:params:jmap:sieve",
                "urn:ietf:params:jmap:vacationresponse"
            ],
            "methodCalls": [[method, arguments, "c0"]]
        });
        let response = self
            .http
            .post(url)
            .basic_auth(&self.email, Some(&self.app_password))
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
            return Err(rejected_error(&payload));
        }
        if response_method != method {
            return Err(StalwartError::InvalidResponse(format!(
                "expected `{method}`, received `{response_method}`"
            )));
        }
        Ok(payload)
    }

    /// Upload a raw MIME message blob for the mailbox user.
    pub async fn upload_blob(
        &self,
        account_id: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<String, StalwartError> {
        let url = format!(
            "{}/jmap/upload/{}/",
            self.base_url,
            urlencoding::encode(account_id)
        );
        let response = self
            .http
            .post(url)
            .basic_auth(&self.email, Some(&self.app_password))
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes)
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
        let value: Value = response.json().await.map_err(|_| {
            StalwartError::InvalidResponse("upload response is not JSON".to_owned())
        })?;
        value
            .get("blobId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                StalwartError::InvalidResponse("upload response has no blobId".to_owned())
            })
    }

    /// Download an attachment blob for the mailbox user.
    pub async fn download_blob(
        &self,
        account_id: &str,
        blob_id: &str,
        name: &str,
        accept: &str,
    ) -> Result<(String, Vec<u8>), StalwartError> {
        let url = format!(
            "{}/jmap/download/{}/{}/{}?accept={}",
            self.base_url,
            urlencoding::encode(account_id),
            urlencoding::encode(blob_id),
            urlencoding::encode(name),
            urlencoding::encode(accept)
        );
        let response = self
            .http
            .get(url)
            .basic_auth(&self.email, Some(&self.app_password))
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
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| StalwartError::Transport(error.to_string()))?;
        if bytes.len() > 25 * 1024 * 1024 {
            return Err(StalwartError::InvalidResponse(
                "attachment is larger than the 25 MB download limit".to_owned(),
            ));
        }
        Ok((content_type, bytes.to_vec()))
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

fn mta_route_not_found() -> StalwartError {
    StalwartError::Rejected {
        kind: "notFound".to_owned(),
        description: Some("Stalwart relay route was not found after saving.".to_owned()),
    }
}

fn queued_message_not_found() -> StalwartError {
    StalwartError::Rejected {
        kind: "notFound".to_owned(),
        description: Some("Queued message not found.".to_owned()),
    }
}

fn parse_mta_route(value: &Value) -> Result<MtaRouteInfo, StalwartError> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("MTA route has no id".to_owned()))?
        .to_owned();
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("MTA route has no name".to_owned()))?
        .to_owned();
    let kind = value
        .get("@type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let auth = value.get("auth");
    Ok(MtaRouteInfo {
        id,
        name,
        kind,
        description: value
            .get("description")
            .and_then(Value::as_str)
            .filter(|description| !description.is_empty())
            .map(str::to_owned),
        host: value.get("host").and_then(Value::as_str).map(str::to_owned),
        port: value
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|port| u16::try_from(port).ok()),
        implicit_tls: value
            .get("implicitTls")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        auth_kind: auth
            .and_then(|auth| auth.get("@type"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        username: auth
            .and_then(|auth| auth.get("username"))
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn parse_log_entry(value: &Value) -> Result<LogEntry, StalwartError> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("log entry has no id".to_owned()))?
        .to_owned();
    let details: String = value
        .get("details")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(2_000)
        .collect();
    Ok(LogEntry {
        id,
        timestamp: value
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        level: value
            .get("level")
            .and_then(Value::as_str)
            .unwrap_or("info")
            .to_ascii_lowercase(),
        event: value
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        details,
    })
}

fn parse_queued_message(value: &Value) -> Result<QueuedMessage, StalwartError> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("queued message has no id".to_owned()))?
        .to_owned();
    let mut recipients: Vec<QueuedRecipient> = value
        .get("recipients")
        .and_then(Value::as_object)
        .map(|recipients| {
            recipients
                .iter()
                .map(|(address, recipient)| parse_queued_recipient(address, recipient))
                .collect()
        })
        .unwrap_or_default();
    recipients.sort_by(|left, right| left.address.cmp(&right.address));
    Ok(QueuedMessage {
        id,
        created_at: value
            .get("createdAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        next_retry: value
            .get("nextRetry")
            .and_then(Value::as_str)
            .map(str::to_owned),
        return_path: value
            .get("returnPath")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        size: value.get("size").and_then(Value::as_u64).unwrap_or(0),
        priority: value.get("priority").and_then(Value::as_i64).unwrap_or(0),
        recipients,
    })
}

fn parse_queued_recipient(address: &str, value: &Value) -> QueuedRecipient {
    let status_value = value.get("status").unwrap_or(value);
    let raw_status = status_value
        .get("@type")
        .and_then(Value::as_str)
        .unwrap_or("Scheduled");
    let status = match raw_status {
        "Scheduled" => "scheduled",
        "Completed" => "completed",
        "TemporaryFailure" => "temporary_failure",
        "PermanentFailure" => "permanent_failure",
        other => other,
    }
    .to_owned();
    let last_error = if matches!(status.as_str(), "temporary_failure" | "permanent_failure") {
        Some(summarize_delivery_error(status_value))
    } else {
        None
    };
    QueuedRecipient {
        address: address.to_owned(),
        status,
        retry_count: value.get("retryCount").and_then(Value::as_u64).unwrap_or(0),
        retry_due: value
            .get("retryDue")
            .and_then(Value::as_str)
            .map(str::to_owned),
        next_notify: value
            .get("notifyDue")
            .and_then(Value::as_str)
            .map(str::to_owned),
        queue_name: value
            .get("queueName")
            .and_then(Value::as_str)
            .map(str::to_owned),
        last_error,
    }
}

fn summarize_delivery_error(status: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(kind) = status.get("errorType").and_then(Value::as_str) {
        let label = match kind {
            "dnsError" => "DNS resolution failed",
            "unexpectedResponse" => "Remote server returned an unexpected response",
            "connectionError" => "Could not connect to the remote server",
            "tlsError" => "TLS handshake failed",
            "daneError" => "DANE validation failed",
            "mtaStsError" => "MTA-STS policy validation failed",
            "rateLimited" => "Delivery rate limited",
            "concurrencyLimited" => "Delivery concurrency limited",
            "io" => "Network I/O error",
            "encryptionError" => "Encryption gateway rejected the recipient",
            other => other,
        };
        parts.push(label.to_owned());
    }
    if let Some(code) = status.get("responseCode").and_then(Value::as_u64) {
        let mut response = code.to_string();
        if let Some(enhanced) = status.get("responseEnhanced").and_then(Value::as_str) {
            response.push(' ');
            response.push_str(enhanced);
        }
        if let Some(message) = status.get("responseMessage").and_then(Value::as_str) {
            response.push(' ');
            response.push_str(message);
        }
        parts.push(format!("SMTP response {response}"));
    } else if let Some(message) = status
        .get("errorMessage")
        .and_then(Value::as_str)
        .filter(|message| !message.trim().is_empty())
    {
        parts.push(message.trim().to_owned());
    }
    if let Some(hostname) = status.get("responseHostname").and_then(Value::as_str) {
        parts.push(format!("from {hostname}"));
    }
    if parts.is_empty() {
        return "Delivery failed without a detailed error.".to_owned();
    }
    let joined: String = parts
        .join("; ")
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(300)
        .collect();
    joined.split_whitespace().collect::<Vec<_>>().join(" ")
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

fn parse_dkim_signature(value: &Value) -> Result<DkimSignatureInfo, StalwartError> {
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("DKIM signature has no id".to_owned()))?
        .to_owned();
    let selector = value
        .get("selector")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("DKIM signature has no selector".to_owned()))?
        .to_owned();
    let key_type = value
        .get("@type")
        .and_then(Value::as_str)
        .ok_or_else(|| StalwartError::InvalidResponse("DKIM signature has no type".to_owned()))?
        .to_owned();
    Ok(DkimSignatureInfo {
        id,
        selector,
        key_type,
        stage: value
            .get("stage")
            .and_then(Value::as_str)
            .unwrap_or("active")
            .to_owned(),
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
    fn parses_queued_messages_with_safe_error_summaries() {
        let message = parse_queued_message(&json!({
            "id": "q1",
            "createdAt": "2026-12-26T00:00:00Z",
            "nextRetry": "2026-12-26T00:05:00Z",
            "returnPath": "alice@example.com",
            "size": 2048,
            "priority": 1,
            "recipients": {
                "bob@example.net": {
                    "retryCount": 2,
                    "retryDue": "2026-12-26T00:05:00Z",
                    "notifyDue": "2026-12-27T00:00:00Z",
                    "queueName": "remote",
                    "status": {
                        "@type": "TemporaryFailure",
                        "errorType": "unexpectedResponse",
                        "responseCode": 450,
                        "responseEnhanced": "4.2.0",
                        "responseMessage": "Try again later\nplease",
                        "responseHostname": "mx.example.net"
                    }
                },
                "carol@example.net": {
                    "retryCount": 0,
                    "status": { "@type": "Scheduled" }
                }
            }
        }))
        .unwrap();
        assert_eq!(message.id, "q1");
        assert_eq!(message.return_path, "alice@example.com");
        assert_eq!(message.recipients.len(), 2);
        assert_eq!(message.recipients[1].address, "carol@example.net");
        assert_eq!(message.recipients[1].status, "scheduled");
        assert_eq!(message.recipients[1].last_error, None);
        assert_eq!(message.recipients[0].status, "temporary_failure");
        assert_eq!(
            message.recipients[0].last_error.as_deref(),
            Some(
                "Remote server returned an unexpected response; SMTP response 450 4.2.0 Try again later please; from mx.example.net"
            )
        );
    }

    #[test]
    fn parses_mta_routes_without_exposing_secrets() {
        let route = parse_mta_route(&json!({
            "id": "r1",
            "@type": "Relay",
            "name": "dmail-relay",
            "host": "smtp.example.com",
            "port": 587,
            "implicitTls": false,
            "auth": {
                "@type": "Basic",
                "username": "relay-user",
                "secret": { "@type": "Value", "secret": "super-secret" }
            }
        }))
        .unwrap();
        assert_eq!(route.kind, "Relay");
        assert_eq!(route.host.as_deref(), Some("smtp.example.com"));
        assert_eq!(route.port, Some(587));
        assert_eq!(route.auth_kind.as_deref(), Some("Basic"));
        assert_eq!(route.username.as_deref(), Some("relay-user"));
        assert!(
            !serde_json::to_string(&route)
                .unwrap()
                .contains("super-secret")
        );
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
