//! Outbound mail delivery settings: direct MX delivery or an authenticated relay.

use std::net::IpAddr;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};

use crate::{
    AppState,
    admin::{map_stalwart_error, require_stalwart, require_superadmin},
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    error::ApiError,
    relay::{RelayTestConfig, RelayTls, test_relay_connection},
    stalwart::RelayRouteConfig,
};

pub(crate) const RELAY_ROUTE_NAME: &str = "dmail-relay";
const MAX_RELAY_HOST_LENGTH: usize = 253;
const MAX_RELAY_USERNAME_LENGTH: usize = 256;
const MAX_RELAY_PASSWORD_LENGTH: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundMode {
    Direct,
    Relay,
}

#[derive(Debug, Clone)]
pub(crate) struct StoredOutbound {
    pub mode: OutboundMode,
    pub host: Option<String>,
    pub port: u16,
    pub tls: RelayTls,
    pub username: Option<String>,
    pub password_encrypted: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct OutboundResponse {
    mode: OutboundMode,
    relay_host: Option<String>,
    relay_port: u16,
    relay_tls: RelayTls,
    relay_username: Option<String>,
    relay_password_set: bool,
    updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateOutboundRequest {
    mode: OutboundMode,
    relay_host: Option<String>,
    relay_port: Option<u16>,
    relay_tls: Option<RelayTls>,
    relay_username: Option<String>,
    relay_password: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct TestOutboundRequest {
    relay_host: Option<String>,
    relay_port: Option<u16>,
    relay_tls: Option<RelayTls>,
    relay_username: Option<String>,
    relay_password: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct OutboundTestResponse {
    ok: bool,
    message: String,
    tls: bool,
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    mechanism: Option<String>,
}

pub(crate) async fn load_outbound(db: &SqlitePool) -> Result<StoredOutbound, sqlx::Error> {
    let row = sqlx::query(
        "SELECT mode, relay_host, relay_port, relay_tls, relay_username,
                relay_password_encrypted, updated_at
         FROM outbound_settings WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    Ok(match row {
        Some(row) => {
            let mode = match row.try_get::<String, _>("mode")?.as_str() {
                "relay" => OutboundMode::Relay,
                _ => OutboundMode::Direct,
            };
            let tls_value = row.try_get::<String, _>("relay_tls")?;
            let tls = RelayTls::from_db(&tls_value).unwrap_or(RelayTls::Starttls);
            let port = row
                .try_get::<Option<i64>, _>("relay_port")?
                .and_then(|value| u16::try_from(value).ok())
                .unwrap_or_else(|| tls.default_port());
            StoredOutbound {
                mode,
                host: row.try_get("relay_host")?,
                port,
                tls,
                username: row.try_get("relay_username")?,
                password_encrypted: row.try_get("relay_password_encrypted")?,
                updated_at: row.try_get("updated_at")?,
            }
        }
        None => StoredOutbound {
            mode: OutboundMode::Direct,
            host: None,
            port: RelayTls::Starttls.default_port(),
            tls: RelayTls::Starttls,
            username: None,
            password_encrypted: None,
            updated_at: None,
        },
    })
}

fn response_from_stored(stored: StoredOutbound) -> OutboundResponse {
    OutboundResponse {
        mode: stored.mode,
        relay_host: stored.host,
        relay_port: stored.port,
        relay_tls: stored.tls,
        relay_username: stored.username,
        relay_password_set: stored.password_encrypted.is_some(),
        updated_at: stored.updated_at,
    }
}

pub(crate) async fn get_outbound(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<OutboundResponse>, ApiError> {
    require_superadmin(&admin)?;
    let stored = load_outbound(&state.db).await?;
    Ok(Json(response_from_stored(stored)))
}

pub(crate) async fn update_outbound(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdateOutboundRequest>, JsonRejection>,
) -> Result<Json<OutboundResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let existing = load_outbound(&state.db).await?;
    let client = require_stalwart(&state)?;

    match payload.mode {
        OutboundMode::Direct => {
            client
                .set_outbound_route_relay(None)
                .await
                .map_err(map_stalwart_error)?;
            client
                .delete_relay_route(RELAY_ROUTE_NAME)
                .await
                .map_err(map_stalwart_error)?;
            client.reload_settings().await.map_err(map_stalwart_error)?;
            let password_cleared = existing.password_encrypted.is_some();
            sqlx::query(
                "UPDATE outbound_settings
                 SET mode = 'direct', relay_password_encrypted = NULL,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), updated_by = ?
                 WHERE id = 1",
            )
            .bind(admin.admin_id)
            .execute(&state.db)
            .await?;

            let metadata = json!({
                "mode": "direct",
                "password_cleared": password_cleared
            })
            .to_string();
            let mut transaction = state.db.begin().await?;
            insert_audit(
                &mut transaction,
                AuditEntry {
                    actor_type: "admin",
                    actor_id: Some(admin.admin_id),
                    action: "outbound.updated",
                    target_type: "outbound",
                    target_id: "1",
                    result: "success",
                    metadata: Some(&metadata),
                },
            )
            .await?;
            transaction.commit().await?;
            tracing::info!(
                actor = admin.admin_id,
                mode = "direct",
                password_cleared,
                "outbound delivery configured for direct MX delivery"
            );
        }
        OutboundMode::Relay => {
            let host = normalize_relay_host(payload.relay_host.as_deref().unwrap_or(""))
                .map_err(ApiError::bad_request)?;
            let tls = payload.relay_tls.unwrap_or(RelayTls::Starttls);
            let port = payload.relay_port.unwrap_or_else(|| tls.default_port());
            if port == 0 {
                return Err(ApiError::bad_request(
                    "Relay port must be between 1 and 65535.",
                ));
            }
            let username = normalize_relay_username(payload.relay_username)?;
            let provided_password = payload
                .relay_password
                .filter(|password| !password.is_empty());
            if let Some(password) = &provided_password
                && password.chars().count() > MAX_RELAY_PASSWORD_LENGTH
            {
                return Err(ApiError::bad_request(format!(
                    "Relay password must be at most {MAX_RELAY_PASSWORD_LENGTH} characters."
                )));
            }

            let (resolved_password, encrypted_password, password_changed) = match (
                &username,
                provided_password,
            ) {
                (None, Some(_)) => {
                    return Err(ApiError::bad_request(
                        "Enter a relay username when providing a relay password.",
                    ));
                }
                (None, None) => (None, None, existing.password_encrypted.is_some()),
                (Some(_username), Some(password)) => {
                    let encrypted = state
                        .master_key
                        .encrypt_secret(password.as_bytes())
                        .map_err(|error| {
                            tracing::error!(%error, "relay password encryption failed");
                            ApiError::internal()
                        })?;
                    (Some(password), Some(encrypted), true)
                }
                (Some(username), None) => {
                    let same_endpoint = existing.host.as_deref() == Some(host.as_str())
                        && existing.port == port
                        && existing.tls == tls
                        && existing.username.as_deref() == Some(username.as_str());
                    if same_endpoint && let Some(encrypted) = existing.password_encrypted.clone() {
                        let password = state
                                .master_key
                                .decrypt_secret(&encrypted)
                                .ok()
                                .and_then(|bytes| String::from_utf8(bytes).ok())
                                .ok_or_else(|| {
                                    ApiError::conflict(
                                        "relay_secret_unreadable",
                                        "The stored relay password could not be decrypted. Re-enter the relay password to continue.",
                                    )
                                })?;
                        (Some(password), Some(encrypted), false)
                    } else {
                        return Err(ApiError::bad_request(
                            "Enter the relay password. It is required when changing the relay endpoint or username.",
                        ));
                    }
                }
            };

            client
                .upsert_relay_route(RelayRouteConfig {
                    name: RELAY_ROUTE_NAME,
                    host: &host,
                    port,
                    implicit_tls: tls == RelayTls::Implicit,
                    username: username.as_deref(),
                    password: resolved_password.as_deref(),
                })
                .await
                .map_err(map_stalwart_error)?;
            if let Err(error) = client
                .set_outbound_route_relay(Some(RELAY_ROUTE_NAME))
                .await
            {
                if existing.mode == OutboundMode::Direct {
                    let _ = client.delete_relay_route(RELAY_ROUTE_NAME).await;
                }
                return Err(map_stalwart_error(error));
            }
            if let Err(error) = client.reload_settings().await {
                if existing.mode == OutboundMode::Direct {
                    let _ = client.delete_relay_route(RELAY_ROUTE_NAME).await;
                    let _ = client.set_outbound_route_relay(None).await;
                }
                return Err(map_stalwart_error(error));
            }

            sqlx::query(
                "UPDATE outbound_settings
                 SET mode = 'relay', relay_host = ?, relay_port = ?, relay_tls = ?,
                     relay_username = ?, relay_password_encrypted = ?,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), updated_by = ?
                 WHERE id = 1",
            )
            .bind(&host)
            .bind(i64::from(port))
            .bind(tls.as_str())
            .bind(&username)
            .bind(&encrypted_password)
            .bind(admin.admin_id)
            .execute(&state.db)
            .await?;

            let metadata = json!({
                "mode": "relay",
                "host": host,
                "port": port,
                "tls": tls.as_str(),
                "auth_enabled": username.is_some(),
                "password_changed": password_changed
            })
            .to_string();
            let mut transaction = state.db.begin().await?;
            insert_audit(
                &mut transaction,
                AuditEntry {
                    actor_type: "admin",
                    actor_id: Some(admin.admin_id),
                    action: "outbound.updated",
                    target_type: "outbound",
                    target_id: "1",
                    result: "success",
                    metadata: Some(&metadata),
                },
            )
            .await?;
            transaction.commit().await?;
            tracing::info!(
                actor = admin.admin_id,
                host = %host,
                port,
                tls = tls.as_str(),
                auth_enabled = username.is_some(),
                "outbound delivery configured to use relay"
            );
        }
    }

    let stored = load_outbound(&state.db).await?;
    Ok(Json(response_from_stored(stored)))
}

pub(crate) async fn test_outbound(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<TestOutboundRequest>, JsonRejection>,
) -> Result<Json<OutboundTestResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let host = normalize_relay_host(payload.relay_host.as_deref().unwrap_or(""))
        .map_err(ApiError::bad_request)?;
    let tls = payload.relay_tls.unwrap_or(RelayTls::Starttls);
    let port = payload.relay_port.unwrap_or_else(|| tls.default_port());
    if port == 0 {
        return Err(ApiError::bad_request(
            "Relay port must be between 1 and 65535.",
        ));
    }
    let username = normalize_relay_username(payload.relay_username)?;
    let provided_password = payload
        .relay_password
        .filter(|password| !password.is_empty());
    if let Some(password) = &provided_password
        && password.chars().count() > MAX_RELAY_PASSWORD_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Relay password must be at most {MAX_RELAY_PASSWORD_LENGTH} characters."
        )));
    }

    let existing = load_outbound(&state.db).await?;
    let password = match (&username, provided_password) {
        (None, Some(_)) => {
            return Err(ApiError::bad_request(
                "Enter a relay username when providing a relay password.",
            ));
        }
        (None, None) => None,
        (Some(_), Some(password)) => Some(password),
        (Some(username), None) => {
            let same_endpoint = existing.host.as_deref() == Some(host.as_str())
                && existing.port == port
                && existing.tls == tls
                && existing.username.as_deref() == Some(username.as_str());
            if same_endpoint && let Some(encrypted) = existing.password_encrypted.as_deref() {
                let password = state
                    .master_key
                    .decrypt_secret(encrypted)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .ok_or_else(|| {
                        ApiError::conflict(
                            "relay_secret_unreadable",
                            "The stored relay password could not be decrypted. Re-enter the relay password to test.",
                        )
                    })?;
                Some(password)
            } else {
                return Err(ApiError::bad_request(
                    "Enter the relay password to test this relay endpoint.",
                ));
            }
        }
    };

    let ehlo_domain = state
        .doctor_settings
        .mail_hostname
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("localhost");
    let result = test_relay_connection(&RelayTestConfig {
        host: &host,
        port,
        tls,
        username: username.as_deref(),
        password: password.as_deref(),
        ehlo_domain,
    })
    .await;

    let response = match result {
        Ok(outcome) => {
            let message = if outcome.authenticated {
                format!(
                    "Connected to {host}:{port} with TLS and authenticated using AUTH {}.",
                    outcome.mechanism.as_deref().unwrap_or("PLAIN")
                )
            } else {
                format!(
                    "Connected to {host}:{port} with TLS. The relay did not require authentication."
                )
            };
            OutboundTestResponse {
                ok: true,
                message,
                tls: outcome.tls,
                authenticated: outcome.authenticated,
                mechanism: outcome.mechanism,
            }
        }
        Err(error) => OutboundTestResponse {
            ok: false,
            message: error.to_string(),
            tls: false,
            authenticated: false,
            mechanism: None,
        },
    };
    tracing::info!(
        actor = admin.admin_id,
        host = %host,
        port,
        tls = tls.as_str(),
        ok = response.ok,
        "outbound relay connectivity test completed"
    );
    Ok(Json(response))
}

fn normalize_relay_host(raw: &str) -> Result<String, String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("Enter a relay hostname or IP address.".to_owned());
    }
    if host.len() > MAX_RELAY_HOST_LENGTH {
        return Err(format!(
            "Relay host must be at most {MAX_RELAY_HOST_LENGTH} characters."
        ));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("Relay hostname has an invalid label.".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("Relay hostname labels cannot start or end with a hyphen.".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(
                "Relay host must be a hostname or IP address without a scheme, path, or spaces."
                    .to_owned(),
            );
        }
    }
    Ok(host)
}

fn normalize_relay_username(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let username = raw.trim();
    if username.is_empty() {
        return Ok(None);
    }
    if username.chars().count() > MAX_RELAY_USERNAME_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Relay username must be at most {MAX_RELAY_USERNAME_LENGTH} characters."
        )));
    }
    if username.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Relay username cannot contain control characters.",
        ));
    }
    Ok(Some(username.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relay_hosts_and_rejects_urls() {
        assert_eq!(
            normalize_relay_host(" SMTP.Example.COM. ").unwrap(),
            "smtp.example.com"
        );
        assert_eq!(normalize_relay_host("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(normalize_relay_host("relay").unwrap(), "relay");
        assert_eq!(normalize_relay_host("2001:db8::1").unwrap(), "2001:db8::1");
        for invalid in [
            "",
            "smtp://smtp.example.com",
            "smtp.example.com:587",
            "bad host",
            "-bad.example.com",
            "bad..example.com",
            "user@example.com",
        ] {
            assert!(
                normalize_relay_host(invalid).is_err(),
                "{invalid:?} should be rejected"
            );
        }
    }

    #[test]
    fn normalizes_relay_usernames() {
        assert_eq!(normalize_relay_username(None).unwrap(), None);
        assert_eq!(
            normalize_relay_username(Some("  ".to_owned())).unwrap(),
            None
        );
        assert_eq!(
            normalize_relay_username(Some(" relay-user ".to_owned())).unwrap(),
            Some("relay-user".to_owned())
        );
        assert!(normalize_relay_username(Some("bad\nname".to_owned())).is_err());
    }
}
