//! Failure notifications for backups, disk, TLS certificates, queue buildup,
//! and Stalwart availability via admin email and/or webhook.

use std::{
    net::IpAddr,
    path::Path,
    time::{Duration, SystemTime},
};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{Row, SqlitePool};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

use crate::{
    AppState, VERSION,
    admin::require_superadmin,
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    doctor::format_rfc3339,
    error::ApiError,
};

pub(crate) const EVENT_BACKUP_FAILED: &str = "backup.failed";
pub(crate) const EVENT_DISK_LOW: &str = "disk.low";
pub(crate) const EVENT_CERTIFICATE_EXPIRING: &str = "certificate.expiring";
pub(crate) const EVENT_QUEUE_HIGH: &str = "queue.high";
pub(crate) const EVENT_SERVICE_DOWN: &str = "service.down";
pub(crate) const EVENT_TEST: &str = "test";
pub(crate) const EVENT_UPDATE_AVAILABLE: &str = "update.available";
pub(crate) const EVENT_UPDATE_SUCCESS: &str = "update.success";
pub(crate) const EVENT_UPDATE_FAILED: &str = "update.failed";

const MAX_WEBHOOK_URL_LENGTH: usize = 2048;
const MAX_EMAIL_LENGTH: usize = 254;
const MAX_SECRET_LENGTH: usize = 512;
const MAX_ERROR_LENGTH: usize = 400;
const MAX_MESSAGE_LENGTH: usize = 600;
const MAX_DATA_LENGTH: usize = 1500;
const MAX_DELIVERY_HISTORY: i64 = 25;
const DELIVERY_ATTEMPTS: usize = 3;
const RETRY_BACKOFF: [Duration; 2] = [Duration::from_millis(300), Duration::from_millis(900)];
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);
const SMTP_TIMEOUT: Duration = Duration::from_secs(12);
const MONITOR_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct StoredSettings {
    enabled: bool,
    email_enabled: bool,
    email_recipient: Option<String>,
    email_sender: Option<String>,
    webhook_enabled: bool,
    webhook_url: Option<String>,
    webhook_secret_encrypted: Option<String>,
    disk_low_percent: i64,
    certificate_expiry_days: i64,
    queue_high_threshold: i64,
    cooldown_minutes: i64,
    updated_at: Option<String>,
}

impl Default for StoredSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            email_enabled: false,
            email_recipient: None,
            email_sender: None,
            webhook_enabled: false,
            webhook_url: None,
            webhook_secret_encrypted: None,
            disk_low_percent: 10,
            certificate_expiry_days: 14,
            queue_high_threshold: 100,
            cooldown_minutes: 60,
            updated_at: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct NotificationSettingsResponse {
    enabled: bool,
    email_enabled: bool,
    email_recipient: Option<String>,
    email_sender: Option<String>,
    webhook_enabled: bool,
    webhook_url: Option<String>,
    webhook_secret_set: bool,
    disk_low_percent: i64,
    certificate_expiry_days: i64,
    queue_high_threshold: i64,
    cooldown_minutes: i64,
    updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct NotificationDeliveryItem {
    id: i64,
    event_type: String,
    channel: String,
    status: String,
    attempts: i64,
    error: Option<String>,
    created_at: String,
    finished_at: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct NotificationStateItem {
    event_type: String,
    last_notified_at: String,
    last_status: String,
    last_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct NotificationDashboardResponse {
    settings: NotificationSettingsResponse,
    deliveries: Vec<NotificationDeliveryItem>,
    states: Vec<NotificationStateItem>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateNotificationRequest {
    enabled: bool,
    email_enabled: bool,
    #[serde(default)]
    email_recipient: Option<String>,
    #[serde(default)]
    email_sender: Option<String>,
    webhook_enabled: bool,
    #[serde(default)]
    webhook_url: Option<String>,
    #[serde(default)]
    webhook_secret: Option<String>,
    disk_low_percent: i64,
    certificate_expiry_days: i64,
    queue_high_threshold: i64,
    cooldown_minutes: i64,
}

#[derive(Debug, Clone)]
struct NotificationEvent {
    kind: &'static str,
    severity: &'static str,
    title: String,
    message: String,
    data: Value,
}

#[derive(Debug, Clone, Serialize)]
struct ChannelResult {
    channel: &'static str,
    ok: bool,
    attempts: i64,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct NotificationTestResponse {
    ok: bool,
    message: String,
    results: Vec<ChannelResult>,
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    event: &'a str,
    severity: &'a str,
    title: &'a str,
    message: &'a str,
    timestamp: String,
    instance: String,
    data: &'a Value,
}

pub(crate) async fn get_notifications(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<NotificationDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    Ok(Json(load_dashboard(&state.db).await?))
}

pub(crate) async fn update_notifications(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdateNotificationRequest>, JsonRejection>,
) -> Result<Json<NotificationDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    validate_ranges(&payload)?;

    let existing = load_settings(&state.db).await?;
    let email_recipient = merge_optional(payload.email_recipient, existing.email_recipient)
        .map(|value| normalize_email(&value))
        .transpose()
        .map_err(ApiError::bad_request)?;
    let email_sender = merge_optional(payload.email_sender, existing.email_sender)
        .map(|value| normalize_email(&value))
        .transpose()
        .map_err(ApiError::bad_request)?;
    let webhook_url = merge_optional(payload.webhook_url, existing.webhook_url)
        .map(|value| normalize_webhook_url(&value))
        .transpose()
        .map_err(ApiError::bad_request)?;
    let provided_secret = payload.webhook_secret.filter(|value| !value.is_empty());
    let webhook_secret_encrypted = match provided_secret {
        Some(secret) => {
            if secret.chars().count() > MAX_SECRET_LENGTH {
                return Err(ApiError::bad_request(format!(
                    "Webhook signing secret must be at most {MAX_SECRET_LENGTH} characters."
                )));
            }
            Some(
                state
                    .master_key
                    .encrypt_secret(secret.as_bytes())
                    .map_err(|error| {
                        tracing::error!(%error, "could not encrypt webhook signing secret");
                        ApiError::internal()
                    })?,
            )
        }
        None => existing.webhook_secret_encrypted.clone(),
    };

    if payload.enabled && !payload.email_enabled && !payload.webhook_enabled {
        return Err(ApiError::bad_request(
            "Enable at least one notification channel before enabling notifications.",
        ));
    }
    if payload.email_enabled && email_recipient.is_none() {
        return Err(ApiError::bad_request(
            "Enter an administrator email address for email notifications.",
        ));
    }
    if payload.webhook_enabled && webhook_url.is_none() {
        return Err(ApiError::bad_request(
            "Enter a webhook URL for webhook notifications.",
        ));
    }

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE notification_settings
         SET enabled = ?,
             email_enabled = ?,
             email_recipient = ?,
             email_sender = ?,
             webhook_enabled = ?,
             webhook_url = ?,
             webhook_secret_encrypted = ?,
             disk_low_percent = ?,
             certificate_expiry_days = ?,
             queue_high_threshold = ?,
             cooldown_minutes = ?,
             updated_by = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(i64::from(payload.enabled))
    .bind(i64::from(payload.email_enabled))
    .bind(&email_recipient)
    .bind(&email_sender)
    .bind(i64::from(payload.webhook_enabled))
    .bind(&webhook_url)
    .bind(&webhook_secret_encrypted)
    .bind(payload.disk_low_percent)
    .bind(payload.certificate_expiry_days)
    .bind(payload.queue_high_threshold)
    .bind(payload.cooldown_minutes)
    .bind(admin.admin_id)
    .execute(&mut *transaction)
    .await?;

    let metadata = json!({
        "enabled": payload.enabled,
        "email_enabled": payload.email_enabled,
        "email_recipient": email_recipient,
        "email_sender": email_sender,
        "webhook_enabled": payload.webhook_enabled,
        "webhook_url": webhook_url,
        "webhook_secret_set": webhook_secret_encrypted.is_some(),
        "disk_low_percent": payload.disk_low_percent,
        "certificate_expiry_days": payload.certificate_expiry_days,
        "queue_high_threshold": payload.queue_high_threshold,
        "cooldown_minutes": payload.cooldown_minutes
    })
    .to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "notification.settings_updated",
            target_type: "notifications",
            target_id: "1",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        enabled = payload.enabled,
        email_enabled = payload.email_enabled,
        webhook_enabled = payload.webhook_enabled,
        "notification settings updated"
    );
    Ok(Json(load_dashboard(&state.db).await?))
}

pub(crate) async fn test_notifications(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
) -> Result<Json<NotificationTestResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let settings = load_settings(&state.db).await?;
    if !settings.email_enabled && !settings.webhook_enabled {
        return Err(ApiError::bad_request(
            "Enable and configure an email or webhook channel before testing.",
        ));
    }
    let event = NotificationEvent {
        kind: EVENT_TEST,
        severity: "info",
        title: "Dmail test notification".to_owned(),
        message: "This is a test notification from Dmail. Your notification channel is configured correctly."
            .to_owned(),
        data: json!({}),
    };
    let results = process_event(&state, &event, true).await?;
    let ok = !results.is_empty() && results.iter().all(|result| result.ok);
    let message = if ok {
        "Test notification delivered.".to_owned()
    } else {
        "One or more notification channels failed. Check the delivery history for details."
            .to_owned()
    };
    let mut transaction = state.db.begin().await?;
    let summary = results
        .iter()
        .map(|result| {
            format!(
                "{}:{}:attempts={}",
                result.channel,
                if result.ok { "success" } else { "failed" },
                result.attempts
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "notification.tested",
            target_type: "notifications",
            target_id: "test",
            result: if ok { "success" } else { "failed" },
            metadata: Some(&json!({ "channels": summary }).to_string()),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(NotificationTestResponse {
        ok,
        message,
        results,
    }))
}

/// Start the background notification monitor. It is safe to call once at startup.
pub fn spawn_notification_monitor(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(MONITOR_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = monitor_tick(&state).await {
                tracing::warn!(?error, "notification monitor tick failed");
            }
        }
    });
}

/// Run one notification monitor pass. Exposed for local diagnostics/tests.
pub async fn run_notification_monitor_tick(state: AppState) -> Result<(), ApiError> {
    monitor_tick(&state).await
}

pub(crate) fn notify_backup_failed(
    state: &AppState,
    run_id: i64,
    trigger: &str,
    target: &str,
    error: &str,
) {
    let state = state.clone();
    let error = sanitize_text(error, 300);
    let event = NotificationEvent {
        kind: EVENT_BACKUP_FAILED,
        severity: "critical",
        title: "Dmail backup failed".to_owned(),
        message: format!("Backup run #{run_id} ({trigger}, {target}) failed: {error}"),
        data: json!({
            "run_id": run_id,
            "trigger": trigger,
            "target": target,
            "error": error
        }),
    };
    tokio::spawn(async move {
        if let Err(error) = process_event(&state, &event, false).await {
            tracing::warn!(?error, "could not dispatch backup failure notification");
        }
    });
}

pub(crate) async fn notify_update_available(
    state: &AppState,
    version: &str,
    release_url: &str,
    eligible: bool,
    reason: Option<&str>,
) -> Result<bool, ApiError> {
    let message = match (eligible, reason) {
        (true, _) => format!(
            "Dmail {version} is available and eligible for an updater-managed update: {release_url}"
        ),
        (false, Some(reason)) => format!(
            "Dmail {version} is available but requires a manual update ({reason}): {release_url}"
        ),
        (false, None) => {
            format!("Dmail {version} is available but requires a manual update: {release_url}")
        }
    };
    let event = NotificationEvent {
        kind: EVENT_UPDATE_AVAILABLE,
        severity: "info",
        title: format!("Dmail {version} is available"),
        message,
        data: json!({
            "version": version,
            "release_url": release_url,
            "eligible": eligible,
            "reason": reason
        }),
    };
    let results = process_event_impl(state, &event, false, false).await?;
    Ok(!results.is_empty())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn notify_update_result(
    state: &AppState,
    run_id: i64,
    from_version: &str,
    to_version: &str,
    status: &str,
    error: Option<&str>,
    rollback_attempted: bool,
    rollback_succeeded: Option<bool>,
) -> Result<bool, ApiError> {
    let success = status == "success";
    let sanitized_error = error.map(|value| sanitize_text(value, 300));
    let title = if success {
        format!("Dmail updated to {to_version}")
    } else if status == "rolled_back" {
        format!("Dmail update to {to_version} was rolled back")
    } else {
        format!("Dmail update to {to_version} failed")
    };
    let message = if success {
        format!("Dmail was updated from {from_version} to {to_version} (run #{run_id}).")
    } else {
        let rollback = match (rollback_attempted, rollback_succeeded) {
            (true, Some(true)) => " Automatic rollback succeeded.",
            (true, Some(false)) => " Automatic rollback also failed; manual recovery is required.",
            (true, None) => " Automatic rollback was attempted.",
            (false, _) => "",
        };
        match &sanitized_error {
            Some(error) => format!(
                "Updating Dmail from {from_version} to {to_version} (run #{run_id}) failed with status `{status}`: {error}.{rollback}"
            ),
            None => format!(
                "Updating Dmail from {from_version} to {to_version} (run #{run_id}) failed with status `{status}`.{rollback}"
            ),
        }
    };
    let event = NotificationEvent {
        kind: if success {
            EVENT_UPDATE_SUCCESS
        } else {
            EVENT_UPDATE_FAILED
        },
        severity: if success { "info" } else { "critical" },
        title,
        message,
        data: json!({
            "run_id": run_id,
            "from_version": from_version,
            "to_version": to_version,
            "status": status,
            "rollback_attempted": rollback_attempted,
            "rollback_succeeded": rollback_succeeded,
            "error": sanitized_error
        }),
    };
    let results = process_event_impl(state, &event, false, false).await?;
    Ok(!results.is_empty())
}

async fn monitor_tick(state: &AppState) -> Result<(), ApiError> {
    let settings = load_settings(&state.db).await?;
    if !settings.enabled || (!settings.email_enabled && !settings.webhook_enabled) {
        return Ok(());
    }

    let disk_threshold = settings.disk_low_percent.clamp(1, 99) as u8;
    match disk_usage().await {
        Ok((used_percent, available_kb, path)) => {
            let free_percent = 100_u8.saturating_sub(used_percent);
            if free_percent <= disk_threshold {
                let event = NotificationEvent {
                    kind: EVENT_DISK_LOW,
                    severity: if free_percent <= disk_threshold / 2 {
                        "critical"
                    } else {
                        "warning"
                    },
                    title: "Dmail host disk space is low".to_owned(),
                    message: format!(
                        "Disk usage on {path} is {used_percent}% ({free_percent}% free, {} GiB available); the configured free-space threshold is {disk_threshold}%.",
                        available_kb / (1024 * 1024)
                    ),
                    data: json!({
                        "path": path,
                        "used_percent": used_percent,
                        "free_percent": free_percent,
                        "available_kib": available_kb,
                        "threshold_percent": disk_threshold
                    }),
                };
                process_event(state, &event, false).await?;
            }
        }
        Err(error) => tracing::warn!(%error, "notification disk check failed"),
    }

    if let Some(client) = state.stalwart.as_ref() {
        match client.list_queued_messages(None, 1, 0).await {
            Ok(page) => {
                let threshold = settings.queue_high_threshold.max(1) as usize;
                if page.total >= threshold {
                    let event = NotificationEvent {
                        kind: EVENT_QUEUE_HIGH,
                        severity: "warning",
                        title: "Dmail mail queue is above threshold".to_owned(),
                        message: format!(
                            "The Stalwart mail queue has {} message(s); the configured threshold is {}.",
                            page.total, threshold
                        ),
                        data: json!({
                            "queued": page.total,
                            "threshold": threshold
                        }),
                    };
                    process_event(state, &event, false).await?;
                }
            }
            Err(error) => {
                let detail = sanitize_text(&error.to_string(), 300);
                let event = NotificationEvent {
                    kind: EVENT_SERVICE_DOWN,
                    severity: "critical",
                    title: "Dmail could not reach Stalwart".to_owned(),
                    message: format!("The Stalwart management API health check failed: {detail}"),
                    data: json!({ "error": detail }),
                };
                process_event(state, &event, false).await?;
            }
        }
    }

    if let Some(host) = state
        .doctor_settings
        .mail_hostname
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
    {
        match crate::doctor::certificate_expiry_days(host).await {
            Ok((days_left, expiry)) => {
                let threshold = settings.certificate_expiry_days;
                if days_left <= threshold {
                    let expires = format_rfc3339(expiry);
                    let event = NotificationEvent {
                        kind: EVENT_CERTIFICATE_EXPIRING,
                        severity: if days_left <= 3 {
                            "critical"
                        } else {
                            "warning"
                        },
                        title: if days_left < 0 {
                            "Dmail TLS certificate has expired".to_owned()
                        } else {
                            "Dmail TLS certificate is nearing expiry".to_owned()
                        },
                        message: format!(
                            "The TLS certificate for {host}:993 expires on {expires} ({days_left} day(s) remaining); the configured threshold is {threshold} day(s)."
                        ),
                        data: json!({
                            "host": host,
                            "port": 993,
                            "days_left": days_left,
                            "expires_at": expires,
                            "threshold_days": threshold
                        }),
                    };
                    process_event(state, &event, false).await?;
                }
            }
            Err(error) => {
                tracing::debug!(%error, host, "notification certificate check skipped");
            }
        }
    }
    Ok(())
}

async fn process_event(
    state: &AppState,
    event: &NotificationEvent,
    test: bool,
) -> Result<Vec<ChannelResult>, ApiError> {
    process_event_impl(state, event, test, true).await
}

async fn process_event_impl(
    state: &AppState,
    event: &NotificationEvent,
    test: bool,
    enforce_cooldown: bool,
) -> Result<Vec<ChannelResult>, ApiError> {
    let settings = load_settings(&state.db).await?;
    if !test {
        if !settings.enabled || (!settings.email_enabled && !settings.webhook_enabled) {
            return Ok(Vec::new());
        }
        if enforce_cooldown && in_cooldown(&state.db, event.kind, settings.cooldown_minutes).await?
        {
            return Ok(Vec::new());
        }
    }
    let results = deliver_to_channels(state, &settings, event).await;
    for result in &results {
        let error = result
            .error
            .as_deref()
            .map(|value| sanitize_text(value, MAX_ERROR_LENGTH));
        if let Err(db_error) = sqlx::query(
            "INSERT INTO notification_deliveries
                (event_type, channel, status, attempts, error)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(event.kind)
        .bind(result.channel)
        .bind(if result.ok { "success" } else { "failed" })
        .bind(result.attempts)
        .bind(error)
        .execute(&state.db)
        .await
        {
            tracing::error!(%db_error, event = event.kind, channel = result.channel, "could not record notification delivery");
        }
    }
    if !test && !results.is_empty() {
        let any_ok = results.iter().any(|result| result.ok);
        let first_error = results
            .iter()
            .find_map(|result| result.error.as_deref())
            .map(|value| sanitize_text(value, MAX_ERROR_LENGTH));
        sqlx::query(
            "INSERT INTO notification_states
                (event_type, last_notified_at, last_status, last_error, updated_at)
             VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ?, ?,
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
             ON CONFLICT(event_type) DO UPDATE SET
                 last_notified_at = excluded.last_notified_at,
                 last_status = excluded.last_status,
                 last_error = excluded.last_error,
                 updated_at = excluded.updated_at",
        )
        .bind(event.kind)
        .bind(if any_ok { "success" } else { "failed" })
        .bind(first_error)
        .execute(&state.db)
        .await?;
    }
    Ok(results)
}

async fn deliver_to_channels(
    state: &AppState,
    settings: &StoredSettings,
    event: &NotificationEvent,
) -> Vec<ChannelResult> {
    let mut results = Vec::new();
    if settings.webhook_enabled {
        let result = match settings.webhook_url.clone() {
            Some(url) => {
                let secret = settings
                    .webhook_secret_encrypted
                    .as_deref()
                    .and_then(|encrypted| {
                        state
                            .master_key
                            .decrypt_secret(encrypted)
                            .ok()
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                    });
                deliver_webhook(state, &url, secret.as_deref(), event).await
            }
            None => failed_result("webhook", 0, "Webhook URL is not configured."),
        };
        results.push(result);
    }
    if settings.email_enabled {
        let result = match settings.email_recipient.clone() {
            Some(recipient) => deliver_email(state, settings, &recipient, event).await,
            None => failed_result("email", 0, "Email recipient is not configured."),
        };
        results.push(result);
    }
    results
}

fn failed_result(
    channel: &'static str,
    attempts: i64,
    message: impl Into<String>,
) -> ChannelResult {
    ChannelResult {
        channel,
        ok: false,
        attempts,
        error: Some(sanitize_text(&message.into(), MAX_ERROR_LENGTH)),
    }
}

async fn deliver_webhook(
    state: &AppState,
    url: &str,
    secret: Option<&str>,
    event: &NotificationEvent,
) -> ChannelResult {
    let instance = state
        .doctor_settings
        .mail_hostname
        .clone()
        .unwrap_or_else(|| "dmail".to_owned());
    let payload = WebhookPayload {
        event: event.kind,
        severity: event.severity,
        title: &event.title,
        message: &sanitize_text(&event.message, MAX_MESSAGE_LENGTH),
        timestamp: format_rfc3339(SystemTime::now()),
        instance,
        data: &event.data,
    };
    let body = match serde_json::to_string(&payload) {
        Ok(body) => body,
        Err(error) => {
            return failed_result(
                "webhook",
                0,
                format!("Could not serialize payload: {error}"),
            );
        }
    };
    let signature = secret.map(|secret| {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
        mac.update(body.as_bytes());
        format!("sha256={}", HEXLOWER.encode(&mac.finalize().into_bytes()))
    });
    let client = match Client::builder()
        .timeout(WEBHOOK_TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .user_agent(format!("Dmail/{VERSION}"))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            return failed_result(
                "webhook",
                0,
                format!("Could not create HTTP client: {error}"),
            );
        }
    };

    let mut attempts = 0_i64;
    let mut last_error = String::new();
    for attempt in 1..=DELIVERY_ATTEMPTS {
        attempts = attempt as i64;
        match attempt_webhook(&client, url, signature.as_deref(), event.kind, &body).await {
            Ok(()) => {
                return ChannelResult {
                    channel: "webhook",
                    ok: true,
                    attempts,
                    error: None,
                };
            }
            Err((retryable, message)) => {
                last_error = message;
                if !retryable || attempt == DELIVERY_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(RETRY_BACKOFF[attempt - 1]).await;
            }
        }
    }
    failed_result("webhook", attempts, last_error)
}

async fn attempt_webhook(
    client: &Client,
    url: &str,
    signature: Option<&str>,
    event_type: &str,
    body: &str,
) -> Result<(), (bool, String)> {
    let mut request = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-Dmail-Event", event_type)
        .body(body.to_owned());
    if let Some(signature) = signature {
        request = request.header("X-Dmail-Signature", signature);
    }
    let response = request.send().await.map_err(|error| {
        (
            true,
            format!(
                "Webhook request failed: {}",
                sanitize_text(&error.to_string(), 240)
            ),
        )
    })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let code = status.as_u16();
    let message = if status.is_redirection() {
        format!("Webhook returned redirect HTTP {code}; redirects are not followed.")
    } else {
        format!("Webhook returned HTTP {code}.")
    };
    let retryable = status.is_server_error() || code == 429;
    Err((retryable, message))
}

async fn deliver_email(
    state: &AppState,
    settings: &StoredSettings,
    recipient: &str,
    event: &NotificationEvent,
) -> ChannelResult {
    let sender = settings
        .email_sender
        .clone()
        .unwrap_or_else(|| default_sender(state));
    let mut attempts = 0_i64;
    let mut last_error = String::new();
    for attempt in 1..=DELIVERY_ATTEMPTS {
        attempts = attempt as i64;
        match attempt_email(state, &sender, recipient, event).await {
            Ok(()) => {
                return ChannelResult {
                    channel: "email",
                    ok: true,
                    attempts,
                    error: None,
                };
            }
            Err((retryable, message)) => {
                last_error = message;
                if !retryable || attempt == DELIVERY_ATTEMPTS {
                    break;
                }
                tokio::time::sleep(RETRY_BACKOFF[attempt - 1]).await;
            }
        }
    }
    failed_result("email", attempts, last_error)
}

fn default_sender(state: &AppState) -> String {
    let hostname = state
        .doctor_settings
        .mail_hostname
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("localhost");
    let candidate = format!("dmail-notifications@{hostname}");
    if is_valid_email(&candidate) {
        candidate
    } else {
        "dmail-notifications@localhost".to_owned()
    }
}

async fn attempt_email(
    state: &AppState,
    sender: &str,
    recipient: &str,
    event: &NotificationEvent,
) -> Result<(), (bool, String)> {
    let timeout_result = timeout(SMTP_TIMEOUT, async {
        smtp_send(state, sender, recipient, event).await
    })
    .await;
    match timeout_result {
        Ok(result) => result,
        Err(_) => Err((true, "SMTP notification timed out.".to_owned())),
    }
}

async fn smtp_send(
    state: &AppState,
    sender: &str,
    recipient: &str,
    event: &NotificationEvent,
) -> Result<(), (bool, String)> {
    let stream = TcpStream::connect((
        state.notification_smtp_host.as_ref(),
        state.notification_smtp_port,
    ))
    .await
    .map_err(|error| {
        (
            true,
            format!("Could not connect to notification SMTP host: {error}"),
        )
    })?;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    expect_smtp_code(&mut reader, &[220]).await?;
    let ehlo = state
        .doctor_settings
        .mail_hostname
        .clone()
        .unwrap_or_else(|| "localhost".to_owned());
    let ehlo = sanitize_line(&ehlo);
    write_smtp(&mut writer, &format!("EHLO {ehlo}")).await?;
    expect_smtp_code(&mut reader, &[250]).await?;
    write_smtp(&mut writer, &format!("MAIL FROM:<{sender}>")).await?;
    expect_smtp_code(&mut reader, &[250]).await?;
    write_smtp(&mut writer, &format!("RCPT TO:<{recipient}>")).await?;
    expect_smtp_code(&mut reader, &[250, 251]).await?;
    write_smtp(&mut writer, "DATA").await?;
    expect_smtp_code(&mut reader, &[354]).await?;

    let message = render_email_message(state, sender, recipient, event);
    let mut data = String::new();
    for line in message
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
    {
        if line.starts_with('.') {
            data.push('.');
        }
        data.push_str(line);
        data.push_str("\r\n");
    }
    data.push_str(".\r\n");
    writer.write_all(data.as_bytes()).await.map_err(|error| {
        (
            true,
            format!("Could not write notification message to SMTP: {error}"),
        )
    })?;
    writer.flush().await.map_err(|error| {
        (
            true,
            format!("Could not flush notification message to SMTP: {error}"),
        )
    })?;
    expect_smtp_code(&mut reader, &[250]).await?;
    let _ = write_smtp(&mut writer, "QUIT").await;
    Ok(())
}

fn render_email_message(
    state: &AppState,
    sender: &str,
    recipient: &str,
    event: &NotificationEvent,
) -> String {
    let instance = state
        .doctor_settings
        .mail_hostname
        .clone()
        .unwrap_or_else(|| "dmail".to_owned());
    let timestamp = format_rfc3339(SystemTime::now());
    let message_id = crate::crypto::generate_token()
        .map(|token| format!("<{token}@dmail>"))
        .unwrap_or_else(|_| "<notification@dmail>".to_owned());
    let title = sanitize_line(&event.title);
    let message = sanitize_text(&event.message, MAX_MESSAGE_LENGTH);
    let data = serde_json::to_string_pretty(&event.data).unwrap_or_else(|_| "{}".to_owned());
    let data = sanitize_text(&data, MAX_DATA_LENGTH);
    format!(
        "From: Dmail Notifications <{sender}>\r\n\
         To: <{recipient}>\r\n\
         Subject: [Dmail] {title}\r\n\
         Date: {timestamp}\r\n\
         Message-ID: {message_id}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         Auto-Submitted: auto-generated\r\n\
         X-Dmail-Event: {}\r\n\
         X-Dmail-Severity: {}\r\n\
         \r\n\
         Dmail notification ({})\r\n\
         Event: {}\r\n\
         Title: {title}\r\n\
         Message: {message}\r\n\
         Instance: {instance}\r\n\
         Time: {timestamp}\r\n\
         \r\n\
         Details:\r\n{data}\r\n",
        event.kind, event.severity, event.severity, event.kind
    )
}

async fn write_smtp(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    line: &str,
) -> Result<(), (bool, String)> {
    writer
        .write_all(format!("{line}\r\n").as_bytes())
        .await
        .map_err(|error| (true, format!("Could not write SMTP command: {error}")))?;
    writer
        .flush()
        .await
        .map_err(|error| (true, format!("Could not flush SMTP command: {error}")))
}

async fn expect_smtp_code(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    expected: &[u16],
) -> Result<(), (bool, String)> {
    let (code, text) = read_smtp_response(reader).await?;
    if expected.contains(&code) {
        Ok(())
    } else {
        let retryable = code < 500;
        Err((
            retryable,
            format!(
                "Notification SMTP server returned {code}: {}",
                sanitize_line(&text)
            ),
        ))
    }
}

async fn read_smtp_response(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<(u16, String), (bool, String)> {
    let mut text = String::new();
    for _ in 0..100 {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|error| (true, format!("Could not read SMTP response: {error}")))?;
        if read == 0 {
            return Err((
                true,
                "Notification SMTP connection closed unexpectedly.".to_owned(),
            ));
        }
        text.push_str(&line);
        if text.len() > 16 * 1024 {
            return Err((
                false,
                "Notification SMTP response was too large.".to_owned(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some(code) = trimmed
            .get(0..3)
            .and_then(|value| value.parse::<u16>().ok())
        else {
            return Err((
                false,
                "Notification SMTP server returned an invalid response.".to_owned(),
            ));
        };
        if trimmed.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        return Ok((code, text.trim().to_owned()));
    }
    Err((
        false,
        "Notification SMTP response had too many lines.".to_owned(),
    ))
}

async fn disk_usage() -> Result<(u8, u64, &'static str), String> {
    let path = if Path::new("/data").is_dir() {
        "/data"
    } else {
        "/"
    };
    let output = timeout(
        Duration::from_secs(3),
        Command::new("df").args(["-Pk", path]).output(),
    )
    .await
    .map_err(|_| "df timed out".to_owned())?
    .map_err(|error| format!("df could not run: {error}"))?;
    if !output.status.success() {
        return Err("df failed".to_owned());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| "df returned no output".to_owned())?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 6 {
        return Err("df output was incomplete".to_owned());
    }
    let used_percent = fields[4]
        .trim_end_matches('%')
        .parse::<u8>()
        .map_err(|_| "df used percentage could not be parsed".to_owned())?;
    let available_kb = fields[3]
        .parse::<u64>()
        .map_err(|_| "df available space could not be parsed".to_owned())?;
    Ok((used_percent, available_kb, path))
}

async fn in_cooldown(
    db: &SqlitePool,
    event_type: &str,
    cooldown_minutes: i64,
) -> Result<bool, sqlx::Error> {
    let allowed = sqlx::query_scalar::<_, i64>(
        "SELECT CASE
            WHEN (julianday('now') - julianday(last_notified_at)) * 1440.0 >= ? THEN 1
            ELSE 0
         END
         FROM notification_states WHERE event_type = ?",
    )
    .bind(cooldown_minutes)
    .bind(event_type)
    .fetch_optional(db)
    .await?;
    Ok(allowed == Some(0))
}

async fn load_settings(db: &SqlitePool) -> Result<StoredSettings, sqlx::Error> {
    let row = sqlx::query(
        "SELECT enabled, email_enabled, email_recipient, email_sender,
                webhook_enabled, webhook_url, webhook_secret_encrypted,
                disk_low_percent, certificate_expiry_days, queue_high_threshold,
                cooldown_minutes, updated_at
         FROM notification_settings WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(StoredSettings::default());
    };
    Ok(StoredSettings {
        enabled: row.try_get::<i64, _>("enabled")? != 0,
        email_enabled: row.try_get::<i64, _>("email_enabled")? != 0,
        email_recipient: row.try_get("email_recipient")?,
        email_sender: row.try_get("email_sender")?,
        webhook_enabled: row.try_get::<i64, _>("webhook_enabled")? != 0,
        webhook_url: row.try_get("webhook_url")?,
        webhook_secret_encrypted: row.try_get("webhook_secret_encrypted")?,
        disk_low_percent: row.try_get("disk_low_percent")?,
        certificate_expiry_days: row.try_get("certificate_expiry_days")?,
        queue_high_threshold: row.try_get("queue_high_threshold")?,
        cooldown_minutes: row.try_get("cooldown_minutes")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn settings_response(settings: StoredSettings) -> NotificationSettingsResponse {
    NotificationSettingsResponse {
        enabled: settings.enabled,
        email_enabled: settings.email_enabled,
        email_recipient: settings.email_recipient,
        email_sender: settings.email_sender,
        webhook_enabled: settings.webhook_enabled,
        webhook_url: settings.webhook_url,
        webhook_secret_set: settings.webhook_secret_encrypted.is_some(),
        disk_low_percent: settings.disk_low_percent,
        certificate_expiry_days: settings.certificate_expiry_days,
        queue_high_threshold: settings.queue_high_threshold,
        cooldown_minutes: settings.cooldown_minutes,
        updated_at: settings.updated_at,
    }
}

async fn load_dashboard(db: &SqlitePool) -> Result<NotificationDashboardResponse, ApiError> {
    let settings = load_settings(db).await?;
    let rows = sqlx::query(
        "SELECT id, event_type, channel, status, attempts, error, created_at, finished_at
         FROM notification_deliveries
         ORDER BY id DESC LIMIT ?",
    )
    .bind(MAX_DELIVERY_HISTORY)
    .fetch_all(db)
    .await?;
    let mut deliveries = Vec::with_capacity(rows.len());
    for row in rows {
        deliveries.push(NotificationDeliveryItem {
            id: row.try_get("id")?,
            event_type: row.try_get("event_type")?,
            channel: row.try_get("channel")?,
            status: row.try_get("status")?,
            attempts: row.try_get("attempts")?,
            error: row.try_get("error")?,
            created_at: row.try_get("created_at")?,
            finished_at: row.try_get("finished_at")?,
        });
    }
    let state_rows = sqlx::query(
        "SELECT event_type, last_notified_at, last_status, last_error
         FROM notification_states ORDER BY event_type",
    )
    .fetch_all(db)
    .await?;
    let mut states = Vec::with_capacity(state_rows.len());
    for row in state_rows {
        states.push(NotificationStateItem {
            event_type: row.try_get("event_type")?,
            last_notified_at: row.try_get("last_notified_at")?,
            last_status: row.try_get("last_status")?,
            last_error: row.try_get("last_error")?,
        });
    }
    Ok(NotificationDashboardResponse {
        settings: settings_response(settings),
        deliveries,
        states,
    })
}

fn validate_ranges(payload: &UpdateNotificationRequest) -> Result<(), ApiError> {
    for (label, value, minimum, maximum) in [
        (
            "Low disk free-space threshold",
            payload.disk_low_percent,
            1,
            99,
        ),
        (
            "Certificate expiry threshold",
            payload.certificate_expiry_days,
            1,
            90,
        ),
        (
            "Mail queue threshold",
            payload.queue_high_threshold,
            1,
            100_000,
        ),
        ("Notification cooldown", payload.cooldown_minutes, 1, 1440),
    ] {
        if !(minimum..=maximum).contains(&value) {
            return Err(ApiError::bad_request(format!(
                "{label} must be between {minimum} and {maximum}."
            )));
        }
    }
    Ok(())
}

fn merge_optional(incoming: Option<String>, existing: Option<String>) -> Option<String> {
    match incoming {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => existing,
    }
}

fn normalize_email(raw: &str) -> Result<String, String> {
    let email = raw.trim().to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Err("Enter a valid email address.".to_owned());
    }
    Ok(email)
}

fn is_valid_email(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_EMAIL_LENGTH || value.contains(char::is_whitespace) {
        return false;
    }
    if value.chars().any(char::is_control) {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn normalize_webhook_url(raw: &str) -> Result<String, String> {
    let url_text = raw.trim();
    if url_text.is_empty() || url_text.chars().count() > MAX_WEBHOOK_URL_LENGTH {
        return Err(format!(
            "Webhook URL must be between 1 and {MAX_WEBHOOK_URL_LENGTH} characters."
        ));
    }
    if url_text.chars().any(char::is_control) || url_text.contains(char::is_whitespace) {
        return Err("Webhook URL must not contain spaces or control characters.".to_owned());
    }
    let url = Url::parse(url_text).map_err(|_| "Webhook URL is invalid.".to_owned())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Webhook URL must use http or https.".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Webhook URL must not contain credentials.".to_owned());
    }
    if url.fragment().is_some() {
        return Err("Webhook URL must not contain a fragment.".to_owned());
    }
    let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
        return Err("Webhook URL must include a hostname.".to_owned());
    };
    let host_for_ip = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_for_ip.parse::<IpAddr>() {
        let forbidden = match ip {
            IpAddr::V4(ip) => {
                ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast()
            }
            IpAddr::V6(ip) => {
                ip.is_unspecified() || ip.is_multicast() || (ip.segments()[0] & 0xffc0) == 0xfe80
            }
        };
        if forbidden {
            return Err("Webhook URL host is not allowed.".to_owned());
        }
    }
    Ok(url_text.to_owned())
}

fn sanitize_text(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() && character != '\n' && character != '\t' {
                ' '
            } else {
                character
            }
        })
        .take(max_chars)
        .collect()
}

fn sanitize_line(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(160)
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_webhook_urls_and_blocks_dangerous_hosts() {
        assert_eq!(
            normalize_webhook_url(" https://hooks.example.test/dmail?x=1 ").unwrap(),
            "https://hooks.example.test/dmail?x=1"
        );
        assert!(normalize_webhook_url("http://127.0.0.1:9000/hook").is_ok());
        assert!(normalize_webhook_url("http://[::1]/hook").is_ok());
        for invalid in [
            "ftp://example.test/hook",
            "https://user:pass@example.test/hook",
            "https://example.test/hook#fragment",
            "http://169.254.169.254/latest/meta-data",
            "http://[fe80::1]/hook",
            "http://0.0.0.0/hook",
            "not a url",
            "",
        ] {
            assert!(
                normalize_webhook_url(invalid).is_err(),
                "expected URL to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn validates_notification_email_addresses_and_ranges() {
        assert_eq!(
            normalize_email(" Admin@Example.COM ").unwrap(),
            "admin@example.com"
        );
        assert!(normalize_email("bad@").is_err());
        assert!(normalize_email("bad@example..com").is_err());
        assert!(normalize_email("bad address@example.com").is_err());
        let base = UpdateNotificationRequest {
            enabled: false,
            email_enabled: false,
            email_recipient: None,
            email_sender: None,
            webhook_enabled: false,
            webhook_url: None,
            webhook_secret: None,
            disk_low_percent: 10,
            certificate_expiry_days: 14,
            queue_high_threshold: 100,
            cooldown_minutes: 60,
        };
        assert!(validate_ranges(&base).is_ok());
        let mut invalid = base;
        invalid.disk_low_percent = 0;
        assert!(validate_ranges(&invalid).is_err());
        invalid = UpdateNotificationRequest {
            enabled: false,
            email_enabled: false,
            email_recipient: None,
            email_sender: None,
            webhook_enabled: false,
            webhook_url: None,
            webhook_secret: None,
            disk_low_percent: 10,
            certificate_expiry_days: 14,
            queue_high_threshold: 100,
            cooldown_minutes: 60,
        };
        invalid.queue_high_threshold = 0;
        assert!(validate_ranges(&invalid).is_err());
        invalid = UpdateNotificationRequest {
            enabled: false,
            email_enabled: false,
            email_recipient: None,
            email_sender: None,
            webhook_enabled: false,
            webhook_url: None,
            webhook_secret: None,
            disk_low_percent: 10,
            certificate_expiry_days: 14,
            queue_high_threshold: 100,
            cooldown_minutes: 60,
        };
        invalid.cooldown_minutes = 1441;
        assert!(validate_ranges(&invalid).is_err());
    }

    #[test]
    fn sanitizes_header_and_error_text() {
        assert_eq!(sanitize_line("hello\r\nBcc: evil"), "hello  Bcc: evil");
        assert_eq!(sanitize_text("a\u{0000}b", 10), "a b");
        assert_eq!(sanitize_text("abcdef", 3), "abc");
    }
}
