//! Configurable anti-abuse limits enforced through Stalwart and the webmail BFF.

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
};

pub(crate) const USER_THROTTLE_DESCRIPTION: &str = "Dmail: authenticated user send rate";
pub(crate) const DOMAIN_THROTTLE_DESCRIPTION: &str = "Dmail: sender domain send rate";
const THROTTLE_PERIOD_MS: u64 = 3_600_000;
const DEFAULT_MAX_SENDS_PER_HOUR_PER_USER: i64 = 200;
const DEFAULT_MAX_SENDS_PER_HOUR_PER_DOMAIN: i64 = 1000;
const DEFAULT_MAX_RECIPIENTS: i64 = 50;
const DEFAULT_MAX_MESSAGE_SIZE_MB: i64 = 50;
const DEFAULT_MAX_ATTACHMENT_SIZE_MB: i64 = 10;
const DEFAULT_MAX_ATTACHMENTS: i64 = 10;

#[derive(Debug, Clone)]
pub(crate) struct AntiAbuseSettings {
    pub(crate) max_sends_per_hour_per_user: i64,
    pub(crate) max_sends_per_hour_per_domain: i64,
    pub(crate) max_recipients: i64,
    pub(crate) max_message_size_mb: i64,
    pub(crate) max_attachment_size_mb: i64,
    pub(crate) max_attachments: i64,
    pub(crate) updated_at: Option<String>,
}

impl Default for AntiAbuseSettings {
    fn default() -> Self {
        Self {
            max_sends_per_hour_per_user: DEFAULT_MAX_SENDS_PER_HOUR_PER_USER,
            max_sends_per_hour_per_domain: DEFAULT_MAX_SENDS_PER_HOUR_PER_DOMAIN,
            max_recipients: DEFAULT_MAX_RECIPIENTS,
            max_message_size_mb: DEFAULT_MAX_MESSAGE_SIZE_MB,
            max_attachment_size_mb: DEFAULT_MAX_ATTACHMENT_SIZE_MB,
            max_attachments: DEFAULT_MAX_ATTACHMENTS,
            updated_at: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct AntiAbuseLimits {
    pub(crate) max_recipients: usize,
    pub(crate) max_message_size_bytes: u64,
    pub(crate) max_attachment_size_bytes: u64,
    pub(crate) max_attachments: usize,
}

impl Default for AntiAbuseLimits {
    fn default() -> Self {
        Self {
            max_recipients: DEFAULT_MAX_RECIPIENTS as usize,
            max_message_size_bytes: (DEFAULT_MAX_MESSAGE_SIZE_MB as u64) * 1024 * 1024,
            max_attachment_size_bytes: (DEFAULT_MAX_ATTACHMENT_SIZE_MB as u64) * 1024 * 1024,
            max_attachments: DEFAULT_MAX_ATTACHMENTS as usize,
        }
    }
}

impl From<&AntiAbuseSettings> for AntiAbuseLimits {
    fn from(settings: &AntiAbuseSettings) -> Self {
        Self {
            max_recipients: usize::try_from(settings.max_recipients).unwrap_or(50),
            max_message_size_bytes: u64::try_from(settings.max_message_size_mb)
                .unwrap_or(50)
                .saturating_mul(1024 * 1024),
            max_attachment_size_bytes: u64::try_from(settings.max_attachment_size_mb)
                .unwrap_or(10)
                .saturating_mul(1024 * 1024),
            max_attachments: usize::try_from(settings.max_attachments).unwrap_or(10),
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct AntiAbuseResponse {
    max_sends_per_hour_per_user: i64,
    max_sends_per_hour_per_domain: i64,
    max_recipients: i64,
    max_message_size_mb: i64,
    max_attachment_size_mb: i64,
    max_attachments: i64,
    updated_at: Option<String>,
    queue_total: Option<usize>,
    queue_warning_threshold: Option<i64>,
    queue_warning: bool,
    public_registration: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateAntiAbuseRequest {
    max_sends_per_hour_per_user: i64,
    max_sends_per_hour_per_domain: i64,
    max_recipients: i64,
    max_message_size_mb: i64,
    max_attachment_size_mb: i64,
    max_attachments: i64,
}

pub(crate) async fn get_antiabuse(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<AntiAbuseResponse>, ApiError> {
    require_superadmin(&admin)?;
    let settings = load_settings(&state.db).await?;
    let queue_warning_threshold = sqlx::query_scalar::<_, i64>(
        "SELECT queue_high_threshold FROM notification_settings WHERE id = 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let queue_total = if let Some(client) = state.stalwart.as_ref() {
        client
            .list_queued_messages(None, 1, 0)
            .await
            .ok()
            .map(|page| page.total)
    } else {
        None
    };
    let queue_warning = queue_total
        .zip(queue_warning_threshold)
        .is_some_and(|(total, threshold)| i64::try_from(total).unwrap_or(i64::MAX) >= threshold);
    Ok(Json(response(
        settings,
        queue_total,
        queue_warning_threshold,
        queue_warning,
    )))
}

pub(crate) async fn update_antiabuse(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdateAntiAbuseRequest>, JsonRejection>,
) -> Result<Json<AntiAbuseResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    validate(&payload)?;
    let client = require_stalwart(&state)?;

    let max_message_size_bytes = u64::try_from(payload.max_message_size_mb)
        .unwrap_or(DEFAULT_MAX_MESSAGE_SIZE_MB as u64)
        .saturating_mul(1024 * 1024);
    let max_attachment_size_bytes = u64::try_from(payload.max_attachment_size_mb)
        .unwrap_or(DEFAULT_MAX_ATTACHMENT_SIZE_MB as u64)
        .saturating_mul(1024 * 1024);

    client
        .set_email_limits(max_message_size_bytes, max_attachment_size_bytes)
        .await
        .map_err(map_stalwart_error)?;
    client
        .set_mta_max_recipients(u64::try_from(payload.max_recipients).unwrap_or(50))
        .await
        .map_err(map_stalwart_error)?;
    client
        .set_mta_max_message_size(max_message_size_bytes)
        .await
        .map_err(map_stalwart_error)?;
    let authenticated_match = json!({ "else": "!is_empty(authenticated_as)" });
    client
        .upsert_inbound_throttle(
            USER_THROTTLE_DESCRIPTION,
            json!({ "authenticatedAs": true }),
            authenticated_match.clone(),
            u64::try_from(payload.max_sends_per_hour_per_user).unwrap_or(200),
            THROTTLE_PERIOD_MS,
        )
        .await
        .map_err(map_stalwart_error)?;
    client
        .upsert_inbound_throttle(
            DOMAIN_THROTTLE_DESCRIPTION,
            json!({ "senderDomain": true }),
            authenticated_match,
            u64::try_from(payload.max_sends_per_hour_per_domain).unwrap_or(1000),
            THROTTLE_PERIOD_MS,
        )
        .await
        .map_err(map_stalwart_error)?;
    client.reload_settings().await.map_err(map_stalwart_error)?;

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE antiabuse_settings
         SET max_sends_per_hour_per_user = ?,
             max_sends_per_hour_per_domain = ?,
             max_recipients = ?,
             max_message_size_mb = ?,
             max_attachment_size_mb = ?,
             max_attachments = ?,
             updated_by = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(payload.max_sends_per_hour_per_user)
    .bind(payload.max_sends_per_hour_per_domain)
    .bind(payload.max_recipients)
    .bind(payload.max_message_size_mb)
    .bind(payload.max_attachment_size_mb)
    .bind(payload.max_attachments)
    .bind(admin.admin_id)
    .execute(&mut *transaction)
    .await?;

    let metadata = json!({
        "max_sends_per_hour_per_user": payload.max_sends_per_hour_per_user,
        "max_sends_per_hour_per_domain": payload.max_sends_per_hour_per_domain,
        "max_recipients": payload.max_recipients,
        "max_message_size_mb": payload.max_message_size_mb,
        "max_attachment_size_mb": payload.max_attachment_size_mb,
        "max_attachments": payload.max_attachments
    })
    .to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "antiabuse.updated",
            target_type: "antiabuse",
            target_id: "1",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        max_recipients = payload.max_recipients,
        max_message_size_mb = payload.max_message_size_mb,
        max_attachment_size_mb = payload.max_attachment_size_mb,
        max_sends_per_hour_per_user = payload.max_sends_per_hour_per_user,
        max_sends_per_hour_per_domain = payload.max_sends_per_hour_per_domain,
        "anti-abuse limits updated"
    );

    let settings = load_settings(&state.db).await?;
    let queue_warning_threshold = sqlx::query_scalar::<_, i64>(
        "SELECT queue_high_threshold FROM notification_settings WHERE id = 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let queue_total = client
        .list_queued_messages(None, 1, 0)
        .await
        .ok()
        .map(|page| page.total);
    let queue_warning = queue_total
        .zip(queue_warning_threshold)
        .is_some_and(|(total, threshold)| i64::try_from(total).unwrap_or(i64::MAX) >= threshold);
    Ok(Json(response(
        settings,
        queue_total,
        queue_warning_threshold,
        queue_warning,
    )))
}

fn response(
    settings: AntiAbuseSettings,
    queue_total: Option<usize>,
    queue_warning_threshold: Option<i64>,
    queue_warning: bool,
) -> AntiAbuseResponse {
    AntiAbuseResponse {
        max_sends_per_hour_per_user: settings.max_sends_per_hour_per_user,
        max_sends_per_hour_per_domain: settings.max_sends_per_hour_per_domain,
        max_recipients: settings.max_recipients,
        max_message_size_mb: settings.max_message_size_mb,
        max_attachment_size_mb: settings.max_attachment_size_mb,
        max_attachments: settings.max_attachments,
        updated_at: settings.updated_at,
        queue_total,
        queue_warning_threshold,
        queue_warning,
        public_registration: false,
    }
}

pub(crate) async fn load_settings(db: &SqlitePool) -> Result<AntiAbuseSettings, sqlx::Error> {
    let row = sqlx::query(
        "SELECT max_sends_per_hour_per_user, max_sends_per_hour_per_domain,
                max_recipients, max_message_size_mb, max_attachment_size_mb,
                max_attachments, updated_at
         FROM antiabuse_settings WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(AntiAbuseSettings::default());
    };
    Ok(AntiAbuseSettings {
        max_sends_per_hour_per_user: row.try_get("max_sends_per_hour_per_user")?,
        max_sends_per_hour_per_domain: row.try_get("max_sends_per_hour_per_domain")?,
        max_recipients: row.try_get("max_recipients")?,
        max_message_size_mb: row.try_get("max_message_size_mb")?,
        max_attachment_size_mb: row.try_get("max_attachment_size_mb")?,
        max_attachments: row.try_get("max_attachments")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub(crate) async fn load_limits(db: &SqlitePool) -> Result<AntiAbuseLimits, sqlx::Error> {
    let settings = load_settings(db).await?;
    Ok(AntiAbuseLimits::from(&settings))
}

fn validate(payload: &UpdateAntiAbuseRequest) -> Result<(), ApiError> {
    for (label, value, minimum, maximum) in [
        (
            "Sends per hour per user",
            payload.max_sends_per_hour_per_user,
            1,
            100_000,
        ),
        (
            "Sends per hour per domain",
            payload.max_sends_per_hour_per_domain,
            1,
            100_000,
        ),
        (
            "Maximum recipients per message",
            payload.max_recipients,
            1,
            1000,
        ),
        (
            "Maximum message size (MB)",
            payload.max_message_size_mb,
            1,
            100,
        ),
        (
            "Maximum attachment size (MB)",
            payload.max_attachment_size_mb,
            1,
            20,
        ),
        (
            "Maximum attachments per message",
            payload.max_attachments,
            1,
            50,
        ),
    ] {
        if !(minimum..=maximum).contains(&value) {
            return Err(ApiError::bad_request(format!(
                "{label} must be between {minimum} and {maximum}."
            )));
        }
    }
    if payload.max_attachment_size_mb > payload.max_message_size_mb {
        return Err(ApiError::bad_request(
            "Maximum attachment size cannot exceed the maximum message size.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_request() -> UpdateAntiAbuseRequest {
        UpdateAntiAbuseRequest {
            max_sends_per_hour_per_user: 200,
            max_sends_per_hour_per_domain: 1000,
            max_recipients: 50,
            max_message_size_mb: 50,
            max_attachment_size_mb: 10,
            max_attachments: 10,
        }
    }

    #[test]
    fn validates_antiabuse_ranges_and_attachment_message_relation() {
        assert!(validate(&valid_request()).is_ok());
        for mutate in [
            |r: &mut UpdateAntiAbuseRequest| r.max_sends_per_hour_per_user = 0,
            |r: &mut UpdateAntiAbuseRequest| r.max_sends_per_hour_per_domain = 100_001,
            |r: &mut UpdateAntiAbuseRequest| r.max_recipients = 0,
            |r: &mut UpdateAntiAbuseRequest| r.max_recipients = 1001,
            |r: &mut UpdateAntiAbuseRequest| r.max_message_size_mb = 0,
            |r: &mut UpdateAntiAbuseRequest| r.max_message_size_mb = 101,
            |r: &mut UpdateAntiAbuseRequest| r.max_attachment_size_mb = 0,
            |r: &mut UpdateAntiAbuseRequest| r.max_attachment_size_mb = 21,
            |r: &mut UpdateAntiAbuseRequest| r.max_attachments = 0,
            |r: &mut UpdateAntiAbuseRequest| r.max_attachments = 51,
            |r: &mut UpdateAntiAbuseRequest| {
                r.max_message_size_mb = 5;
                r.max_attachment_size_mb = 10;
            },
        ] {
            let mut request = valid_request();
            mutate(&mut request);
            assert!(validate(&request).is_err(), "{request:?}");
        }
    }

    #[test]
    fn converts_settings_to_byte_limits() {
        let settings = AntiAbuseSettings::default();
        let limits = AntiAbuseLimits::from(&settings);
        assert_eq!(limits.max_recipients, 50);
        assert_eq!(limits.max_attachments, 10);
        assert_eq!(limits.max_message_size_bytes, 50 * 1024 * 1024);
        assert_eq!(limits.max_attachment_size_bytes, 10 * 1024 * 1024);
    }
}
