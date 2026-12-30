use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool, sqlite::SqliteRow};

use crate::{
    AppState, BUILD_COMMIT, VERSION,
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    doctor::{
        DoctorCheck, DoctorContext, DoctorReport, DoctorSummary,
        check_domain_dns as run_domain_dns_checks, format_rfc3339, run_doctor, summarize_checks,
    },
    error::ApiError,
    password::hash_password,
    setup::ValidatedAdmin,
    stalwart::{
        DkimSignatureInfo, Domain, Mailbox, MailboxChanges, MailingList, MailingListChanges,
        NewMailbox, NewMailingList, StalwartClient, StalwartError, normalize_domain_name,
        normalize_email_address, normalize_mailbox_name,
    },
};

const DEFAULT_AUDIT_LIMIT: i64 = 25;
const MAX_AUDIT_LIMIT: i64 = 100;
const MAX_AUDIT_SEARCH_CHARS: usize = 128;
const MAX_AUDIT_FILTER_CHARS: usize = 32;
const MAX_AUDIT_EXPORT_ROWS: i64 = 10_000;
const MIN_AUDIT_RETENTION_DAYS: i64 = 1;
const MAX_AUDIT_RETENTION_DAYS: i64 = 3_650;
const AUDIT_RETENTION_INTERVAL_SECS: u64 = 3_600;
const DEFAULT_MAILBOX_QUOTA_MB: u64 = 1024;
const MAX_MAILBOX_QUOTA_MB: u64 = 102_400;
const MAX_MAILBOX_PASSWORD_LENGTH: usize = 128;
const MAX_MAILBOX_DESCRIPTION_LENGTH: usize = 200;

#[derive(Debug, Serialize)]
pub(crate) struct OverviewResponse {
    version: &'static str,
    build_commit: &'static str,
    setup_completed: bool,
    stalwart_configured: bool,
    admin_count: i64,
    active_admin_count: i64,
    audit_event_count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminListItem {
    id: i64,
    email: String,
    name: String,
    role: String,
    is_active: bool,
    totp_enabled: bool,
    created_at: String,
    last_login_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminListResponse {
    items: Vec<AdminListItem>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateAdminRequest {
    name: String,
    email: String,
    password: String,
    #[serde(default = "default_role")]
    role: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuditQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    search: Option<String>,
    result: Option<String>,
    actor_type: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AuditLogItem {
    id: i64,
    actor_type: String,
    actor_id: Option<i64>,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    result: String,
    metadata: Option<String>,
    created_at: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct AuditLogResponse {
    items: Vec<AuditLogItem>,
    total: i64,
    limit: i64,
    offset: i64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuditExportQuery {
    format: Option<String>,
    search: Option<String>,
    result: Option<String>,
    actor_type: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AuditSettingsResponse {
    retention_days: i64,
    updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateAuditSettingsRequest {
    retention_days: i64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateDomainRequest {
    name: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainListResponse {
    items: Vec<Domain>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainDnsCheckResponse {
    domain_id: String,
    domain: String,
    generated_at: String,
    summary: DoctorSummary,
    checks: Vec<DoctorCheck>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DkimRotationResponse {
    domain: Domain,
    new_keys: Vec<DkimSignatureInfo>,
    retiring_keys: Vec<DkimSignatureInfo>,
    removed_keys: usize,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateMailboxRequest {
    name: String,
    domain_id: String,
    password: String,
    description: Option<String>,
    quota_mb: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailboxListResponse {
    items: Vec<Mailbox>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateMailboxRequest {
    password: Option<String>,
    quota_mb: Option<u64>,
    active: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateMailboxAliasRequest {
    name: String,
    domain_id: String,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateCatchAllRequest {
    address: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateMailingListRequest {
    name: String,
    domain_id: String,
    description: Option<String>,
    recipients: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateMailingListRequest {
    description: Option<String>,
    recipients: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailingListResponse {
    items: Vec<MailingList>,
}

pub(crate) async fn overview(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Result<Json<OverviewResponse>, ApiError> {
    let stalwart_configured = state.stalwart.is_some();
    let row = sqlx::query(
        "SELECT
            (SELECT COUNT(*) FROM admins) AS admin_count,
            (SELECT COUNT(*) FROM admins WHERE is_active = 1) AS active_admin_count,
            (SELECT COUNT(*) FROM audit_logs) AS audit_event_count,
            (SELECT setup_completed_at IS NOT NULL FROM instance_state WHERE id = 1) AS setup_completed",
    )
    .fetch_one(&state.db)
    .await?;

    Ok(Json(OverviewResponse {
        version: VERSION,
        build_commit: BUILD_COMMIT,
        setup_completed: row.try_get::<i64, _>("setup_completed")? != 0,
        stalwart_configured,
        admin_count: row.try_get("admin_count")?,
        active_admin_count: row.try_get("active_admin_count")?,
        audit_event_count: row.try_get("audit_event_count")?,
    }))
}

pub(crate) async fn list_admins(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<AdminListResponse>, ApiError> {
    require_superadmin(&admin)?;

    let rows = sqlx::query(
        "SELECT id, email, name, role, is_active,
                (totp_enabled_at IS NOT NULL) AS totp_enabled,
                created_at, last_login_at
         FROM admins
         ORDER BY id ASC",
    )
    .fetch_all(&state.db)
    .await?;

    let items = rows
        .iter()
        .map(admin_item_from_row)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Json(AdminListResponse { items }))
}

pub(crate) async fn create_admin(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<CreateAdminRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AdminListItem>), ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;

    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let role = match payload.role.as_str() {
        "admin" => "admin",
        "superadmin" => "superadmin",
        _ => {
            return Err(ApiError::bad_request(
                "Role must be either `admin` or `superadmin`.",
            ));
        }
    };

    let policy = crate::security::load_policy(&state.db).await?;
    let min_password_length = usize::try_from(policy.min_admin_password_length).unwrap_or(12);
    let validated = ValidatedAdmin::parse(
        payload.name,
        payload.email,
        payload.password,
        min_password_length,
    )?;
    let password_hash = hash_password(validated.password).await.map_err(|error| {
        tracing::error!(%error, "password hashing failed while creating admin");
        ApiError::internal()
    })?;

    let mut transaction = state.db.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO admins (email, name, password_hash, role)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(email) DO NOTHING",
    )
    .bind(&validated.email)
    .bind(&validated.name)
    .bind(&password_hash)
    .bind(role)
    .execute(&mut *transaction)
    .await?;

    if inserted.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "email_in_use",
            "An administrator with this email address already exists.",
        ));
    }

    let new_admin_id = inserted.last_insert_rowid();
    let metadata = match role {
        "superadmin" => r#"{"role":"superadmin"}"#,
        _ => r#"{"role":"admin"}"#,
    };
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "admin.created",
            target_type: "admin",
            target_id: &new_admin_id.to_string(),
            result: "success",
            metadata: Some(metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    let item = fetch_admin_item(&state.db, new_admin_id)
        .await?
        .ok_or_else(ApiError::internal)?;

    tracing::info!(
        actor = admin.admin_id,
        new_admin = new_admin_id,
        role,
        "administrator created"
    );

    Ok((StatusCode::CREATED, Json(item)))
}

pub(crate) async fn audit_logs(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
    query: Result<Query<AuditQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<AuditLogResponse>, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .clamp(1, MAX_AUDIT_LIMIT);
    let offset = query.offset.unwrap_or(0).max(0);

    let conditions = build_audit_conditions(
        query.search.as_deref(),
        query.result.as_deref(),
        query.actor_type.as_deref(),
    )?;

    let mut count_builder = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM audit_logs");
    apply_audit_conditions(&mut count_builder, &conditions);
    let total: i64 = count_builder
        .build_query_scalar::<i64>()
        .fetch_one(&state.db)
        .await?;

    let mut list_builder = QueryBuilder::<Sqlite>::new(
        "SELECT id, actor_type, actor_id, action, target_type, target_id, result, metadata, created_at
         FROM audit_logs",
    );
    apply_audit_conditions(&mut list_builder, &conditions);
    list_builder
        .push(" ORDER BY id DESC LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
    let rows = list_builder.build().fetch_all(&state.db).await?;

    let items = rows
        .iter()
        .map(|row| {
            Ok(AuditLogItem {
                id: row.try_get("id")?,
                actor_type: row.try_get("actor_type")?,
                actor_id: row.try_get("actor_id")?,
                action: row.try_get("action")?,
                target_type: row.try_get("target_type")?,
                target_id: row.try_get("target_id")?,
                result: row.try_get("result")?,
                metadata: row.try_get("metadata")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect::<Result<Vec<AuditLogItem>, sqlx::Error>>()?;

    Ok(Json(AuditLogResponse {
        items,
        total,
        limit,
        offset,
    }))
}

pub(crate) async fn export_audit_logs(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    query: Result<Query<AuditExportQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    let format = query
        .format
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("csv")
        .to_ascii_lowercase();
    if !matches!(format.as_str(), "csv" | "json") {
        return Err(ApiError::bad_request(
            "Export format must be `csv` or `json`.",
        ));
    }
    let conditions = build_audit_conditions(
        query.search.as_deref(),
        query.result.as_deref(),
        query.actor_type.as_deref(),
    )?;

    let mut count_builder = QueryBuilder::<Sqlite>::new("SELECT COUNT(*) FROM audit_logs");
    apply_audit_conditions(&mut count_builder, &conditions);
    let total: i64 = count_builder
        .build_query_scalar::<i64>()
        .fetch_one(&state.db)
        .await?;
    if total > MAX_AUDIT_EXPORT_ROWS {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "audit_export_too_large",
            format!(
                "{total} audit events match; narrow the filters to export at most {MAX_AUDIT_EXPORT_ROWS} events."
            ),
        ));
    }

    let mut list_builder = QueryBuilder::<Sqlite>::new(
        "SELECT id, actor_type, actor_id, action, target_type, target_id, result, metadata, created_at
         FROM audit_logs",
    );
    apply_audit_conditions(&mut list_builder, &conditions);
    list_builder
        .push(" ORDER BY id DESC LIMIT ")
        .push_bind(MAX_AUDIT_EXPORT_ROWS);
    let rows = list_builder.build().fetch_all(&state.db).await?;
    let items = rows
        .iter()
        .map(|row| {
            Ok(AuditLogItem {
                id: row.try_get("id")?,
                actor_type: row.try_get("actor_type")?,
                actor_id: row.try_get("actor_id")?,
                action: row.try_get("action")?,
                target_type: row.try_get("target_type")?,
                target_id: row.try_get("target_id")?,
                result: row.try_get("result")?,
                metadata: row.try_get("metadata")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect::<Result<Vec<AuditLogItem>, sqlx::Error>>()?;

    let count = items.len();
    let generated_at = format_rfc3339(SystemTime::now());
    let body = if format == "csv" {
        render_audit_csv(&items)
    } else {
        serde_json::to_string(&json!({
            "generated_at": generated_at,
            "total": total,
            "count": count,
            "items": items
        }))
        .map_err(|_| ApiError::internal())?
    };

    let filtered = query
        .search
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
        || query
            .result
            .as_deref()
            .map(str::trim)
            .is_some_and(|value| !value.is_empty())
        || query
            .actor_type
            .as_deref()
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
    let metadata = json!({
        "format": format,
        "count": count,
        "filtered": filtered
    })
    .to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "audit.exported",
            target_type: "audit_logs",
            target_id: &format,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        format = %format,
        count,
        filtered,
        "audit log exported"
    );

    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    let filename = format!("dmail-audit-{epoch_secs}.{format}");
    let content_type = if format == "csv" {
        "text/csv; charset=utf-8"
    } else {
        "application/json; charset=utf-8"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(body))
        .map_err(|_| ApiError::internal())
}

fn render_audit_csv(items: &[AuditLogItem]) -> String {
    let mut output = String::from(
        "id,created_at,actor_type,actor_id,action,target_type,target_id,result,metadata\n",
    );
    for item in items {
        let cells = [
            item.id.to_string(),
            item.created_at.clone(),
            item.actor_type.clone(),
            item.actor_id
                .map(|value| value.to_string())
                .unwrap_or_default(),
            item.action.clone(),
            item.target_type.clone().unwrap_or_default(),
            item.target_id.clone().unwrap_or_default(),
            item.result.clone(),
            item.metadata.clone().unwrap_or_default(),
        ];
        let line = cells
            .iter()
            .map(|cell| csv_escape_cell(cell))
            .collect::<Vec<_>>()
            .join(",");
        output.push_str(&line);
        output.push('\n');
    }
    output
}

fn csv_escape_cell(value: &str) -> String {
    let guarded = if value
        .chars()
        .next()
        .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub(crate) async fn get_audit_settings(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<AuditSettingsResponse>, ApiError> {
    require_superadmin(&admin)?;
    Ok(Json(load_audit_settings(&state.db).await?))
}

pub(crate) async fn update_audit_settings(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdateAuditSettingsRequest>, JsonRejection>,
) -> Result<Json<AuditSettingsResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if !(MIN_AUDIT_RETENTION_DAYS..=MAX_AUDIT_RETENTION_DAYS).contains(&payload.retention_days) {
        return Err(ApiError::bad_request(format!(
            "Audit retention must be between {MIN_AUDIT_RETENTION_DAYS} and {MAX_AUDIT_RETENTION_DAYS} days."
        )));
    }

    let cutoff = format!("-{} days", payload.retention_days);
    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE audit_settings
         SET retention_days = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(payload.retention_days)
    .execute(&mut *transaction)
    .await?;
    let deleted_events = sqlx::query(
        "DELETE FROM audit_logs
         WHERE created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
    )
    .bind(&cutoff)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    let metadata = json!({
        "retention_days": payload.retention_days,
        "deleted_events": deleted_events
    })
    .to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "audit.retention_updated",
            target_type: "audit_settings",
            target_id: "1",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        retention_days = payload.retention_days,
        deleted_events,
        "audit retention policy updated"
    );
    Ok(Json(load_audit_settings(&state.db).await?))
}

async fn load_audit_settings(db: &SqlitePool) -> Result<AuditSettingsResponse, ApiError> {
    let row = sqlx::query("SELECT retention_days, updated_at FROM audit_settings WHERE id = 1")
        .fetch_one(db)
        .await?;
    Ok(AuditSettingsResponse {
        retention_days: row.try_get("retention_days")?,
        updated_at: Some(row.try_get("updated_at")?),
    })
}

/// Delete audit events older than the configured retention window.
pub async fn run_audit_retention_tick(state: AppState) -> Result<u64, ApiError> {
    let settings = load_audit_settings(&state.db).await?;
    let cutoff = format!("-{} days", settings.retention_days);
    let deleted = sqlx::query(
        "DELETE FROM audit_logs
         WHERE created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
    )
    .bind(&cutoff)
    .execute(&state.db)
    .await?
    .rows_affected();
    if deleted > 0 {
        tracing::info!(
            deleted,
            retention_days = settings.retention_days,
            "pruned expired audit events"
        );
    }
    Ok(deleted)
}

/// Spawn the hourly audit-retention cleanup task.
pub fn spawn_audit_retention_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(AUDIT_RETENTION_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = run_audit_retention_tick(state.clone()).await {
                tracing::warn!(?error, "audit retention tick failed");
            }
        }
    });
}

fn build_audit_conditions(
    search: Option<&str>,
    result: Option<&str>,
    actor_type: Option<&str>,
) -> Result<Vec<AuditCondition>, ApiError> {
    let mut conditions: Vec<AuditCondition> = Vec::new();

    if let Some(search) = normalized_audit_filter(search, MAX_AUDIT_SEARCH_CHARS)? {
        let pattern = format!("%{}%", escape_like_pattern(&search.to_lowercase()));
        conditions.push(AuditCondition {
            sql: "(LOWER(action) LIKE ? ESCAPE '\\'
                   OR LOWER(actor_type) LIKE ? ESCAPE '\\'
                   OR LOWER(COALESCE(target_type, '')) LIKE ? ESCAPE '\\'
                   OR LOWER(COALESCE(target_id, '')) LIKE ? ESCAPE '\\'
                   OR LOWER(result) LIKE ? ESCAPE '\\'
                   OR LOWER(COALESCE(metadata, '')) LIKE ? ESCAPE '\\')",
            binds: vec![pattern; 6],
        });
    }

    if let Some(result) = normalized_audit_filter(result, MAX_AUDIT_FILTER_CHARS)? {
        let result = result.to_ascii_lowercase();
        match result.as_str() {
            "failed" => conditions.push(AuditCondition {
                sql: "result IN ('failed', 'failure')",
                binds: Vec::new(),
            }),
            "success" | "failure" => conditions.push(AuditCondition {
                sql: "result = ?",
                binds: vec![result],
            }),
            other if is_valid_audit_identifier(other) => conditions.push(AuditCondition {
                sql: "result = ?",
                binds: vec![other.to_owned()],
            }),
            _ => {
                return Err(ApiError::bad_request(
                    "Audit result filter must be a short alphanumeric value.",
                ));
            }
        }
    }

    if let Some(actor_type) = normalized_audit_filter(actor_type, MAX_AUDIT_FILTER_CHARS)? {
        let actor_type = actor_type.to_ascii_lowercase();
        if !is_valid_audit_identifier(&actor_type) {
            return Err(ApiError::bad_request(
                "Audit actor filter must be a short alphanumeric value.",
            ));
        }
        conditions.push(AuditCondition {
            sql: "actor_type = ?",
            binds: vec![actor_type],
        });
    }

    Ok(conditions)
}

struct AuditCondition {
    sql: &'static str,
    binds: Vec<String>,
}

fn apply_audit_conditions(builder: &mut QueryBuilder<Sqlite>, conditions: &[AuditCondition]) {
    if conditions.is_empty() {
        return;
    }
    builder.push(" WHERE ");
    for (index, condition) in conditions.iter().enumerate() {
        if index > 0 {
            builder.push(" AND ");
        }
        let parts: Vec<&str> = condition.sql.split('?').collect();
        builder.push(parts[0]);
        for (binding, suffix) in condition.binds.iter().zip(parts.iter().skip(1)) {
            builder.push_bind(binding.clone());
            builder.push(*suffix);
        }
    }
}

fn normalized_audit_filter(
    value: Option<&str>,
    max_chars: usize,
) -> Result<Option<String>, ApiError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if value.chars().count() > max_chars {
        return Err(ApiError::bad_request(format!(
            "Audit filter values must be at most {max_chars} characters."
        )));
    }
    Ok(Some(value.to_owned()))
}

fn is_valid_audit_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

fn escape_like_pattern(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

pub(crate) async fn list_domains(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Result<Json<DomainListResponse>, ApiError> {
    let client = require_stalwart(&state)?;
    let items = client.list_domains().await.map_err(map_stalwart_error)?;
    Ok(Json(DomainListResponse { items }))
}

pub(crate) async fn create_domain(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<CreateDomainRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Domain>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let name = normalize_domain_name(&payload.name).map_err(ApiError::bad_request)?;
    let client = require_stalwart(&state)?;
    let domain = client
        .create_domain(&name)
        .await
        .map_err(map_stalwart_error)?;

    let metadata = json!({ "name": domain.name }).to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "domain.created",
            target_type: "domain",
            target_id: &domain.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, domain_id = %domain.id, "domain created in Stalwart");

    Ok((StatusCode::CREATED, Json(domain)))
}

pub(crate) async fn check_domain_dns(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(domain_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<DomainDnsCheckResponse>, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    let domain = client
        .get_domain(&domain_id)
        .await
        .map_err(map_stalwart_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "domain_not_found",
                "Domain not found.",
            )
        })?;

    let checks = run_domain_dns_checks(&domain, &state.doctor_settings)
        .await
        .map_err(|message| {
            tracing::warn!(%message, domain_id = %domain.id, "domain DNS verification failed to start");
            ApiError::service_unavailable(
                "dns_unavailable",
                "DNS verification is not available because no usable resolver is configured.",
            )
        })?;
    let summary = summarize_checks(&checks);
    let generated_at = format_rfc3339(SystemTime::now());

    let metadata = json!({
        "domain": domain.name,
        "status": summary.status,
        "ok": summary.ok,
        "warning": summary.warning,
        "error": summary.error,
        "skipped": summary.skipped
    })
    .to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "domain.dns_checked",
            target_type: "domain",
            target_id: &domain.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        domain_id = %domain.id,
        status = %summary.status,
        "domain DNS records verified"
    );

    Ok(Json(DomainDnsCheckResponse {
        domain_id: domain.id,
        domain: domain.name,
        generated_at,
        summary,
        checks,
    }))
}

pub(crate) async fn rotate_domain_dkim(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(domain_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<DkimRotationResponse>, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    let domain = client
        .get_domain(&domain_id)
        .await
        .map_err(map_stalwart_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "domain_not_found",
                "Domain not found.",
            )
        })?;
    let existing = client
        .list_dkim_signatures(&domain.id)
        .await
        .map_err(map_stalwart_error)?;
    let key_types = dkim_rotation_key_types(&existing)
        .map_err(|message| ApiError::conflict("dkim_rotation_blocked", message))?;

    let mut generated = Vec::with_capacity(key_types.len());
    for key_type in &key_types {
        let nonce = crate::crypto::random_bytes::<4>().map_err(|error| {
            tracing::error!(%error, "could not generate DKIM selector nonce");
            dkim_key_generation_error()
        })?;
        let epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ApiError::internal())?
            .as_secs();
        let selector = new_dkim_selector(key_type, epoch_secs, nonce);
        let private_key = generate_dkim_private_key(key_type).await?;
        generated.push((*key_type, selector, private_key));
    }

    let active_ids: Vec<String> = existing
        .iter()
        .filter(|signature| signature.stage == "active")
        .map(|signature| signature.id.clone())
        .collect();

    let mut created: Vec<DkimSignatureInfo> = Vec::with_capacity(generated.len());
    for (key_type, selector, private_key) in &generated {
        match client
            .create_dkim_signature(&domain.id, key_type, selector, private_key)
            .await
        {
            Ok(info) => created.push(info),
            Err(error) => {
                let new_ids: Vec<String> = created.iter().map(|key| key.id.clone()).collect();
                if let Err(cleanup_error) = client.destroy_dkim_signatures(&new_ids).await {
                    tracing::warn!(%cleanup_error, domain_id = %domain.id, "could not clean up partially created DKIM keys");
                }
                return Err(map_stalwart_error(error));
            }
        }
    }

    if !active_ids.is_empty()
        && let Err(error) = client.update_dkim_stage(&active_ids, "retiring").await
    {
        let new_ids: Vec<String> = created.iter().map(|key| key.id.clone()).collect();
        if let Err(cleanup_error) = client.destroy_dkim_signatures(&new_ids).await {
            tracing::warn!(%cleanup_error, domain_id = %domain.id, "could not clean up DKIM keys after stage update failure");
        }
        return Err(map_stalwart_error(error));
    }

    let obsolete_ids: Vec<String> = existing
        .iter()
        .filter(|signature| matches!(signature.stage.as_str(), "retiring" | "retired"))
        .map(|signature| signature.id.clone())
        .collect();
    let mut removed_keys = 0;
    if !obsolete_ids.is_empty() {
        match client.destroy_dkim_signatures(&obsolete_ids).await {
            Ok(()) => removed_keys = obsolete_ids.len(),
            Err(error) => {
                tracing::warn!(%error, domain_id = %domain.id, "could not delete old retiring DKIM keys");
            }
        }
    }

    if let Err(error) = client.reload_settings().await {
        let _ = client.update_dkim_stage(&active_ids, "active").await;
        let new_ids: Vec<String> = created.iter().map(|key| key.id.clone()).collect();
        let _ = client.destroy_dkim_signatures(&new_ids).await;
        let _ = client.reload_settings().await;
        return Err(map_stalwart_error(error));
    }

    let refreshed_domain = client
        .get_domain(&domain.id)
        .await
        .map_err(map_stalwart_error)?
        .unwrap_or(domain);
    let mut retiring_keys: Vec<DkimSignatureInfo> = existing
        .iter()
        .filter(|signature| signature.stage == "active")
        .cloned()
        .collect();
    for key in &mut retiring_keys {
        key.stage = "retiring".to_owned();
    }

    let metadata = json!({
        "domain": refreshed_domain.name,
        "new_selectors": created.iter().map(|key| key.selector.as_str()).collect::<Vec<_>>(),
        "key_types": key_types,
        "retiring_count": retiring_keys.len(),
        "removed_count": removed_keys
    })
    .to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "domain.dkim_rotated",
            target_type: "domain",
            target_id: &refreshed_domain.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    let new_selectors: Vec<&str> = created.iter().map(|key| key.selector.as_str()).collect();
    tracing::info!(
        actor = admin.admin_id,
        domain_id = %refreshed_domain.id,
        ?new_selectors,
        retiring_count = retiring_keys.len(),
        removed_keys,
        "domain DKIM keys rotated"
    );

    Ok(Json(DkimRotationResponse {
        domain: refreshed_domain,
        new_keys: created,
        retiring_keys,
        removed_keys,
    }))
}

fn dkim_rotation_key_types(existing: &[DkimSignatureInfo]) -> Result<Vec<&'static str>, String> {
    let mut key_types = Vec::new();
    for signature in existing
        .iter()
        .filter(|signature| signature.stage == "active")
    {
        let key_type = match signature.key_type.as_str() {
            "Dkim1Ed25519Sha256" => "Dkim1Ed25519Sha256",
            "Dkim1RsaSha256" => "Dkim1RsaSha256",
            other => {
                return Err(format!(
                    "Active DKIM key `{}` uses unsupported type `{other}`. Rotate it manually in Stalwart first.",
                    signature.selector
                ));
            }
        };
        if !key_types.contains(&key_type) {
            key_types.push(key_type);
        }
    }
    if key_types.is_empty() {
        key_types.push("Dkim1Ed25519Sha256");
        key_types.push("Dkim1RsaSha256");
    }
    Ok(key_types)
}

fn new_dkim_selector(key_type: &str, epoch_secs: u64, nonce: [u8; 4]) -> String {
    let short = match key_type {
        "Dkim1Ed25519Sha256" => "ed25519",
        "Dkim1RsaSha256" => "rsa",
        _ => "key",
    };
    format!(
        "dmail-{short}-{epoch_secs}-{:02x}{:02x}{:02x}{:02x}",
        nonce[0], nonce[1], nonce[2], nonce[3]
    )
}

fn dkim_key_generation_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "dkim_key_generation_failed",
        "Could not generate a new DKIM key. Ensure openssl is available in the Dmail container.",
    )
}

async fn generate_dkim_private_key(key_type: &str) -> Result<String, ApiError> {
    let mut command = tokio::process::Command::new("openssl");
    command.arg("genpkey");
    match key_type {
        "Dkim1Ed25519Sha256" => {
            command.arg("-algorithm").arg("ED25519");
        }
        "Dkim1RsaSha256" => {
            command
                .arg("-algorithm")
                .arg("RSA")
                .arg("-pkeyopt")
                .arg("rsa_keygen_bits:2048");
        }
        _ => {
            return Err(ApiError::bad_request(
                "Unsupported DKIM key type for rotation.",
            ));
        }
    }
    command.kill_on_drop(true);
    let output = command.output().await.map_err(|error| {
        tracing::error!(%error, "could not run openssl for DKIM key generation");
        dkim_key_generation_error()
    })?;
    if !output.status.success() || output.stdout.is_empty() {
        tracing::error!(status = %output.status, "openssl DKIM key generation failed");
        return Err(dkim_key_generation_error());
    }
    let pem = String::from_utf8(output.stdout).map_err(|_| dkim_key_generation_error())?;
    const PEM_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
    const PEM_END: &str = concat!("-----END ", "PRIVATE KEY-----");
    if !pem.contains(PEM_BEGIN) || !pem.contains(PEM_END) {
        tracing::error!("openssl did not return a PKCS#8 private key");
        return Err(dkim_key_generation_error());
    }
    Ok(pem)
}

pub(crate) async fn list_mailboxes(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Result<Json<MailboxListResponse>, ApiError> {
    let client = require_stalwart(&state)?;
    let items = client.list_mailboxes().await.map_err(map_stalwart_error)?;
    Ok(Json(MailboxListResponse { items }))
}

pub(crate) async fn create_mailbox(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<CreateMailboxRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Mailbox>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let CreateMailboxRequest {
        name,
        domain_id,
        password,
        description,
        quota_mb,
    } = payload;

    let name = normalize_mailbox_name(&name).map_err(ApiError::bad_request)?;
    let domain_id = domain_id.trim().to_owned();
    if domain_id.is_empty() {
        return Err(ApiError::bad_request("Choose a domain for the mailbox."));
    }

    let policy = crate::security::load_policy(&state.db).await?;
    let min_password_length = usize::try_from(policy.min_mailbox_password_length).unwrap_or(12);
    let password_length = password.chars().count();
    if password_length < min_password_length {
        return Err(ApiError::bad_request(format!(
            "Mailbox password must be at least {min_password_length} characters."
        )));
    }
    if password_length > MAX_MAILBOX_PASSWORD_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Mailbox password must be at most {MAX_MAILBOX_PASSWORD_LENGTH} characters."
        )));
    }
    if password.chars().all(char::is_whitespace) {
        return Err(ApiError::bad_request(
            "Mailbox password cannot be only whitespace.",
        ));
    }

    let quota_mb = quota_mb.unwrap_or(DEFAULT_MAILBOX_QUOTA_MB);
    if !(1..=MAX_MAILBOX_QUOTA_MB).contains(&quota_mb) {
        return Err(ApiError::bad_request(format!(
            "Mailbox quota must be between 1 and {MAX_MAILBOX_QUOTA_MB} MB."
        )));
    }
    let quota_bytes = quota_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(ApiError::internal)?;

    let description = description
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(description) = &description
        && description.chars().count() > MAX_MAILBOX_DESCRIPTION_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Display name must be at most {MAX_MAILBOX_DESCRIPTION_LENGTH} characters."
        )));
    }

    let client = require_stalwart(&state)?;
    let mailbox = client
        .create_mailbox(NewMailbox {
            name: &name,
            domain_id: &domain_id,
            password: &password,
            description: description.as_deref(),
            quota_bytes,
        })
        .await
        .map_err(map_stalwart_error)?;

    let metadata = json!({ "email": mailbox.email }).to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailbox.created",
            target_type: "mailbox",
            target_id: &mailbox.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, mailbox_id = %mailbox.id, "mailbox created in Stalwart");

    Ok((StatusCode::CREATED, Json(mailbox)))
}

pub(crate) async fn update_mailbox(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(mailbox_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateMailboxRequest>, JsonRejection>,
) -> Result<Json<Mailbox>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let UpdateMailboxRequest {
        password,
        quota_mb,
        active,
    } = payload;

    if password.is_none() && quota_mb.is_none() && active.is_none() {
        return Err(ApiError::bad_request(
            "Choose at least one mailbox setting to update.",
        ));
    }

    let mut changed_fields = Vec::new();

    if let Some(password) = &password {
        let policy = crate::security::load_policy(&state.db).await?;
        let min_password_length = usize::try_from(policy.min_mailbox_password_length).unwrap_or(12);
        let password_length = password.chars().count();
        if password_length < min_password_length {
            return Err(ApiError::bad_request(format!(
                "Mailbox password must be at least {min_password_length} characters."
            )));
        }
        if password_length > MAX_MAILBOX_PASSWORD_LENGTH {
            return Err(ApiError::bad_request(format!(
                "Mailbox password must be at most {MAX_MAILBOX_PASSWORD_LENGTH} characters."
            )));
        }
        if password.chars().all(char::is_whitespace) {
            return Err(ApiError::bad_request(
                "Mailbox password cannot be only whitespace.",
            ));
        }
        changed_fields.push("password");
    }

    let quota_bytes = match quota_mb {
        Some(quota_mb) => {
            if !(1..=MAX_MAILBOX_QUOTA_MB).contains(&quota_mb) {
                return Err(ApiError::bad_request(format!(
                    "Mailbox quota must be between 1 and {MAX_MAILBOX_QUOTA_MB} MB."
                )));
            }
            changed_fields.push("quota");
            Some(
                quota_mb
                    .checked_mul(1024 * 1024)
                    .ok_or_else(ApiError::internal)?,
            )
        }
        None => None,
    };

    if active.is_some() {
        changed_fields.push("active");
    }

    let client = require_stalwart(&state)?;
    let mailbox = client
        .update_mailbox(
            &mailbox_id,
            MailboxChanges {
                password: password.as_deref(),
                quota_bytes,
                active,
            },
        )
        .await
        .map_err(map_stalwart_error)?;

    let metadata = json!({ "fields": changed_fields }).to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailbox.updated",
            target_type: "mailbox",
            target_id: &mailbox.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, mailbox_id = %mailbox.id, fields = ?changed_fields, "mailbox updated in Stalwart");

    Ok(Json(mailbox))
}

pub(crate) async fn delete_mailbox(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(mailbox_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    client
        .delete_mailbox(&mailbox_id)
        .await
        .map_err(map_stalwart_error)?;

    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailbox.deleted",
            target_type: "mailbox",
            target_id: &mailbox_id,
            result: "success",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, mailbox_id = %mailbox_id, "mailbox deleted in Stalwart");

    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn create_mailbox_alias(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(mailbox_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateMailboxAliasRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Mailbox>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let name = normalize_mailbox_name(&payload.name).map_err(ApiError::bad_request)?;
    let domain_id = payload.domain_id.trim().to_owned();
    if domain_id.is_empty() {
        return Err(ApiError::bad_request("Choose a domain for the alias."));
    }
    let description = payload
        .description
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(description) = &description
        && description.chars().count() > MAX_MAILBOX_DESCRIPTION_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Description must be at most {MAX_MAILBOX_DESCRIPTION_LENGTH} characters."
        )));
    }

    let client = require_stalwart(&state)?;
    let mailbox = client
        .add_mailbox_alias(&mailbox_id, &name, &domain_id, description.as_deref())
        .await
        .map_err(map_stalwart_error)?;

    let metadata = json!({ "name": name, "domain_id": domain_id }).to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailbox.alias_created",
            target_type: "mailbox",
            target_id: &mailbox.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, mailbox_id = %mailbox.id, alias = %name, "mailbox alias added in Stalwart");

    Ok((StatusCode::CREATED, Json(mailbox)))
}

pub(crate) async fn delete_mailbox_alias(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path((mailbox_id, alias_key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Mailbox>, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    let mailbox = client
        .delete_mailbox_alias(&mailbox_id, &alias_key)
        .await
        .map_err(map_stalwart_error)?;

    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailbox.alias_deleted",
            target_type: "mailbox",
            target_id: &mailbox.id,
            result: "success",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, mailbox_id = %mailbox.id, "mailbox alias removed in Stalwart");

    Ok(Json(mailbox))
}

pub(crate) async fn update_domain_catch_all(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(domain_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateCatchAllRequest>, JsonRejection>,
) -> Result<Json<Domain>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let address = payload
        .address
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .map(|value| normalize_email_address(&value))
        .transpose()
        .map_err(ApiError::bad_request)?;

    let client = require_stalwart(&state)?;
    let domain = client
        .set_domain_catch_all(&domain_id, address.as_deref())
        .await
        .map_err(map_stalwart_error)?;

    let metadata = json!({ "address": address }).to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "domain.catch_all_updated",
            target_type: "domain",
            target_id: &domain.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, domain_id = %domain.id, catch_all = address.is_some(), "domain catch-all updated in Stalwart");

    Ok(Json(domain))
}

pub(crate) async fn list_mailing_lists(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Result<Json<MailingListResponse>, ApiError> {
    let client = require_stalwart(&state)?;
    let items = client
        .list_mailing_lists()
        .await
        .map_err(map_stalwart_error)?;
    Ok(Json(MailingListResponse { items }))
}

pub(crate) async fn create_mailing_list(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<CreateMailingListRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<MailingList>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let name = normalize_mailbox_name(&payload.name).map_err(ApiError::bad_request)?;
    let domain_id = payload.domain_id.trim().to_owned();
    if domain_id.is_empty() {
        return Err(ApiError::bad_request(
            "Choose a domain for the mailing list.",
        ));
    }
    let description = normalize_optional_description(payload.description)?;
    let recipients = normalize_recipients(payload.recipients)?;

    let client = require_stalwart(&state)?;
    let list = client
        .create_mailing_list(NewMailingList {
            name: &name,
            domain_id: &domain_id,
            description: description.as_deref(),
            recipients: &recipients,
        })
        .await
        .map_err(map_stalwart_error)?;

    let metadata = json!({
        "email": list.email,
        "recipient_count": list.recipients.len()
    })
    .to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailing_list.created",
            target_type: "mailing_list",
            target_id: &list.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, list_id = %list.id, recipient_count = list.recipients.len(), "mailing list created in Stalwart");

    Ok((StatusCode::CREATED, Json(list)))
}

pub(crate) async fn update_mailing_list(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(list_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateMailingListRequest>, JsonRejection>,
) -> Result<Json<MailingList>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;

    if payload.description.is_none() && payload.recipients.is_none() {
        return Err(ApiError::bad_request(
            "Choose at least one mailing list setting to update.",
        ));
    }

    let mut changed_fields = Vec::new();
    let description = match payload.description {
        Some(raw) => {
            changed_fields.push("description");
            normalize_optional_description(Some(raw))?
        }
        None => None,
    };
    let recipients = match payload.recipients {
        Some(raw) => {
            changed_fields.push("recipients");
            Some(normalize_recipients(raw)?)
        }
        None => None,
    };
    let description_changed = changed_fields.contains(&"description");

    let client = require_stalwart(&state)?;
    let list = client
        .update_mailing_list(
            &list_id,
            MailingListChanges {
                description: description_changed.then_some(description.as_deref()),
                recipients: recipients.as_deref(),
            },
        )
        .await
        .map_err(map_stalwart_error)?;

    let metadata =
        json!({ "fields": changed_fields, "recipient_count": list.recipients.len() }).to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailing_list.updated",
            target_type: "mailing_list",
            target_id: &list.id,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, list_id = %list.id, fields = ?changed_fields, "mailing list updated in Stalwart");

    Ok(Json(list))
}

pub(crate) async fn delete_mailing_list(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(list_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    client
        .delete_mailing_list(&list_id)
        .await
        .map_err(map_stalwart_error)?;

    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "mailing_list.deleted",
            target_type: "mailing_list",
            target_id: &list_id,
            result: "success",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(actor = admin.admin_id, list_id = %list_id, "mailing list deleted in Stalwart");

    Ok(StatusCode::NO_CONTENT)
}

fn normalize_optional_description(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let description = raw
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(description) = &description
        && description.chars().count() > MAX_MAILBOX_DESCRIPTION_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Description must be at most {MAX_MAILBOX_DESCRIPTION_LENGTH} characters."
        )));
    }
    Ok(description)
}

fn normalize_recipients(raw: Vec<String>) -> Result<Vec<String>, ApiError> {
    const MAX_RECIPIENTS: usize = 100;
    let mut recipients: Vec<String> = Vec::new();
    for value in raw {
        if value.trim().is_empty() {
            continue;
        }
        let address = normalize_email_address(&value).map_err(ApiError::bad_request)?;
        if !recipients.contains(&address) {
            recipients.push(address);
        }
    }
    if recipients.is_empty() {
        return Err(ApiError::bad_request(
            "Add at least one recipient email address.",
        ));
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(ApiError::bad_request(format!(
            "A mailing list can have at most {MAX_RECIPIENTS} recipients."
        )));
    }
    Ok(recipients)
}

pub(crate) async fn doctor(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Json<DoctorReport> {
    let context = DoctorContext {
        db: Some(&state.db),
        stalwart: state.stalwart.as_ref(),
        settings: &state.doctor_settings,
        master_key: Some(state.master_key.as_ref()),
    };
    Json(run_doctor(context).await)
}

pub(crate) fn require_stalwart(state: &AppState) -> Result<&StalwartClient, ApiError> {
    state.stalwart.as_ref().ok_or_else(|| {
        ApiError::service_unavailable(
            "stalwart_not_configured",
            "The Stalwart mail engine is not configured yet. Set DMAIL_STALWART_URL and DMAIL_STALWART_TOKEN.",
        )
    })
}

pub(crate) fn map_stalwart_error(error: StalwartError) -> ApiError {
    match error {
        StalwartError::Rejected { kind, description } => {
            tracing::warn!(%kind, "Stalwart rejected a management request");
            let message = match description {
                Some(description) => {
                    let description: String = description.chars().take(300).collect();
                    format!("Stalwart rejected the request: {description}")
                }
                None => "Stalwart rejected the request.".to_owned(),
            };
            ApiError::conflict("stalwart_rejected", message)
        }
        StalwartError::Unauthorized => {
            tracing::error!("Stalwart rejected the Dmail management token");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "stalwart_unauthorized",
                "Stalwart rejected the Dmail management token. Check DMAIL_STALWART_TOKEN.",
            )
        }
        other => {
            tracing::error!(error = %other, "Stalwart management request failed");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "stalwart_unavailable",
                "The Stalwart mail engine could not be reached or returned an unexpected response.",
            )
        }
    }
}

pub(crate) fn require_superadmin(admin: &VerifiedAdmin) -> Result<(), ApiError> {
    if admin.role == "superadmin" {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "forbidden",
            "Only a superadmin can change this server setting.",
        ))
    }
}

fn default_role() -> String {
    "admin".to_owned()
}

async fn fetch_admin_item(
    pool: &SqlitePool,
    admin_id: i64,
) -> Result<Option<AdminListItem>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, email, name, role, is_active,
                (totp_enabled_at IS NOT NULL) AS totp_enabled,
                created_at, last_login_at
         FROM admins WHERE id = ?",
    )
    .bind(admin_id)
    .fetch_optional(pool)
    .await?;

    row.as_ref().map(admin_item_from_row).transpose()
}

fn admin_item_from_row(row: &SqliteRow) -> Result<AdminListItem, sqlx::Error> {
    Ok(AdminListItem {
        id: row.try_get("id")?,
        email: row.try_get("email")?,
        name: row.try_get("name")?,
        role: row.try_get("role")?,
        is_active: row.try_get::<i64, _>("is_active")? != 0,
        totp_enabled: row.try_get::<i64, _>("totp_enabled")? != 0,
        created_at: row.try_get("created_at")?,
        last_login_at: row.try_get("last_login_at")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_like_wildcards_and_escape_character() {
        assert_eq!(escape_like_pattern("100%_done\\ok"), "100\\%\\_done\\\\ok");
        assert_eq!(
            escape_like_pattern("alice@example.com"),
            "alice@example.com"
        );
    }

    #[test]
    fn validates_audit_filter_identifiers() {
        assert!(is_valid_audit_identifier("success"));
        assert!(is_valid_audit_identifier("break_glass"));
        assert!(is_valid_audit_identifier("mail-box"));
        assert!(!is_valid_audit_identifier(""));
        assert!(!is_valid_audit_identifier("bad value"));
        assert!(!is_valid_audit_identifier("x; DROP TABLE audit_logs"));
    }

    #[test]
    fn normalizes_and_bounds_audit_filters() {
        assert_eq!(normalized_audit_filter(None, 8).unwrap(), None);
        assert_eq!(normalized_audit_filter(Some("   "), 8).unwrap(), None);
        assert_eq!(
            normalized_audit_filter(Some("  alice "), 8).unwrap(),
            Some("alice".to_owned())
        );
        assert!(normalized_audit_filter(Some("123456789"), 8).is_err());
    }

    fn dkim_key(id: &str, key_type: &str, stage: &str) -> DkimSignatureInfo {
        DkimSignatureInfo {
            id: id.to_owned(),
            selector: format!("selector-{id}"),
            key_type: key_type.to_owned(),
            stage: stage.to_owned(),
            created_at: None,
        }
    }

    #[test]
    fn chooses_rotation_key_types_from_active_keys_or_defaults() {
        assert_eq!(
            dkim_rotation_key_types(&[]).unwrap(),
            vec!["Dkim1Ed25519Sha256", "Dkim1RsaSha256"]
        );
        assert_eq!(
            dkim_rotation_key_types(&[
                dkim_key("a", "Dkim1RsaSha256", "active"),
                dkim_key("b", "Dkim1Ed25519Sha256", "retiring"),
                dkim_key("c", "Dkim1RsaSha256", "retiring"),
            ])
            .unwrap(),
            vec!["Dkim1RsaSha256"]
        );
        assert_eq!(
            dkim_rotation_key_types(&[
                dkim_key("a", "Dkim1RsaSha256", "active"),
                dkim_key("b", "Dkim1RsaSha256", "active"),
                dkim_key("c", "Dkim1Ed25519Sha256", "active"),
            ])
            .unwrap(),
            vec!["Dkim1RsaSha256", "Dkim1Ed25519Sha256"]
        );
        let error = dkim_rotation_key_types(&[dkim_key("x", "Dkim2MlDsa44", "active")])
            .expect_err("unsupported active type should be rejected");
        assert!(error.contains("unsupported type"));
    }

    #[test]
    fn builds_unique_dkim_selectors() {
        let first = new_dkim_selector("Dkim1Ed25519Sha256", 1_700_000_000, [0, 1, 2, 3]);
        let second = new_dkim_selector("Dkim1RsaSha256", 1_700_000_000, [255, 16, 0, 171]);
        assert_eq!(first, "dmail-ed25519-1700000000-00010203");
        assert_eq!(second, "dmail-rsa-1700000000-ff1000ab");
        assert_ne!(first, second);
    }

    #[test]
    fn escapes_csv_cells_and_formula_prefixes() {
        assert_eq!(csv_escape_cell("plain"), "plain");
        assert_eq!(csv_escape_cell("=1+1"), "'=1+1");
        assert_eq!(csv_escape_cell("@cmd"), "'@cmd");
        assert_eq!(csv_escape_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_escape_cell("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_escape_cell("line1\nline2"), "\"line1\nline2\"");
    }
}
