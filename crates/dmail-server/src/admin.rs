use axum::{
    Json,
    extract::{Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};

use crate::{
    AppState, BUILD_COMMIT, VERSION,
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    error::ApiError,
    password::hash_password,
    setup::ValidatedAdmin,
    stalwart::{Domain, StalwartClient, StalwartError, normalize_domain_name},
};

const DEFAULT_AUDIT_LIMIT: i64 = 25;
const MAX_AUDIT_LIMIT: i64 = 100;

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
pub(crate) struct CreateDomainRequest {
    name: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainListResponse {
    items: Vec<Domain>,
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

    let validated = ValidatedAdmin::parse(payload.name, payload.email, payload.password)?;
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

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&state.db)
        .await?;

    let rows = sqlx::query(
        "SELECT id, actor_type, actor_id, action, target_type, target_id, result, metadata, created_at
         FROM audit_logs
         ORDER BY id DESC
         LIMIT ? OFFSET ?",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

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

fn require_stalwart(state: &AppState) -> Result<&StalwartClient, ApiError> {
    state.stalwart.as_ref().ok_or_else(|| {
        ApiError::service_unavailable(
            "stalwart_not_configured",
            "The Stalwart mail engine is not configured yet. Set DMAIL_STALWART_URL and DMAIL_STALWART_TOKEN.",
        )
    })
}

fn map_stalwart_error(error: StalwartError) -> ApiError {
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

fn require_superadmin(admin: &VerifiedAdmin) -> Result<(), ApiError> {
    if admin.role == "superadmin" {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "forbidden",
            "Only a superadmin can manage administrator accounts.",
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
