//! Backup settings, Stalwart native data-store backups, Dmail SQLite snapshots,
//! S3-compatible targets, manual runs, scheduling, and retention.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

use crate::{
    AppState,
    admin::require_superadmin,
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    backup_crypto::{
        decrypt_backup_directory, decrypt_backup_file, encrypt_backup_directory,
        encrypt_backup_file, is_encrypted_backup, list_backup_files, parse_backup_key,
        temporary_backup_path,
    },
    doctor::format_rfc3339,
    error::ApiError,
    s3::{S3Client, S3Config},
    stalwart::{BackupTargetConfig, BackupTaskState, StalwartClient},
};

const DEFAULT_S3_REGION: &str = "us-east-1";
const DEFAULT_S3_PREFIX: &str = "dmail/";
const MAX_S3_BUCKET_LENGTH: usize = 63;
const MAX_S3_PREFIX_LENGTH: usize = 128;
const MAX_S3_ENDPOINT_LENGTH: usize = 512;
const MAX_S3_REGION_LENGTH: usize = 64;
const MAX_S3_ACCESS_KEY_LENGTH: usize = 256;
const MAX_S3_SECRET_LENGTH: usize = 1024;
const RUN_HISTORY_LIMIT: i64 = 50;
const TASK_POLL_INTERVAL: Duration = Duration::from_millis(500);
const TASK_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const SCHEDULER_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BackupTargetKind {
    Local,
    S3,
}

impl BackupTargetKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
        }
    }

    fn from_db(value: &str) -> Self {
        match value {
            "s3" => Self::S3,
            _ => Self::Local,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredBackupSettings {
    pub(crate) enabled: bool,
    pub(crate) target: BackupTargetKind,
    pub(crate) schedule_hours: i64,
    pub(crate) retention_count: i64,
    pub(crate) s3_endpoint: Option<String>,
    pub(crate) s3_region: String,
    pub(crate) s3_bucket: Option<String>,
    pub(crate) s3_prefix: String,
    pub(crate) s3_access_key: Option<String>,
    pub(crate) s3_secret_key_encrypted: Option<String>,
    pub(crate) encryption_enabled: bool,
    pub(crate) encryption_key_encrypted: Option<String>,
    pub(crate) updated_at: Option<String>,
}

impl Default for StoredBackupSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            target: BackupTargetKind::Local,
            schedule_hours: 6,
            retention_count: 28,
            s3_endpoint: None,
            s3_region: DEFAULT_S3_REGION.to_owned(),
            s3_bucket: None,
            s3_prefix: DEFAULT_S3_PREFIX.to_owned(),
            s3_access_key: None,
            s3_secret_key_encrypted: None,
            encryption_enabled: false,
            encryption_key_encrypted: None,
            updated_at: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct BackupSettingsResponse {
    enabled: bool,
    target: BackupTargetKind,
    schedule_hours: i64,
    retention_count: i64,
    s3_endpoint: Option<String>,
    s3_region: String,
    s3_bucket: Option<String>,
    s3_prefix: String,
    s3_access_key: Option<String>,
    s3_secret_key_set: bool,
    encryption_enabled: bool,
    encryption_key_set: bool,
    updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct BackupRunItem {
    id: i64,
    trigger: String,
    target: BackupTargetKind,
    status: String,
    started_at: String,
    finished_at: Option<String>,
    duration_ms: Option<i64>,
    stalwart_backup_name: Option<String>,
    sqlite_backup_name: Option<String>,
    stalwart_size_bytes: Option<i64>,
    sqlite_size_bytes: Option<i64>,
    error: Option<String>,
    artifact_pruned: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct BackupDashboardResponse {
    settings: BackupSettingsResponse,
    runs: Vec<BackupRunItem>,
    running: bool,
    last_success_at: Option<String>,
    next_run_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateBackupRequest {
    enabled: bool,
    target: BackupTargetKind,
    schedule_hours: i64,
    retention_count: i64,
    #[serde(default)]
    s3_endpoint: Option<String>,
    #[serde(default)]
    s3_region: Option<String>,
    #[serde(default)]
    s3_bucket: Option<String>,
    #[serde(default)]
    s3_prefix: Option<String>,
    #[serde(default)]
    s3_access_key: Option<String>,
    #[serde(default)]
    s3_secret_key: Option<String>,
    #[serde(default)]
    encryption_enabled: Option<bool>,
    #[serde(default)]
    encryption_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct TestBackupRequest {
    #[serde(default)]
    s3_endpoint: Option<String>,
    #[serde(default)]
    s3_region: Option<String>,
    #[serde(default)]
    s3_bucket: Option<String>,
    #[serde(default)]
    s3_access_key: Option<String>,
    #[serde(default)]
    s3_secret_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct BackupTestResponse {
    ok: bool,
    message: String,
}

struct BackupArtifacts {
    stalwart_backup_name: String,
    stalwart_artifact: String,
    stalwart_size_bytes: i64,
    sqlite_backup_name: String,
    sqlite_artifact: String,
    sqlite_size_bytes: i64,
}

pub(crate) async fn get_backups(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<BackupDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    Ok(Json(load_dashboard(&state.db).await?))
}

pub(crate) async fn update_backups(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdateBackupRequest>, JsonRejection>,
) -> Result<Json<BackupDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    validate_schedule(payload.schedule_hours, payload.retention_count)?;

    let existing = load_settings(&state.db).await?;
    let endpoint = merge_optional(payload.s3_endpoint, existing.s3_endpoint);
    let endpoint = match endpoint {
        Some(value) => {
            let normalized = normalize_endpoint(&value).map_err(ApiError::bad_request)?;
            Some(normalized)
        }
        None => None,
    };
    let region = payload
        .s3_region
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| existing.s3_region.clone());
    let region = normalize_region(&region).map_err(ApiError::bad_request)?;
    let bucket = merge_optional(payload.s3_bucket, existing.s3_bucket);
    let bucket = match bucket {
        Some(value) => Some(normalize_bucket(&value).map_err(ApiError::bad_request)?),
        None => None,
    };
    let prefix_raw = payload
        .s3_prefix
        .unwrap_or_else(|| existing.s3_prefix.clone());
    let prefix = normalize_prefix(&prefix_raw).map_err(ApiError::bad_request)?;
    let access_key = merge_optional(payload.s3_access_key, existing.s3_access_key);
    let access_key = match access_key {
        Some(value) => Some(normalize_access_key(&value).map_err(ApiError::bad_request)?),
        None => None,
    };

    let provided_secret = payload.s3_secret_key.filter(|value| !value.is_empty());
    let secret_encrypted = match provided_secret {
        Some(secret) => {
            if secret.chars().count() > MAX_S3_SECRET_LENGTH {
                return Err(ApiError::bad_request(format!(
                    "S3 secret access key must be at most {MAX_S3_SECRET_LENGTH} characters."
                )));
            }
            Some(
                state
                    .master_key
                    .encrypt_secret(secret.as_bytes())
                    .map_err(|error| {
                        tracing::error!(%error, "could not encrypt S3 secret key");
                        ApiError::internal()
                    })?,
            )
        }
        None => existing.s3_secret_key_encrypted.clone(),
    };
    let encryption_enabled = payload
        .encryption_enabled
        .unwrap_or(existing.encryption_enabled);
    let provided_encryption_key = payload
        .encryption_key
        .filter(|value| !value.trim().is_empty());
    let encryption_key_encrypted = match provided_encryption_key {
        Some(raw_key) => {
            let parsed = parse_backup_key(&raw_key).map_err(ApiError::bad_request)?;
            let normalized = data_encoding::HEXLOWER.encode(&parsed);
            Some(
                state
                    .master_key
                    .encrypt_secret(normalized.as_bytes())
                    .map_err(|error| {
                        tracing::error!(%error, "could not encrypt backup encryption key");
                        ApiError::internal()
                    })?,
            )
        }
        None => existing.encryption_key_encrypted.clone(),
    };
    if encryption_enabled && encryption_key_encrypted.is_none() {
        return Err(ApiError::bad_request(
            "Enter a 64-character hex backup encryption key (generate one with `openssl rand -hex 32`).",
        ));
    }

    if payload.target == BackupTargetKind::S3 {
        if endpoint.is_none() {
            return Err(ApiError::bad_request("Enter an S3 endpoint URL."));
        }
        if bucket.is_none() {
            return Err(ApiError::bad_request("Enter an S3 bucket name."));
        }
        if access_key.is_none() {
            return Err(ApiError::bad_request("Enter an S3 access key ID."));
        }
        if secret_encrypted.is_none() {
            return Err(ApiError::bad_request("Enter an S3 secret access key."));
        }
    }

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE backup_settings
         SET enabled = ?,
             target = ?,
             schedule_hours = ?,
             retention_count = ?,
             s3_endpoint = ?,
             s3_region = ?,
             s3_bucket = ?,
             s3_prefix = ?,
             s3_access_key = ?,
             s3_secret_key_encrypted = ?,
             encryption_enabled = ?,
             encryption_key_encrypted = ?,
             updated_by = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(i64::from(payload.enabled))
    .bind(payload.target.as_str())
    .bind(payload.schedule_hours)
    .bind(payload.retention_count)
    .bind(&endpoint)
    .bind(&region)
    .bind(&bucket)
    .bind(&prefix)
    .bind(&access_key)
    .bind(&secret_encrypted)
    .bind(i64::from(encryption_enabled))
    .bind(&encryption_key_encrypted)
    .bind(admin.admin_id)
    .execute(&mut *transaction)
    .await?;

    let metadata = json!({
        "enabled": payload.enabled,
        "target": payload.target.as_str(),
        "schedule_hours": payload.schedule_hours,
        "retention_count": payload.retention_count,
        "s3_endpoint": endpoint,
        "s3_region": region,
        "s3_bucket": bucket,
        "s3_prefix": prefix,
        "s3_access_key_set": access_key.is_some(),
        "s3_secret_key_set": secret_encrypted.is_some(),
        "encryption_enabled": encryption_enabled,
        "encryption_key_set": encryption_key_encrypted.is_some()
    })
    .to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "backup.settings_updated",
            target_type: "backup",
            target_id: "1",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        target = payload.target.as_str(),
        schedule_hours = payload.schedule_hours,
        retention_count = payload.retention_count,
        "backup settings updated"
    );
    Ok(Json(load_dashboard(&state.db).await?))
}

pub(crate) async fn test_backup_connection(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<TestBackupRequest>, JsonRejection>,
) -> Result<Json<BackupTestResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let existing = load_settings(&state.db).await?;

    let endpoint = payload
        .s3_endpoint
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| existing.s3_endpoint.clone())
        .ok_or_else(|| ApiError::bad_request("Enter an S3 endpoint URL."))?;
    let endpoint = normalize_endpoint(&endpoint).map_err(ApiError::bad_request)?;
    let region = payload
        .s3_region
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| existing.s3_region.clone());
    let region = normalize_region(&region).map_err(ApiError::bad_request)?;
    let bucket = payload
        .s3_bucket
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| existing.s3_bucket.clone())
        .ok_or_else(|| ApiError::bad_request("Enter an S3 bucket name."))?;
    let bucket = normalize_bucket(&bucket).map_err(ApiError::bad_request)?;
    let access_key = payload
        .s3_access_key
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| existing.s3_access_key.clone())
        .ok_or_else(|| ApiError::bad_request("Enter an S3 access key ID."))?;
    let access_key = normalize_access_key(&access_key).map_err(ApiError::bad_request)?;

    let secret = match payload.s3_secret_key.filter(|value| !value.is_empty()) {
        Some(secret) => secret,
        None => {
            let encrypted = existing
                .s3_secret_key_encrypted
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("Enter an S3 secret access key."))?;
            let bytes = state
                .master_key
                .decrypt_secret(encrypted)
                .map_err(|_| {
                    ApiError::conflict(
                        "backup_secret_unreadable",
                        "The stored S3 secret key could not be decrypted. Re-enter it to test the connection.",
                    )
                })?;
            String::from_utf8(bytes).map_err(|_| {
                ApiError::conflict(
                    "backup_secret_unreadable",
                    "The stored S3 secret key is not valid text.",
                )
            })?
        }
    };

    let client = S3Client::new(S3Config {
        endpoint: endpoint.clone(),
        region,
        bucket: bucket.clone(),
        access_key,
        secret_key: secret,
    })
    .map_err(|error| ApiError::bad_request(format!("S3 configuration is invalid: {error}")))?;

    let response = match client.test_connection().await {
        Ok(()) => BackupTestResponse {
            ok: true,
            message: format!("Connected to S3 bucket `{bucket}` at {endpoint}."),
        },
        Err(error) => BackupTestResponse {
            ok: false,
            message: format!("S3 connection test failed: {error}"),
        },
    };
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "backup.tested",
            target_type: "backup",
            target_id: "s3",
            result: if response.ok { "success" } else { "failed" },
            metadata: Some(
                &json!({
                    "endpoint": endpoint,
                    "bucket": bucket,
                    "ok": response.ok
                })
                .to_string(),
            ),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(response))
}

pub(crate) async fn run_backup_now(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<BackupRunItem>), ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let item = try_start_backup(&state, "manual", Some(admin.admin_id))
        .await?
        .ok_or_else(|| {
            ApiError::conflict(
                "backup_running",
                "A backup is already running. Wait for it to finish.",
            )
        })?;
    Ok((StatusCode::ACCEPTED, Json(item)))
}

/// Create a consistent SQLite snapshot of the Dmail database at `database` and
/// write it to `output` using `VACUUM INTO`. The snapshot is restricted to mode
/// 0600 and refused if `output` already exists.
pub async fn snapshot_sqlite_database(database: &Path, output: &Path) -> Result<u64, String> {
    let metadata = tokio::fs::metadata(database).await.map_err(|error| {
        format!(
            "Could not read Dmail database {}: {error}",
            database.display()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "Dmail database {} is not a file.",
            database.display()
        ));
    }
    if output.exists() {
        return Err(format!(
            "Snapshot output {} already exists.",
            output.display()
        ));
    }
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|error| format!("Could not create snapshot directory: {error}"))?;
    }
    let pool = crate::connect_database(database).await.map_err(|error| {
        format!(
            "Could not open Dmail database {}: {error}",
            database.display()
        )
    })?;
    let result = snapshot_database(&pool, output).await;
    pool.close().await;
    result?;
    restrict_snapshot_permissions(output).await?;
    let size = tokio::fs::metadata(output)
        .await
        .map_err(|error| format!("Could not read snapshot metadata: {error}"))?
        .len();
    Ok(size)
}

/// Validate and restore a Dmail SQLite snapshot into the configured database path.
///
/// Dmail should be stopped before calling this so the old database has no active
/// connections. The snapshot must be an intact SQLite database containing Dmail's
/// `instance_state` table.
pub async fn restore_sqlite_snapshot(
    source: &Path,
    target: &Path,
    force: bool,
) -> Result<u64, String> {
    restore_sqlite_snapshot_with_key(source, target, force, None).await
}

/// Validate and restore a Dmail SQLite snapshot, transparently decrypting a
/// `DMENC1` snapshot when a backup encryption key is supplied.
pub async fn restore_sqlite_snapshot_with_key(
    source: &Path,
    target: &Path,
    force: bool,
    key: Option<&[u8; 32]>,
) -> Result<u64, String> {
    let source_metadata = tokio::fs::metadata(source)
        .await
        .map_err(|error| format!("Could not read snapshot {}: {error}", source.display()))?;
    if !source_metadata.is_file() {
        return Err(format!("Snapshot {} is not a file.", source.display()));
    }
    if target.exists() {
        let source_canonical = std::fs::canonicalize(source)
            .map_err(|error| format!("Could not resolve snapshot path: {error}"))?;
        let target_canonical = std::fs::canonicalize(target)
            .map_err(|error| format!("Could not resolve database path: {error}"))?;
        if source_canonical == target_canonical {
            return Err("The snapshot and target database are the same file.".to_owned());
        }
        if !force {
            return Err(format!(
                "Refusing to overwrite existing database {}. Stop Dmail and pass --force to replace it.",
                target.display()
            ));
        }
    }

    let decrypted_temp = if is_encrypted_backup(source).await? {
        let key = key.ok_or_else(|| {
            "Snapshot is encrypted; provide --key-file PATH or DMAIL_BACKUP_ENCRYPTION_KEY."
                .to_owned()
        })?;
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|error| format!("Could not create database directory: {error}"))?;
        let temp = temporary_backup_path(parent)?;
        if let Err(error) = decrypt_backup_file(source, &temp, key).await {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(error);
        }
        Some(temp)
    } else {
        None
    };
    let effective_source = decrypted_temp.as_deref().unwrap_or(source);
    let result = restore_plain_sqlite_snapshot(effective_source, target).await;
    if let Some(temp) = decrypted_temp {
        cleanup_local_file(&temp).await;
    }
    result
}

async fn validate_sqlite_snapshot_file(source: &Path) -> Result<(), String> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(source)
        .read_only(true)
        .create_if_missing(false);
    let pool = sqlx::SqlitePool::connect_with(options)
        .await
        .map_err(|error| format!("Could not open snapshot as SQLite: {error}"))?;
    let validation = async {
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&pool)
            .await
            .map_err(|error| format!("Could not check snapshot integrity: {error}"))?;
        if integrity != "ok" {
            return Err(format!(
                "Snapshot failed SQLite integrity check: {integrity}"
            ));
        }
        let table_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'instance_state'",
        )
        .fetch_one(&pool)
        .await
        .map_err(|error| format!("Could not inspect snapshot schema: {error}"))?;
        if table_count != 1 {
            return Err(
                "Snapshot is not a Dmail database (instance_state table is missing).".to_owned(),
            );
        }
        Ok(())
    }
    .await;
    pool.close().await;
    validation
}

async fn restore_plain_sqlite_snapshot(source: &Path, target: &Path) -> Result<u64, String> {
    // Validate the snapshot before touching the live database.
    validate_sqlite_snapshot_file(source).await?;

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|error| format!("Could not create database directory: {error}"))?;
    let token = crate::crypto::generate_token()
        .map_err(|error| format!("Could not generate restore temporary name: {error}"))?;
    let temp_path = parent.join(format!(".dmail-restore-{token}.tmp"));
    let copied = tokio::fs::copy(source, &temp_path)
        .await
        .map_err(|error| format!("Could not copy snapshot: {error}"))?;
    restrict_snapshot_permissions(&temp_path).await?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", target.display()));
        if let Err(error) = tokio::fs::remove_file(&sidecar).await
            && error.kind() != std::io::ErrorKind::NotFound
        {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(format!(
                "Could not remove old database sidecar {}: {error}",
                sidecar.display()
            ));
        }
    }
    if let Err(error) = tokio::fs::rename(&temp_path, target).await {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return Err(format!("Could not install restored database: {error}"));
    }
    Ok(copied)
}

/// Result of validating a local backup artifact without modifying live data.
#[derive(Debug, Clone, Serialize)]
pub struct BackupVerification {
    pub kind: String,
    pub source: String,
    pub encrypted: bool,
    pub files: usize,
    pub bytes: u64,
    pub detail: String,
}

/// Validate a Dmail SQLite snapshot file or a Stalwart backup directory.
///
/// Encrypted `DMENC1` artifacts are decrypted into a temporary path and
/// authenticated before validation; the source artifact is never modified.
pub async fn verify_backup_path(
    path: &Path,
    key: Option<&[u8; 32]>,
) -> Result<BackupVerification, String> {
    let metadata = tokio::fs::metadata(path)
        .await
        .map_err(|error| format!("Could not read backup path {}: {error}", path.display()))?;
    if metadata.is_dir() {
        verify_stalwart_backup_directory(path, key).await
    } else if metadata.is_file() {
        verify_sqlite_backup_file(path, key).await
    } else {
        Err(format!(
            "Backup path {} is not a regular file or directory.",
            path.display()
        ))
    }
}

async fn verify_sqlite_backup_file(
    path: &Path,
    key: Option<&[u8; 32]>,
) -> Result<BackupVerification, String> {
    let encrypted = is_encrypted_backup(path).await?;
    let temp_path = if encrypted {
        let key = key.ok_or_else(|| {
            "Backup is encrypted; provide --key-file PATH or DMAIL_BACKUP_ENCRYPTION_KEY."
                .to_owned()
        })?;
        let temp = temporary_backup_path(&std::env::temp_dir())?;
        if let Err(error) = decrypt_backup_file(path, &temp, key).await {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(error);
        }
        Some(temp)
    } else {
        None
    };
    let effective = temp_path.as_deref().unwrap_or(path);
    let result = async {
        validate_sqlite_snapshot_file(effective).await?;
        let bytes = tokio::fs::metadata(effective)
            .await
            .map_err(|error| format!("Could not read verified snapshot metadata: {error}"))?
            .len();
        Ok(BackupVerification {
            kind: "sqlite".to_owned(),
            source: path.to_string_lossy().into_owned(),
            encrypted,
            files: 1,
            bytes,
            detail: "SQLite integrity passed and Dmail instance_state table was found.".to_owned(),
        })
    }
    .await;
    if let Some(temp) = temp_path {
        cleanup_local_file(&temp).await;
    }
    result
}

async fn verify_stalwart_backup_directory(
    path: &Path,
    key: Option<&[u8; 32]>,
) -> Result<BackupVerification, String> {
    let files = list_backup_files(path)?;
    if files.is_empty() {
        return Err(format!(
            "Stalwart backup directory {} contains no files.",
            path.display()
        ));
    }
    let encrypted_count = files
        .iter()
        .filter(|file| file.to_string_lossy().ends_with(".enc"))
        .count();
    let encrypted = encrypted_count > 0;
    if encrypted && encrypted_count != files.len() {
        return Err(
            "Stalwart backup directory mixes encrypted and unencrypted files; refusing to verify a partial encryption."
                .to_owned(),
        );
    }
    let temp_dir = if encrypted {
        let key = key.ok_or_else(|| {
            "Backup is encrypted; provide --key-file PATH or DMAIL_BACKUP_ENCRYPTION_KEY."
                .to_owned()
        })?;
        let temp = temporary_backup_path(&std::env::temp_dir())?;
        if let Err(error) = decrypt_backup_directory(path, &temp, key).await {
            let _ = tokio::fs::remove_dir_all(&temp).await;
            return Err(error);
        }
        Some(temp)
    } else {
        None
    };
    let effective = temp_dir.as_deref().unwrap_or(path);
    let result = async {
        let manifest_files = validate_stalwart_manifest(effective).await?;
        let file_count = list_backup_files(effective)?.len();
        let bytes = directory_size(effective)
            .map_err(|error| format!("Could not measure backup directory: {error}"))?;
        Ok(BackupVerification {
            kind: "stalwart".to_owned(),
            source: path.to_string_lossy().into_owned(),
            encrypted,
            files: file_count,
            bytes,
            detail: format!(
                "Stalwart manifest.json is valid and references {manifest_files} backup file(s)."
            ),
        })
    }
    .await;
    if let Some(temp) = temp_dir
        && let Err(error) = tokio::fs::remove_dir_all(&temp).await
    {
        tracing::warn!(%error, path = %temp.display(), "could not remove temporary verification directory");
    }
    result
}

async fn validate_stalwart_manifest(directory: &Path) -> Result<usize, String> {
    let manifest_path = directory.join("manifest.json");
    let metadata = tokio::fs::metadata(&manifest_path)
        .await
        .map_err(|_| "Stalwart backup is missing manifest.json.".to_owned())?;
    if !metadata.is_file() {
        return Err("Stalwart backup manifest.json is not a file.".to_owned());
    }
    if metadata.len() > 16 * 1024 * 1024 {
        return Err("Stalwart backup manifest.json is unexpectedly large.".to_owned());
    }
    let bytes = tokio::fs::read(&manifest_path)
        .await
        .map_err(|error| format!("Could not read Stalwart manifest.json: {error}"))?;
    let manifest: Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Stalwart manifest.json is not valid JSON: {error}"))?;
    let files = manifest
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "Stalwart manifest.json has no files array.".to_owned())?;
    if files.is_empty() {
        return Err("Stalwart manifest.json lists no backup files.".to_owned());
    }
    for entry in files {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "Stalwart manifest.json contains a file without a name.".to_owned())?;
        let relative = Path::new(name);
        if relative.is_absolute()
            || relative
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            return Err(format!(
                "Stalwart manifest.json contains an unsafe file name `{name}`."
            ));
        }
        let data_path = directory.join("data").join(relative);
        let direct_path = directory.join(relative);
        if !data_path.exists() && !direct_path.exists() {
            return Err(format!(
                "Stalwart backup is missing manifest-listed file `{name}`."
            ));
        }
    }
    Ok(files.len())
}

/// Start the background scheduler loop. It is safe to call once during startup.
pub fn spawn_backup_scheduler(state: AppState) {
    tokio::spawn(async move {
        if let Err(error) = mark_interrupted_runs(&state.db).await {
            tracing::warn!(%error, "could not mark interrupted backup runs");
        }
        let mut interval = tokio::time::interval(SCHEDULER_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = scheduler_tick(&state).await {
                tracing::warn!(?error, "backup scheduler tick failed");
            }
        }
    });
}

/// Mark runs left as `running` by a previous Dmail process as failed.
pub(crate) async fn mark_interrupted_runs(db: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE backup_runs
         SET status = 'failed',
             finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             error = COALESCE(error, 'Dmail restarted before this backup run finished.')
         WHERE status = 'running'",
    )
    .execute(db)
    .await?;
    Ok(())
}

pub(crate) async fn scheduler_tick(state: &AppState) -> Result<(), ApiError> {
    if state.stalwart.is_none() {
        return Ok(());
    }
    let settings = load_settings(&state.db).await?;
    if !settings.enabled {
        return Ok(());
    }
    if !backup_is_due(&state.db, settings.schedule_hours).await? {
        return Ok(());
    }
    let _ = try_start_backup(state, "schedule", None).await?;
    Ok(())
}

pub(crate) async fn load_settings(db: &SqlitePool) -> Result<StoredBackupSettings, sqlx::Error> {
    let row = sqlx::query(
        "SELECT enabled, target, schedule_hours, retention_count, s3_endpoint,
                s3_region, s3_bucket, s3_prefix, s3_access_key,
                s3_secret_key_encrypted, encryption_enabled, encryption_key_encrypted,
                updated_at
         FROM backup_settings WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(StoredBackupSettings::default());
    };
    Ok(StoredBackupSettings {
        enabled: row.try_get::<i64, _>("enabled")? != 0,
        target: BackupTargetKind::from_db(&row.try_get::<String, _>("target")?),
        schedule_hours: row.try_get("schedule_hours")?,
        retention_count: row.try_get("retention_count")?,
        s3_endpoint: row.try_get("s3_endpoint")?,
        s3_region: row.try_get("s3_region")?,
        s3_bucket: row.try_get("s3_bucket")?,
        s3_prefix: row.try_get("s3_prefix")?,
        s3_access_key: row.try_get("s3_access_key")?,
        s3_secret_key_encrypted: row.try_get("s3_secret_key_encrypted")?,
        encryption_enabled: row.try_get::<i64, _>("encryption_enabled")? != 0,
        encryption_key_encrypted: row.try_get("encryption_key_encrypted")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn settings_response(settings: StoredBackupSettings) -> BackupSettingsResponse {
    BackupSettingsResponse {
        enabled: settings.enabled,
        target: settings.target,
        schedule_hours: settings.schedule_hours,
        retention_count: settings.retention_count,
        s3_endpoint: settings.s3_endpoint,
        s3_region: settings.s3_region,
        s3_bucket: settings.s3_bucket,
        s3_prefix: settings.s3_prefix,
        s3_access_key: settings.s3_access_key,
        s3_secret_key_set: settings.s3_secret_key_encrypted.is_some(),
        encryption_enabled: settings.encryption_enabled,
        encryption_key_set: settings.encryption_key_encrypted.is_some(),
        updated_at: settings.updated_at,
    }
}

async fn load_dashboard(db: &SqlitePool) -> Result<BackupDashboardResponse, ApiError> {
    let settings = load_settings(db).await?;
    let rows = sqlx::query(
        "SELECT id, trigger, target, status, started_at, finished_at, duration_ms,
                stalwart_backup_name, sqlite_backup_name, stalwart_size_bytes,
                sqlite_size_bytes, error, artifact_pruned_at
         FROM backup_runs
         ORDER BY id DESC
         LIMIT ?",
    )
    .bind(RUN_HISTORY_LIMIT)
    .fetch_all(db)
    .await?;
    let mut runs = Vec::with_capacity(rows.len());
    for row in rows {
        runs.push(BackupRunItem {
            id: row.try_get("id")?,
            trigger: row.try_get("trigger")?,
            target: BackupTargetKind::from_db(&row.try_get::<String, _>("target")?),
            status: row.try_get("status")?,
            started_at: row.try_get("started_at")?,
            finished_at: row.try_get("finished_at")?,
            duration_ms: row.try_get("duration_ms")?,
            stalwart_backup_name: row.try_get("stalwart_backup_name")?,
            sqlite_backup_name: row.try_get("sqlite_backup_name")?,
            stalwart_size_bytes: row.try_get("stalwart_size_bytes")?,
            sqlite_size_bytes: row.try_get("sqlite_size_bytes")?,
            error: row.try_get("error")?,
            artifact_pruned: row
                .try_get::<Option<String>, _>("artifact_pruned_at")?
                .is_some(),
        });
    }
    let running = sqlx::query_scalar::<_, i64>(
        "SELECT EXISTS(SELECT 1 FROM backup_runs WHERE status = 'running')",
    )
    .fetch_one(db)
    .await?
        != 0;
    let last_success_at = sqlx::query_scalar::<_, Option<String>>(
        "SELECT MAX(finished_at) FROM backup_runs WHERE status = 'success'",
    )
    .fetch_one(db)
    .await?;
    let next_run_at = if !settings.enabled {
        None
    } else {
        let last_started =
            sqlx::query_scalar::<_, Option<String>>("SELECT MAX(started_at) FROM backup_runs")
                .fetch_one(db)
                .await?;
        if last_started.is_none() {
            Some(format_rfc3339(SystemTime::now()))
        } else {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', MAX(started_at), ?)
                 FROM backup_runs",
            )
            .bind(format!("+{} hours", settings.schedule_hours))
            .fetch_one(db)
            .await?
        }
    };
    Ok(BackupDashboardResponse {
        settings: settings_response(settings),
        runs,
        running,
        last_success_at,
        next_run_at,
    })
}

async fn backup_is_due(db: &SqlitePool, schedule_hours: i64) -> Result<bool, sqlx::Error> {
    let due = sqlx::query_scalar::<_, i64>(
        "SELECT CASE
            WHEN NOT EXISTS (SELECT 1 FROM backup_runs) THEN 1
            ELSE COALESCE(
                CAST(strftime('%s', 'now') AS INTEGER)
                    - CAST(strftime('%s', (SELECT MAX(started_at) FROM backup_runs)) AS INTEGER)
                    >= ? * 3600,
                1
            )
         END",
    )
    .bind(schedule_hours)
    .fetch_one(db)
    .await?;
    Ok(due != 0)
}

async fn try_start_backup(
    state: &AppState,
    trigger: &'static str,
    admin_id: Option<i64>,
) -> Result<Option<BackupRunItem>, ApiError> {
    let Ok(permit) = state.backup_semaphore.clone().try_acquire_owned() else {
        return Ok(None);
    };
    let settings = load_settings(&state.db).await?;
    let inserted = sqlx::query(
        "INSERT INTO backup_runs (trigger, target, status, created_by)
         VALUES (?, ?, 'running', ?)",
    )
    .bind(trigger)
    .bind(settings.target.as_str())
    .bind(admin_id)
    .execute(&state.db)
    .await?;
    let run_id = inserted.last_insert_rowid();
    let item = fetch_run(&state.db, run_id)
        .await?
        .ok_or_else(ApiError::internal)?;

    let state_clone = state.clone();
    let settings_clone = settings.clone();
    tokio::spawn(async move {
        let started = Instant::now();
        let result = execute_backup(&state_clone, run_id, &settings_clone).await;
        finish_backup(
            &state_clone,
            run_id,
            trigger,
            admin_id,
            &settings_clone,
            result,
            started,
        )
        .await;
        drop(permit);
    });
    Ok(Some(item))
}

async fn fetch_run(db: &SqlitePool, id: i64) -> Result<Option<BackupRunItem>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, trigger, target, status, started_at, finished_at, duration_ms,
                stalwart_backup_name, sqlite_backup_name, stalwart_size_bytes,
                sqlite_size_bytes, error, artifact_pruned_at
         FROM backup_runs WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(BackupRunItem {
        id: row.try_get("id")?,
        trigger: row.try_get("trigger")?,
        target: BackupTargetKind::from_db(&row.try_get::<String, _>("target")?),
        status: row.try_get("status")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
        duration_ms: row.try_get("duration_ms")?,
        stalwart_backup_name: row.try_get("stalwart_backup_name")?,
        sqlite_backup_name: row.try_get("sqlite_backup_name")?,
        stalwart_size_bytes: row.try_get("stalwart_size_bytes")?,
        sqlite_size_bytes: row.try_get("sqlite_size_bytes")?,
        error: row.try_get("error")?,
        artifact_pruned: row
            .try_get::<Option<String>, _>("artifact_pruned_at")?
            .is_some(),
    }))
}

async fn execute_backup(
    state: &AppState,
    run_id: i64,
    settings: &StoredBackupSettings,
) -> Result<BackupArtifacts, String> {
    let client = state
        .stalwart
        .as_ref()
        .ok_or_else(|| "Stalwart is not configured; backups cannot run.".to_owned())?;
    let encryption_key = decrypt_backup_key(state, settings)?;
    let target_config = build_stalwart_target(state, settings)?;
    let s3 = if settings.target == BackupTargetKind::S3 {
        Some(build_s3_client(state, settings)?)
    } else {
        None
    };

    let snapshot_dir = state.backup_dir.join("dmail");
    create_private_dir(&snapshot_dir)
        .await
        .map_err(|error| format!("Could not prepare Dmail snapshot directory: {error}"))?;
    let timestamp = compact_timestamp();
    let mut filename = format!("dmail-{run_id}-{timestamp}.db");
    let plain_snapshot_path = snapshot_dir.join(&filename);
    snapshot_database(&state.db, &plain_snapshot_path).await?;
    remove_current_run_from_snapshot(&plain_snapshot_path, run_id).await;
    restrict_snapshot_permissions(&plain_snapshot_path).await?;

    let (snapshot_path, snapshot_size) = if let Some(key) = encryption_key.as_ref() {
        let encrypted_path = snapshot_dir.join(format!("{filename}.enc"));
        if let Err(error) = encrypt_backup_file(&plain_snapshot_path, &encrypted_path, key).await {
            let _ = tokio::fs::remove_file(&encrypted_path).await;
            cleanup_local_file(&plain_snapshot_path).await;
            return Err(format!("Could not encrypt Dmail SQLite snapshot: {error}"));
        }
        cleanup_local_file(&plain_snapshot_path).await;
        restrict_snapshot_permissions(&encrypted_path).await?;
        let size = tokio::fs::metadata(&encrypted_path)
            .await
            .map(|metadata| metadata.len())
            .map_err(|error| {
                format!("Could not read encrypted Dmail snapshot metadata: {error}")
            })?;
        filename.push_str(".enc");
        (encrypted_path, size)
    } else {
        let size = tokio::fs::metadata(&plain_snapshot_path)
            .await
            .map(|metadata| metadata.len())
            .map_err(|error| format!("Could not read Dmail snapshot metadata: {error}"))?;
        (plain_snapshot_path, size)
    };

    let result = run_backup_after_snapshot(
        client,
        settings,
        target_config,
        s3.as_ref(),
        &snapshot_path,
        &filename,
        snapshot_size,
        encryption_key.as_ref(),
    )
    .await;
    if result.is_err() {
        cleanup_local_file(&snapshot_path).await;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_backup_after_snapshot(
    client: &StalwartClient,
    settings: &StoredBackupSettings,
    target_config: BackupTargetConfig,
    s3: Option<&S3Client>,
    snapshot_path: &Path,
    filename: &str,
    snapshot_size: u64,
    encryption_key: Option<&[u8; 32]>,
) -> Result<BackupArtifacts, String> {
    let local_stalwart_dir = matches!(target_config, BackupTargetConfig::FileSystem { .. });
    let stalwart_s3_prefix = format!("{}stalwart/", settings.s3_prefix);
    let before_local = if local_stalwart_dir {
        list_local_backup_names(&client_backup_path_for_target(&target_config)?)
    } else {
        Vec::new()
    };
    let before_s3 = if let Some(s3) = s3
        && !local_stalwart_dir
    {
        s3.list_prefixes(&stalwart_s3_prefix)
            .await
            .map_err(|error| format!("Could not inspect S3 backup target: {error}"))?
    } else {
        Vec::new()
    };

    client
        .set_backup_target(&target_config)
        .await
        .map_err(|error| format!("Could not configure Stalwart backup target: {error}"))?;
    let task_result = run_stalwart_backup_task(client).await;
    if let Err(error) = client
        .set_backup_target(&BackupTargetConfig::Disabled)
        .await
    {
        tracing::warn!(%error, "could not disable temporary Stalwart backup target after run");
    }
    task_result?;

    let (stalwart_backup_name, stalwart_artifact, stalwart_size_bytes) = if local_stalwart_dir {
        let stalwart_path = client_backup_path_for_target(&target_config)?;
        let after = list_local_backup_names(&stalwart_path);
        let before_set: HashSet<&str> = before_local.iter().map(String::as_str).collect();
        let mut new_names: Vec<String> = after
            .into_iter()
            .filter(|name| !before_set.contains(name.as_str()))
            .collect();
        new_names.sort();
        let name = new_names.pop().ok_or_else(|| {
            format!(
                "Stalwart finished the backup, but no new backup directory was found at {}. Check that the shared backup volume is mounted in both containers.",
                stalwart_path.display()
            )
        })?;
        let artifact_path = stalwart_path.join(&name);
        if let Some(key) = encryption_key
            && let Err(error) = encrypt_backup_directory(&artifact_path, key).await
        {
            let _ = tokio::fs::remove_dir_all(&artifact_path).await;
            return Err(format!("Could not encrypt Stalwart backup: {error}"));
        }
        if settings.target == BackupTargetKind::S3 {
            let s3 = s3.ok_or_else(|| "S3 client was not initialized.".to_owned())?;
            let prefix = format!("{stalwart_s3_prefix}{name}/");
            let upload = async {
                let files = list_backup_files(&artifact_path)?;
                if files.is_empty() {
                    return Err("Stalwart backup directory contains no files.".to_owned());
                }
                let mut total = 0_u64;
                for file in files {
                    let relative = file
                        .strip_prefix(&artifact_path)
                        .map_err(|_| "Stalwart backup path traversal detected.".to_owned())?;
                    let relative = relative.to_str().ok_or_else(|| {
                        "Stalwart backup file names must be valid UTF-8.".to_owned()
                    })?;
                    let key = format!("{prefix}{relative}");
                    let size = s3.put_file(&key, &file).await.map_err(|error| {
                        format!("Could not upload encrypted Stalwart backup file: {error}")
                    })?;
                    total = total.saturating_add(size);
                }
                Ok::<u64, String>(total)
            }
            .await;
            let total = match upload {
                Ok(total) => total,
                Err(error) => {
                    if let Err(cleanup) = s3.delete_prefix(&prefix).await {
                        tracing::warn!(%cleanup, %prefix, "could not clean up failed encrypted S3 backup upload");
                    }
                    let _ = tokio::fs::remove_dir_all(&artifact_path).await;
                    return Err(error);
                }
            };
            if let Err(error) = tokio::fs::remove_dir_all(&artifact_path).await {
                tracing::warn!(%error, path = %artifact_path.display(), "could not remove local staging backup after upload");
            }
            (name, prefix, i64::try_from(total).unwrap_or(i64::MAX))
        } else {
            let size = directory_size(&artifact_path)
                .map_err(|error| format!("Could not measure Stalwart backup directory: {error}"))?;
            (
                name,
                artifact_path.to_string_lossy().into_owned(),
                i64::try_from(size).unwrap_or(i64::MAX),
            )
        }
    } else {
        let s3 = s3.ok_or_else(|| "S3 client was not initialized.".to_owned())?;
        let after = s3
            .list_prefixes(&stalwart_s3_prefix)
            .await
            .map_err(|error| format!("Could not inspect S3 backup target: {error}"))?;
        let before_set: HashSet<&str> = before_s3.iter().map(String::as_str).collect();
        let mut new_prefixes: Vec<String> = after
            .into_iter()
            .filter(|prefix| !before_set.contains(prefix.as_str()))
            .collect();
        new_prefixes.sort();
        let prefix = new_prefixes.pop().ok_or_else(|| {
            "Stalwart finished the backup, but no new backup prefix was found in the S3 bucket."
                .to_owned()
        })?;
        let objects = s3
            .list_objects(&prefix)
            .await
            .map_err(|error| format!("Could not list the new S3 backup objects: {error}"))?;
        let size: u64 = objects.iter().map(|object| object.size).sum();
        let name = prefix
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("backup")
            .to_owned();
        (name, prefix, i64::try_from(size).unwrap_or(i64::MAX))
    };

    let (sqlite_artifact, sqlite_backup_name, sqlite_size_bytes) = match s3 {
        Some(s3) => {
            let key = format!("{}dmail/{}", settings.s3_prefix, filename);
            let uploaded = match s3.put_file(&key, snapshot_path).await {
                Ok(uploaded) => uploaded,
                Err(error) => {
                    cleanup_stalwart_artifact(settings, Some(s3), &stalwart_artifact).await;
                    return Err(format!(
                        "Could not upload Dmail SQLite snapshot to S3: {error}"
                    ));
                }
            };
            cleanup_local_file(snapshot_path).await;
            (
                key,
                filename.to_owned(),
                i64::try_from(uploaded).unwrap_or(i64::MAX),
            )
        }
        None => (
            snapshot_path.to_string_lossy().into_owned(),
            filename.to_owned(),
            i64::try_from(snapshot_size).unwrap_or(i64::MAX),
        ),
    };

    Ok(BackupArtifacts {
        stalwart_backup_name,
        stalwart_artifact,
        stalwart_size_bytes,
        sqlite_backup_name,
        sqlite_artifact,
        sqlite_size_bytes,
    })
}

async fn cleanup_stalwart_artifact(
    settings: &StoredBackupSettings,
    s3: Option<&S3Client>,
    artifact: &str,
) {
    match settings.target {
        BackupTargetKind::Local => {
            if let Err(error) = tokio::fs::remove_dir_all(artifact).await
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(%error, path = artifact, "could not remove failed local Stalwart backup");
            }
        }
        BackupTargetKind::S3 => {
            if let Some(s3) = s3
                && let Err(error) = s3.delete_prefix(artifact).await
            {
                tracing::warn!(%error, prefix = artifact, "could not remove failed S3 Stalwart backup");
            }
        }
    }
}

async fn run_stalwart_backup_task(client: &StalwartClient) -> Result<(), String> {
    let task_id = client
        .create_backup_task()
        .await
        .map_err(|error| format!("Could not start Stalwart backup task: {error}"))?;
    let deadline = Instant::now() + TASK_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            let _ = client.destroy_task(&task_id).await;
            return Err("Timed out waiting for the Stalwart backup task to finish.".to_owned());
        }
        match client.get_backup_task(&task_id).await {
            Ok(None) => return Ok(()),
            Ok(Some(BackupTaskState::Pending)) => {
                tokio::time::sleep(TASK_POLL_INTERVAL).await;
            }
            Ok(Some(BackupTaskState::Retry { reason })) => {
                let _ = client.destroy_task(&task_id).await;
                return Err(format!(
                    "Stalwart queued the backup for retry{}",
                    format_reason(reason.as_deref())
                ));
            }
            Ok(Some(BackupTaskState::Stalled { reason })) => {
                let _ = client.destroy_task(&task_id).await;
                return Err(format!(
                    "Stalwart backup repeatedly failed{}",
                    format_reason(reason.as_deref())
                ));
            }
            Ok(Some(BackupTaskState::Failed { reason })) => {
                let _ = client.destroy_task(&task_id).await;
                return Err(format!(
                    "Stalwart backup failed{}",
                    format_reason(reason.as_deref())
                ));
            }
            Ok(Some(BackupTaskState::Unknown(kind))) => {
                let _ = client.destroy_task(&task_id).await;
                return Err(format!(
                    "Stalwart backup task reported unknown status `{kind}`."
                ));
            }
            Err(error) => {
                let _ = client.destroy_task(&task_id).await;
                return Err(format!(
                    "Could not read Stalwart backup task status: {error}"
                ));
            }
        }
    }
}

fn format_reason(reason: Option<&str>) -> String {
    match reason {
        Some(reason) if !reason.trim().is_empty() => {
            let reason: String = reason.chars().take(300).collect();
            format!(": {reason}")
        }
        _ => String::new(),
    }
}

fn build_stalwart_target(
    state: &AppState,
    settings: &StoredBackupSettings,
) -> Result<BackupTargetConfig, String> {
    match settings.target {
        BackupTargetKind::Local => Ok(BackupTargetConfig::FileSystem {
            path: state.stalwart_backup_path.to_string_lossy().into_owned(),
        }),
        BackupTargetKind::S3 if settings.encryption_enabled => Ok(BackupTargetConfig::FileSystem {
            path: state.stalwart_backup_path.to_string_lossy().into_owned(),
        }),
        BackupTargetKind::S3 => {
            let secret_key = decrypt_s3_secret(state, settings)?;
            Ok(BackupTargetConfig::S3 {
                bucket: settings
                    .s3_bucket
                    .clone()
                    .ok_or_else(|| "S3 bucket is not configured.".to_owned())?,
                endpoint: settings
                    .s3_endpoint
                    .clone()
                    .ok_or_else(|| "S3 endpoint is not configured.".to_owned())?,
                region: settings.s3_region.clone(),
                access_key: settings
                    .s3_access_key
                    .clone()
                    .ok_or_else(|| "S3 access key is not configured.".to_owned())?,
                secret_key,
                key_prefix: format!("{}stalwart/", settings.s3_prefix),
            })
        }
    }
}

fn build_s3_client(state: &AppState, settings: &StoredBackupSettings) -> Result<S3Client, String> {
    let secret_key = decrypt_s3_secret(state, settings)?;
    S3Client::new(S3Config {
        endpoint: settings
            .s3_endpoint
            .clone()
            .ok_or_else(|| "S3 endpoint is not configured.".to_owned())?,
        region: settings.s3_region.clone(),
        bucket: settings
            .s3_bucket
            .clone()
            .ok_or_else(|| "S3 bucket is not configured.".to_owned())?,
        access_key: settings
            .s3_access_key
            .clone()
            .ok_or_else(|| "S3 access key is not configured.".to_owned())?,
        secret_key,
    })
    .map_err(|error| error.to_string())
}

fn decrypt_s3_secret(state: &AppState, settings: &StoredBackupSettings) -> Result<String, String> {
    let encrypted = settings
        .s3_secret_key_encrypted
        .as_deref()
        .ok_or_else(|| "S3 secret key is not configured.".to_owned())?;
    let bytes = state.master_key.decrypt_secret(encrypted).map_err(|_| {
        "The stored S3 secret key could not be decrypted. Re-enter it in backup settings."
            .to_owned()
    })?;
    String::from_utf8(bytes).map_err(|_| "The stored S3 secret key is not valid text.".to_owned())
}

fn decrypt_backup_key(
    state: &AppState,
    settings: &StoredBackupSettings,
) -> Result<Option<[u8; 32]>, String> {
    if !settings.encryption_enabled {
        return Ok(None);
    }
    let encrypted = settings
        .encryption_key_encrypted
        .as_deref()
        .ok_or_else(|| {
            "Backup encryption is enabled, but no backup encryption key is stored. Re-enter it in backup settings."
                .to_owned()
        })?;
    let bytes = state.master_key.decrypt_secret(encrypted).map_err(|_| {
        "The stored backup encryption key could not be decrypted. Re-enter it in backup settings."
            .to_owned()
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "The stored backup encryption key is not valid text.".to_owned())?;
    Ok(Some(parse_backup_key(&text)?))
}

fn client_backup_path_for_target(target: &BackupTargetConfig) -> Result<PathBuf, String> {
    match target {
        BackupTargetConfig::FileSystem { path } => Ok(PathBuf::from(path)),
        _ => Err("Local backup path requested for a non-filesystem target.".to_owned()),
    }
}

async fn finish_backup(
    state: &AppState,
    run_id: i64,
    trigger: &str,
    admin_id: Option<i64>,
    settings: &StoredBackupSettings,
    result: Result<BackupArtifacts, String>,
    started: Instant,
) {
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let audit_metadata;
    let audit_result;
    let audit_action;
    match result {
        Ok(artifacts) => {
            audit_action = "backup.completed";
            audit_result = "success";
            audit_metadata = json!({
                "run_id": run_id,
                "trigger": trigger,
                "target": settings.target.as_str(),
                "stalwart_backup_name": artifacts.stalwart_backup_name,
                "stalwart_size_bytes": artifacts.stalwart_size_bytes,
                "sqlite_backup_name": artifacts.sqlite_backup_name,
                "sqlite_size_bytes": artifacts.sqlite_size_bytes
            })
            .to_string();
            // Prune older runs before marking this one successful so the
            // dashboard never shows a finished backup with stale retention
            // flags. The current run is not committed as successful yet and
            // therefore counts as the first kept artifact.
            if let Err(error) = apply_retention(state, settings, true).await {
                tracing::warn!(%error, "backup retention cleanup failed");
            }
            let mut transaction = match state.db.begin().await {
                Ok(transaction) => transaction,
                Err(error) => {
                    tracing::error!(%error, run_id, "could not begin backup completion transaction");
                    return;
                }
            };
            let updated = sqlx::query(
                "UPDATE backup_runs
                 SET status = 'success',
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                     duration_ms = ?,
                     stalwart_backup_name = ?,
                     stalwart_artifact = ?,
                     stalwart_size_bytes = ?,
                     sqlite_backup_name = ?,
                     sqlite_artifact = ?,
                     sqlite_size_bytes = ?,
                     error = NULL
                 WHERE id = ?",
            )
            .bind(duration_ms)
            .bind(&artifacts.stalwart_backup_name)
            .bind(&artifacts.stalwart_artifact)
            .bind(artifacts.stalwart_size_bytes)
            .bind(&artifacts.sqlite_backup_name)
            .bind(&artifacts.sqlite_artifact)
            .bind(artifacts.sqlite_size_bytes)
            .bind(run_id)
            .execute(&mut *transaction)
            .await;
            if let Err(error) = updated {
                tracing::error!(%error, run_id, "could not record successful backup run");
                return;
            }
            if let Err(error) = insert_audit(
                &mut transaction,
                AuditEntry {
                    actor_type: if admin_id.is_some() {
                        "admin"
                    } else {
                        "system"
                    },
                    actor_id: admin_id,
                    action: audit_action,
                    target_type: "backup_run",
                    target_id: &run_id.to_string(),
                    result: audit_result,
                    metadata: Some(&audit_metadata),
                },
            )
            .await
            {
                tracing::error!(%error, run_id, "could not audit backup completion");
                return;
            }
            if let Err(error) = transaction.commit().await {
                tracing::error!(%error, run_id, "could not commit backup completion");
                return;
            }
            tracing::info!(
                run_id,
                trigger,
                target = settings.target.as_str(),
                duration_ms,
                "backup completed"
            );
        }
        Err(message) => {
            let message: String = message.chars().take(500).collect();
            audit_action = "backup.failed";
            audit_result = "failed";
            audit_metadata = json!({
                "run_id": run_id,
                "trigger": trigger,
                "target": settings.target.as_str(),
                "error": message
            })
            .to_string();
            let mut transaction = match state.db.begin().await {
                Ok(transaction) => transaction,
                Err(error) => {
                    tracing::error!(%error, run_id, "could not begin failed backup transaction");
                    return;
                }
            };
            let updated = sqlx::query(
                "UPDATE backup_runs
                 SET status = 'failed',
                     finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                     duration_ms = ?,
                     error = ?
                 WHERE id = ?",
            )
            .bind(duration_ms)
            .bind(&message)
            .bind(run_id)
            .execute(&mut *transaction)
            .await;
            if let Err(error) = updated {
                tracing::error!(%error, run_id, "could not record failed backup run");
                return;
            }
            if let Err(error) = insert_audit(
                &mut transaction,
                AuditEntry {
                    actor_type: if admin_id.is_some() {
                        "admin"
                    } else {
                        "system"
                    },
                    actor_id: admin_id,
                    action: audit_action,
                    target_type: "backup_run",
                    target_id: &run_id.to_string(),
                    result: audit_result,
                    metadata: Some(&audit_metadata),
                },
            )
            .await
            {
                tracing::error!(%error, run_id, "could not audit backup failure");
                return;
            }
            if let Err(error) = transaction.commit().await {
                tracing::error!(%error, run_id, "could not commit backup failure");
                return;
            }
            tracing::warn!(run_id, trigger, target = settings.target.as_str(), error = %message, "backup failed");
            crate::notifications::notify_backup_failed(
                state,
                run_id,
                trigger,
                settings.target.as_str(),
                &message,
            );
        }
    }
}

async fn apply_retention(
    state: &AppState,
    settings: &StoredBackupSettings,
    pending_current_run: bool,
) -> Result<(), String> {
    let rows = sqlx::query(
        "SELECT id, target, stalwart_artifact, sqlite_artifact
         FROM backup_runs
         WHERE status = 'success' AND artifact_pruned_at IS NULL
         ORDER BY id DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|error| error.to_string())?;
    let configured_keep = usize::try_from(settings.retention_count).unwrap_or(usize::MAX);
    let keep = if pending_current_run {
        configured_keep.saturating_sub(1)
    } else {
        configured_keep
    };
    if rows.len() <= keep {
        return Ok(());
    }
    let needs_s3 = rows.iter().skip(keep).any(|row| {
        row.try_get::<String, _>("target")
            .is_ok_and(|target| target == "s3")
    });
    let s3 = if needs_s3 {
        match build_s3_client(state, settings) {
            Ok(client) => Some(client),
            Err(error) => {
                tracing::warn!(%error, "could not initialize S3 client for retention cleanup");
                None
            }
        }
    } else {
        None
    };
    let mut pruned = 0_usize;
    for row in rows.into_iter().skip(keep) {
        let run_id: i64 = row.try_get("id").map_err(|error| error.to_string())?;
        let target = row
            .try_get::<String, _>("target")
            .map_err(|error| error.to_string())?;
        let stalwart_artifact: Option<String> = row
            .try_get("stalwart_artifact")
            .map_err(|error| error.to_string())?;
        let sqlite_artifact: Option<String> = row
            .try_get("sqlite_artifact")
            .map_err(|error| error.to_string())?;
        let cleanup_result = match target.as_str() {
            "local" => {
                if let Some(path) = sqlite_artifact.as_deref() {
                    cleanup_local_file(Path::new(path)).await;
                }
                if let Some(path) = stalwart_artifact.as_deref()
                    && let Err(error) = tokio::fs::remove_dir_all(path).await
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    Err(format!("could not remove local backup {path}: {error}"))
                } else {
                    Ok(())
                }
            }
            "s3" => match s3.as_ref() {
                Some(s3) => {
                    let mut failure = None;
                    if let Some(key) = sqlite_artifact.as_deref()
                        && let Err(error) = s3.delete_object(key).await
                    {
                        failure = Some(format!("could not delete S3 snapshot {key}: {error}"));
                    }
                    if failure.is_none()
                        && let Some(prefix) = stalwart_artifact.as_deref()
                        && let Err(error) = s3.delete_prefix(prefix).await
                    {
                        failure = Some(format!("could not delete S3 backup {prefix}: {error}"));
                    }
                    match failure {
                        Some(error) => Err(error),
                        None => Ok(()),
                    }
                }
                None => Err("S3 retention cleanup is unavailable for this old run.".to_owned()),
            },
            _ => Ok(()),
        };
        match cleanup_result {
            Ok(()) => {
                sqlx::query(
                    "UPDATE backup_runs
                     SET artifact_pruned_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                     WHERE id = ?",
                )
                .bind(run_id)
                .execute(&state.db)
                .await
                .map_err(|error| error.to_string())?;
                pruned += 1;
            }
            Err(error) => {
                tracing::warn!(run_id, %error, "could not prune old backup artifacts");
            }
        }
    }
    if pruned > 0 {
        tracing::info!(
            target = settings.target.as_str(),
            pruned,
            "pruned old backup artifacts"
        );
    }
    Ok(())
}

/// The snapshot is taken while the current run row exists as `running`. Remove
/// that transient row so restoring the snapshot does not later look like a
/// failed backup after interrupted-run recovery runs on startup.
async fn remove_current_run_from_snapshot(path: &Path, run_id: i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false);
    let pool = match sqlx::SqlitePool::connect_with(options).await {
        Ok(pool) => pool,
        Err(error) => {
            tracing::warn!(%error, "could not open SQLite snapshot to trim active run row");
            return;
        }
    };
    if let Err(error) = sqlx::query("DELETE FROM backup_runs WHERE id = ?")
        .bind(run_id)
        .execute(&pool)
        .await
    {
        tracing::warn!(%error, run_id, "could not trim active run row from SQLite snapshot");
    }
    pool.close().await;
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    let _ = tokio::fs::remove_file(journal).await;
}

async fn snapshot_database(db: &SqlitePool, path: &Path) -> Result<(), String> {
    let escaped = path.to_string_lossy().replace('\'', "''");
    let statement = format!("VACUUM INTO '{escaped}'");
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
        .execute(db)
        .await
        .map_err(|error| format!("Could not create SQLite snapshot: {error}"))?;
    if !path.exists() {
        return Err(format!(
            "SQLite did not create the snapshot at {}.",
            path.display()
        ));
    }
    Ok(())
}

async fn create_private_dir(path: &Path) -> std::io::Result<()> {
    tokio::fs::create_dir_all(path).await?;
    set_directory_mode(path)
}

#[cfg(unix)]
fn set_directory_mode(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_directory_mode(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

async fn restrict_snapshot_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .await
            .map_err(|error| format!("Could not restrict SQLite snapshot permissions: {error}"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

async fn cleanup_local_file(path: &Path) {
    if let Err(error) = tokio::fs::remove_file(path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, path = %path.display(), "could not remove temporary snapshot");
    }
}

fn list_local_backup_names(path: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("backup-") {
            names.push(name);
        }
    }
    names.sort();
    names
}

fn directory_size(path: &Path) -> std::io::Result<u64> {
    let mut total = 0_u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                total = total.saturating_add(entry.metadata()?.len());
            }
        }
    }
    Ok(total)
}

fn compact_timestamp() -> String {
    let formatted = format_rfc3339(SystemTime::now());
    format!(
        "{}{}{}T{}{}{}Z",
        &formatted[0..4],
        &formatted[5..7],
        &formatted[8..10],
        &formatted[11..13],
        &formatted[14..16],
        &formatted[17..19]
    )
}

fn validate_schedule(schedule_hours: i64, retention_count: i64) -> Result<(), ApiError> {
    if !(1..=168).contains(&schedule_hours) {
        return Err(ApiError::bad_request(
            "Backup schedule must be between 1 and 168 hours.",
        ));
    }
    if !(1..=365).contains(&retention_count) {
        return Err(ApiError::bad_request(
            "Backup retention must keep between 1 and 365 successful backups.",
        ));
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

fn normalize_endpoint(raw: &str) -> Result<String, String> {
    if raw.chars().count() > MAX_S3_ENDPOINT_LENGTH {
        return Err(format!(
            "S3 endpoint must be at most {MAX_S3_ENDPOINT_LENGTH} characters."
        ));
    }
    crate::s3::normalize_endpoint(raw).map_err(|error| error.to_string())
}

fn normalize_region(raw: &str) -> Result<String, String> {
    let region = raw.trim();
    if region.is_empty() || region.chars().count() > MAX_S3_REGION_LENGTH {
        return Err(format!(
            "S3 region must be between 1 and {MAX_S3_REGION_LENGTH} characters."
        ));
    }
    if !region
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(
            "S3 region may contain only letters, digits, hyphens, and underscores.".to_owned(),
        );
    }
    Ok(region.to_owned())
}

fn normalize_bucket(raw: &str) -> Result<String, String> {
    let bucket = raw.trim();
    if bucket.is_empty() || bucket.len() > MAX_S3_BUCKET_LENGTH {
        return Err(format!(
            "S3 bucket name must be between 1 and {MAX_S3_BUCKET_LENGTH} characters."
        ));
    }
    let bytes = bucket.as_bytes();
    let starts_alnum = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let ends_alnum =
        bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit();
    if !starts_alnum || !ends_alnum {
        return Err(
            "S3 bucket name must start and end with a lowercase letter or digit.".to_owned(),
        );
    }
    if bucket.contains("..")
        || !bucket.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
        })
    {
        return Err(
            "S3 bucket name may contain only lowercase letters, digits, hyphens, and dots."
                .to_owned(),
        );
    }
    Ok(bucket.to_owned())
}

fn normalize_prefix(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().count() > MAX_S3_PREFIX_LENGTH {
        return Err(format!(
            "S3 key prefix must be at most {MAX_S3_PREFIX_LENGTH} characters."
        ));
    }
    if trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
        || trimmed.split('/').any(|segment| segment == "..")
        || trimmed.starts_with('/')
    {
        return Err("S3 key prefix contains an invalid path segment.".to_owned());
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(
            "S3 key prefix may contain only letters, digits, hyphens, underscores, dots, and slashes."
                .to_owned(),
        );
    }
    let mut prefix = trimmed.trim_end_matches('/').to_owned();
    prefix.push('/');
    Ok(prefix)
}

fn normalize_access_key(raw: &str) -> Result<String, String> {
    let key = raw.trim();
    if key.is_empty() || key.chars().count() > MAX_S3_ACCESS_KEY_LENGTH {
        return Err(format!(
            "S3 access key ID must be between 1 and {MAX_S3_ACCESS_KEY_LENGTH} characters."
        ));
    }
    if key.chars().any(char::is_control) {
        return Err("S3 access key ID must not contain control characters.".to_owned());
    }
    Ok(key.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn creates_and_restores_sqlite_snapshot() {
        let dir = std::env::temp_dir().join(format!("dmail-snapshot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::connect_database(&dir.join("live.db")).await.unwrap();
        sqlx::query("INSERT INTO audit_logs (actor_type, action, result) VALUES ('system', 'test.snapshot', 'success')")
            .execute(&db)
            .await
            .unwrap();
        let snapshot = dir.join("snapshot.db");
        snapshot_database(&db, &snapshot).await.unwrap();
        assert!(snapshot.exists());
        db.close().await;

        let restore_target = dir.join("restored.db");
        assert!(
            restore_sqlite_snapshot(&snapshot, &restore_target, false)
                .await
                .is_ok()
        );
        assert!(
            restore_sqlite_snapshot(&snapshot, &restore_target, false)
                .await
                .is_err()
        );
        assert!(
            restore_sqlite_snapshot(&snapshot, &restore_target, true)
                .await
                .is_ok()
        );
        let restored = crate::connect_database(&restore_target).await.unwrap();
        let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_logs")
            .fetch_all(&restored)
            .await
            .unwrap();
        assert!(actions.contains(&"test.snapshot".to_owned()));
        restored.close().await;

        let not_sqlite = dir.join("not-sqlite.db");
        std::fs::write(&not_sqlite, b"not a database").unwrap();
        assert!(
            restore_sqlite_snapshot(&not_sqlite, &dir.join("new.db"), true)
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn detects_due_runs_and_marks_interrupted_runs_failed() {
        let db = crate::connect_in_memory_database().await.unwrap();
        assert!(backup_is_due(&db, 6).await.unwrap());
        sqlx::query(
            "INSERT INTO backup_runs (trigger, target, status, started_at)
             VALUES ('schedule', 'local', 'running', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        )
        .execute(&db)
        .await
        .unwrap();
        assert!(!backup_is_due(&db, 6).await.unwrap());
        sqlx::query(
            "UPDATE backup_runs
             SET status = 'success',
                 started_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-7 hours')",
        )
        .execute(&db)
        .await
        .unwrap();
        assert!(backup_is_due(&db, 6).await.unwrap());
        assert!(!backup_is_due(&db, 8).await.unwrap());

        sqlx::query(
            "INSERT INTO backup_runs (trigger, target, status) VALUES ('schedule', 'local', 'running')",
        )
        .execute(&db)
        .await
        .unwrap();
        mark_interrupted_runs(&db).await.unwrap();
        let status: String = sqlx::query_scalar(
            "SELECT status FROM backup_runs WHERE id = (SELECT MAX(id) FROM backup_runs)",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(status, "failed");
        let error: Option<String> = sqlx::query_scalar(
            "SELECT error FROM backup_runs WHERE id = (SELECT MAX(id) FROM backup_runs)",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(error.unwrap_or_default().contains("restarted"));
    }

    #[test]
    fn validates_schedule_ranges() {
        assert!(validate_schedule(1, 1).is_ok());
        assert!(validate_schedule(168, 365).is_ok());
        assert!(validate_schedule(0, 10).is_err());
        assert!(validate_schedule(169, 10).is_err());
        assert!(validate_schedule(6, 0).is_err());
        assert!(validate_schedule(6, 366).is_err());
    }

    #[test]
    fn normalizes_s3_values() {
        assert_eq!(
            normalize_bucket(" dmail-backups ").unwrap(),
            "dmail-backups"
        );
        assert!(normalize_bucket("Dmail").is_err());
        assert!(normalize_bucket("bad/bucket").is_err());
        assert_eq!(normalize_prefix("/team/mail").unwrap(), "team/mail/");
        assert_eq!(normalize_prefix("").unwrap(), "");
        assert!(normalize_prefix("team/../mail").is_err());
        assert_eq!(normalize_region("us-east-1").unwrap(), "us-east-1");
        assert!(normalize_region("us east").is_err());
        assert_eq!(compact_timestamp().len(), 16);
    }
    #[tokio::test]
    async fn verifies_plain_and_encrypted_backups_and_rejects_bad_manifests() {
        let dir = crate::crypto::random_bytes::<8>()
            .map(|bytes| data_encoding::HEXLOWER.encode(&bytes))
            .map(|token| {
                std::env::temp_dir()
                    .join(format!("dmail-verify-test-{}-{token}", std::process::id()))
            })
            .unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::connect_database(&dir.join("live.db")).await.unwrap();
        let snapshot = dir.join("snapshot.db");
        snapshot_database(&db, &snapshot).await.unwrap();
        db.close().await;
        let key = parse_backup_key(&"55".repeat(32)).unwrap();
        let wrong = parse_backup_key(&"66".repeat(32)).unwrap();

        let plain = verify_backup_path(&snapshot, None).await.unwrap();
        assert_eq!(plain.kind, "sqlite");
        assert!(!plain.encrypted);
        assert!(plain.detail.contains("instance_state"));
        let encrypted_snapshot = dir.join("snapshot.db.enc");
        encrypt_backup_file(&snapshot, &encrypted_snapshot, &key)
            .await
            .unwrap();
        assert!(verify_backup_path(&encrypted_snapshot, None).await.is_err());
        assert!(
            verify_backup_path(&encrypted_snapshot, Some(&wrong))
                .await
                .is_err()
        );
        let encrypted = verify_backup_path(&encrypted_snapshot, Some(&key))
            .await
            .unwrap();
        assert!(encrypted.encrypted);
        assert_eq!(encrypted.kind, "sqlite");
        let not_sqlite = dir.join("bad.db");
        std::fs::write(&not_sqlite, b"not sqlite").unwrap();
        assert!(verify_backup_path(&not_sqlite, None).await.is_err());

        let stalwart = dir.join("backup-plain");
        std::fs::create_dir_all(stalwart.join("data")).unwrap();
        std::fs::write(
            stalwart.join("manifest.json"),
            r#"{"version":1,"name":"backup-test","files":[{"name":"000001.sst","size":4}]}"#,
        )
        .unwrap();
        std::fs::write(stalwart.join("data/000001.sst"), b"data").unwrap();
        let verified = verify_backup_path(&stalwart, None).await.unwrap();
        assert_eq!(verified.kind, "stalwart");
        assert!(!verified.encrypted);
        assert_eq!(verified.files, 2);
        let encrypted_dir = dir.join("backup-enc");
        std::fs::create_dir_all(&encrypted_dir).unwrap();
        std::fs::write(
            encrypted_dir.join("manifest.json"),
            r#"{"version":1,"name":"backup-test","files":[{"name":"000001.sst","size":4}]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(encrypted_dir.join("data")).unwrap();
        std::fs::write(encrypted_dir.join("data/000001.sst"), b"data").unwrap();
        encrypt_backup_directory(&encrypted_dir, &key)
            .await
            .unwrap();
        assert!(verify_backup_path(&encrypted_dir, None).await.is_err());
        let verified = verify_backup_path(&encrypted_dir, Some(&key))
            .await
            .unwrap();
        assert!(verified.encrypted);
        assert_eq!(verified.kind, "stalwart");

        let missing_manifest = dir.join("missing-manifest");
        std::fs::create_dir_all(missing_manifest.join("data")).unwrap();
        std::fs::write(missing_manifest.join("data/000001.sst"), b"data").unwrap();
        assert!(verify_backup_path(&missing_manifest, None).await.is_err());
        let bad_manifest = dir.join("bad-manifest");
        std::fs::create_dir_all(bad_manifest.join("data")).unwrap();
        std::fs::write(
            bad_manifest.join("manifest.json"),
            r#"{"files":[{"name":"../escape"}]}"#,
        )
        .unwrap();
        assert!(verify_backup_path(&bad_manifest, None).await.is_err());
        let missing_file = dir.join("missing-file");
        std::fs::create_dir_all(missing_file.join("data")).unwrap();
        std::fs::write(
            missing_file.join("manifest.json"),
            r#"{"files":[{"name":"does-not-exist"}]}"#,
        )
        .unwrap();
        assert!(verify_backup_path(&missing_file, None).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
