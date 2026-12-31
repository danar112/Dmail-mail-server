//! GitHub stable-release checks, signed release-manifest verification, update
//! policy/history, and the narrow Unix-socket client for host-side dmail-updater.
//!
//! Dmail never talks to Docker Engine for updates. It only verifies fetched
//! release metadata and asks the host-side updater (when installed) to perform
//! a verified update; otherwise the admin UI shows manual update instructions.

use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use data_encoding::HEXLOWER;
use reqwest::{Client, Response, redirect::Policy};
use ring::signature::{ED25519, UnparsedPublicKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};

use crate::{
    AppState, VERSION,
    admin::require_superadmin,
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    doctor::format_rfc3339,
    error::ApiError,
    notifications,
};

/// Official repository that is allowed to provide stable update releases.
pub const OFFICIAL_REPOSITORY: &str = "danar112/Dmail-mail-server";
/// Stalwart engine version this Dmail build is tested with and can update alongside.
pub const SUPPORTED_STALWART_VERSION: &str = "1.3.2";
/// Official Dmail image repository required by signed release manifests.
pub const OFFICIAL_IMAGE: &str = "ghcr.io/danar112/dmail-mail-server";
/// Stalwart image supported alongside this Dmail release.
pub const OFFICIAL_STALWART_IMAGE: &str = "stalwartlabs/stalwart:v1.3.2";
/// Compose file/schema generation understood by this Dmail build.
pub const COMPOSE_SCHEMA_VERSION: u32 = 1;
/// Release manifest schema understood by this Dmail build.
pub const RELEASE_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Protocol version spoken over the local dmail-updater Unix socket.
pub const UPDATER_PROTOCOL_VERSION: u32 = 1;

const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
const DEFAULT_UPDATER_SOCKET: &str = "/run/dmail-updater/updater.sock";
// Production release-signing public key (private key is stored only in the
// GitHub Actions secret DMAIL_RELEASE_SIGNING_KEY and used by the release
// workflow to sign release.json assets).
const DEFAULT_UPDATE_PUBLIC_KEY_HEX: &str =
    "aacef9351e16cb937435fb0789908013960ce4b740fca2afdab3182ba900dd64";

const UPDATE_CHECK_TIMEOUT: Duration = Duration::from_secs(12);
const ASSET_TIMEOUT: Duration = Duration::from_secs(15);
const UPDATER_IO_TIMEOUT: Duration = Duration::from_secs(2);
const RELEASE_JSON_MAX_BYTES: usize = 1024 * 1024;
const MANIFEST_MAX_BYTES: usize = 64 * 1024;
const CHECKSUM_MAX_BYTES: usize = 512;
const SIGNATURE_MAX_BYTES: usize = 1024;
const RELEASE_NOTES_MAX_CHARS: usize = 12_000;
const RELEASE_NAME_MAX_CHARS: usize = 200;
const RUN_HISTORY_LIMIT: i64 = 25;
const SCHEDULER_INTERVAL: Duration = Duration::from_secs(60);
const DEFAULT_RATE_LIMIT_BACKOFF_SECONDS: u64 = 900;
const MAX_RATE_LIMIT_BACKOFF_SECONDS: u64 = 86_400;
const UPDATER_MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct UpdateSettings {
    pub github_api_base: String,
    pub public_key: Vec<u8>,
    pub updater_socket: PathBuf,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            github_api_base: DEFAULT_GITHUB_API_BASE.to_owned(),
            public_key: decode_hex_key(DEFAULT_UPDATE_PUBLIC_KEY_HEX)
                .expect("built-in update verification key is valid"),
            updater_socket: PathBuf::from(DEFAULT_UPDATER_SOCKET),
        }
    }
}

impl UpdateSettings {
    /// Build settings from optional host environment overrides.
    ///
    /// The repository itself is not configurable: checks always target the
    /// official Dmail repository. The API base, verification key, and updater
    /// socket overrides exist for local testing and packaged deployments.
    pub fn from_env() -> Self {
        let mut settings = Self::default();
        if let Ok(base) = std::env::var("DMAIL_UPDATE_GITHUB_API_BASE") {
            let trimmed = base.trim().trim_end_matches('/').to_owned();
            if valid_http_base(&trimmed) {
                settings.github_api_base = trimmed;
            } else if !trimmed.is_empty() {
                tracing::warn!("ignoring invalid DMAIL_UPDATE_GITHUB_API_BASE");
            }
        }
        if let Ok(raw_key) = std::env::var("DMAIL_UPDATE_PUBLIC_KEY_HEX") {
            match decode_hex_key(raw_key.trim()) {
                Ok(key) => settings.public_key = key,
                Err(_) => tracing::warn!(
                    "ignoring invalid DMAIL_UPDATE_PUBLIC_KEY_HEX; using built-in update key"
                ),
            }
        }
        if let Ok(socket) = std::env::var("DMAIL_UPDATER_SOCKET") {
            let trimmed = socket.trim();
            if !trimmed.is_empty() {
                settings.updater_socket = PathBuf::from(trimmed);
            }
        }
        settings
    }
}

fn valid_http_base(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

fn decode_hex_key(value: &str) -> Result<Vec<u8>, ()> {
    if value.len() != 64 {
        return Err(());
    }
    let bytes = HEXLOWER
        .decode(value.to_ascii_lowercase().as_bytes())
        .map_err(|_| ())?;
    if bytes.len() != 32 {
        return Err(());
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    NotifyOnly,
    AutoApply,
}

impl UpdateMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotifyOnly => "notify_only",
            Self::AutoApply => "auto_apply",
        }
    }

    fn from_db(value: &str) -> Self {
        match value {
            "auto_apply" => Self::AutoApply,
            _ => Self::NotifyOnly,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdatePolicy {
    pub enabled: bool,
    pub mode: UpdateMode,
    pub check_interval_hours: i64,
    pub maintenance_start_hour: i64,
    pub maintenance_end_hour: i64,
    pub updated_at: Option<String>,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: UpdateMode::NotifyOnly,
            check_interval_hours: 6,
            maintenance_start_hour: 3,
            maintenance_end_hour: 5,
            updated_at: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicyRequest {
    pub enabled: bool,
    pub mode: UpdateMode,
    pub check_interval_hours: i64,
    pub maintenance_start_hour: i64,
    pub maintenance_end_hour: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StalwartCompatibility {
    pub version: String,
    pub image: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub product: String,
    pub version: String,
    pub tag: String,
    pub commit: String,
    pub image: String,
    pub image_digest: String,
    pub min_updater_version: String,
    pub compose_schema: u32,
    pub stalwart: StalwartCompatibility,
    pub auto_update_safe: bool,
    pub migration_reversible: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateReleaseInfo {
    pub version: String,
    pub tag: String,
    pub name: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes: String,
    pub manifest: Option<ReleaseManifest>,
    pub eligible: bool,
    pub ineligibility_reason: Option<String>,
    pub install_ready: bool,
    pub install_block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateStateInfo {
    pub last_checked_at: Option<String>,
    pub last_check_status: Option<String>,
    pub last_check_error: Option<String>,
    pub backoff_until: Option<String>,
    pub notified_version: Option<String>,
    pub banner_dismissed_version: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateUpdaterStatus {
    pub available: bool,
    pub status: String,
    pub version: Option<String>,
    pub protocol: Option<u32>,
    pub busy: Option<bool>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
struct UpdaterRunResult {
    status: String,
    finished_at: Option<String>,
    duration_ms: Option<i64>,
    rollback_attempted: bool,
    rollback_succeeded: Option<bool>,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateManualInfo {
    pub required: bool,
    pub reason: Option<String>,
    pub instructions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateBannerInfo {
    pub visible: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateRunItem {
    pub id: i64,
    pub from_version: String,
    pub to_version: String,
    pub trigger: String,
    pub status: String,
    pub image_digest: Option<String>,
    pub signature_verified: bool,
    pub rollback_attempted: bool,
    pub rollback_succeeded: Option<bool>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
    pub error: Option<String>,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateDashboardResponse {
    pub current_version: &'static str,
    pub update_available: bool,
    pub maintenance_window_open: bool,
    pub banner: UpdateBannerInfo,
    pub policy: UpdatePolicy,
    pub state: UpdateStateInfo,
    pub latest: Option<UpdateReleaseInfo>,
    pub updater: UpdateUpdaterStatus,
    pub manual_update: UpdateManualInfo,
    pub runs: Vec<UpdateRunItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckOutcome {
    Success,
    UpToDate,
    RateLimited,
    Error,
}

impl UpdateCheckOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::UpToDate => "up_to_date",
            Self::RateLimited => "rate_limited",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Default, Clone)]
struct StoredUpdateState {
    etag: Option<String>,
    last_checked_at: Option<String>,
    last_check_status: Option<String>,
    last_check_error: Option<String>,
    backoff_until: Option<String>,
    latest_version: Option<String>,
    latest_tag: Option<String>,
    latest_name: Option<String>,
    latest_release_url: Option<String>,
    latest_published_at: Option<String>,
    latest_notes: Option<String>,
    latest_manifest_json: Option<String>,
    latest_manifest_asset_url: Option<String>,
    latest_manifest_sha256_url: Option<String>,
    latest_manifest_signature_url: Option<String>,
    latest_eligible: bool,
    latest_ineligibility_reason: Option<String>,
    latest_verified_at: Option<String>,
    notified_version: Option<String>,
    banner_dismissed_version: Option<String>,
    last_auto_apply_version: Option<String>,
    last_auto_apply_at: Option<String>,
    updated_at: Option<String>,
}

impl StoredUpdateState {
    fn clear_latest(&mut self) {
        self.latest_version = None;
        self.latest_tag = None;
        self.latest_name = None;
        self.latest_release_url = None;
        self.latest_published_at = None;
        self.latest_notes = None;
        self.latest_manifest_json = None;
        self.latest_manifest_asset_url = None;
        self.latest_manifest_sha256_url = None;
        self.latest_manifest_signature_url = None;
        self.latest_eligible = false;
        self.latest_ineligibility_reason = None;
        self.latest_verified_at = None;
    }
}

#[derive(Debug, Clone)]
struct ReleaseAssets {
    manifest_url: Option<String>,
    checksum_url: Option<String>,
    signature_url: Option<String>,
}

#[derive(Debug, Clone)]
struct ReleaseCandidate {
    version: Version,
    tag: String,
    name: String,
    release_url: String,
    published_at: Option<String>,
    notes: String,
    assets: ReleaseAssets,
}

enum ReleaseEvaluation {
    Candidate(Box<ReleaseCandidate>),
    UpToDate,
    Invalid(String),
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

pub(crate) async fn get_updates(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Result<Json<UpdateDashboardResponse>, ApiError> {
    Ok(Json(
        load_dashboard(&state.db, &state.update_settings).await?,
    ))
}

pub(crate) async fn update_policy(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdatePolicyRequest>, JsonRejection>,
) -> Result<Json<UpdateDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    validate_policy_request(&payload).map_err(ApiError::bad_request)?;

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE update_policy
         SET enabled = ?,
             mode = ?,
             check_interval_hours = ?,
             maintenance_start_hour = ?,
             maintenance_end_hour = ?,
             updated_by = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(i64::from(payload.enabled))
    .bind(payload.mode.as_str())
    .bind(payload.check_interval_hours)
    .bind(payload.maintenance_start_hour)
    .bind(payload.maintenance_end_hour)
    .bind(admin.admin_id)
    .execute(&mut *transaction)
    .await?;
    let metadata = json!({
        "enabled": payload.enabled,
        "mode": payload.mode.as_str(),
        "check_interval_hours": payload.check_interval_hours,
        "maintenance_start_hour": payload.maintenance_start_hour,
        "maintenance_end_hour": payload.maintenance_end_hour
    })
    .to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "update.policy_updated",
            target_type: "updates",
            target_id: "policy",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;
    tracing::info!(
        actor = admin.admin_id,
        mode = payload.mode.as_str(),
        interval_hours = payload.check_interval_hours,
        "update policy updated"
    );
    Ok(Json(
        load_dashboard(&state.db, &state.update_settings).await?,
    ))
}

pub(crate) async fn check_updates(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
) -> Result<Json<UpdateDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Ok(_guard) = state.update_check_lock.try_lock() else {
        return Err(ApiError::conflict(
            "update_check_running",
            "An update check is already running. Try again shortly.",
        ));
    };
    let outcome = match check_for_updates(&state.db, &state.update_settings, true).await {
        Ok(outcome) => outcome,
        Err(error) => {
            let backoff = active_backoff(&state.db).await.ok().flatten();
            let metadata = json!({
                "outcome": "rate_limited",
                "backoff_until": backoff
            })
            .to_string();
            let _ = write_audit(
                &state.db,
                "admin",
                Some(admin.admin_id),
                "update.checked",
                "updates",
                "github",
                "rate_limited",
                Some(&metadata),
            )
            .await;
            return Err(error);
        }
    };
    let current = load_state(&state.db).await?;
    let metadata = json!({
        "outcome": outcome.as_str(),
        "latest_version": current.latest_version,
        "eligible": current.latest_eligible,
        "reason": current.latest_ineligibility_reason
    })
    .to_string();
    write_audit(
        &state.db,
        "admin",
        Some(admin.admin_id),
        "update.checked",
        "updates",
        "github",
        outcome.as_str(),
        Some(&metadata),
    )
    .await?;
    if let Err(error) = maybe_notify_update_available(&state).await {
        tracing::warn!(?error, "could not dispatch update notification");
    }
    Ok(Json(
        load_dashboard(&state.db, &state.update_settings).await?,
    ))
}

pub(crate) async fn apply_update(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
) -> Result<Json<UpdateDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    request_apply_internal(
        &state.db,
        &state.update_settings,
        "manual",
        "admin",
        Some(admin.admin_id),
    )
    .await?;
    Ok(Json(
        load_dashboard(&state.db, &state.update_settings).await?,
    ))
}

pub(crate) async fn dismiss_banner(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
) -> Result<Json<UpdateDashboardResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let stored = load_state(&state.db).await?;
    let Some(version) = stored.latest_version.clone() else {
        return Err(ApiError::bad_request(
            "There is no available update to dismiss.",
        ));
    };
    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE update_state
         SET banner_dismissed_version = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(&version)
    .execute(&mut *transaction)
    .await?;
    let metadata = json!({ "version": version }).to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "update.banner_dismissed",
            target_type: "updates",
            target_id: &version,
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(
        load_dashboard(&state.db, &state.update_settings).await?,
    ))
}

// ---------------------------------------------------------------------------
// CLI support and scheduler
// ---------------------------------------------------------------------------

pub async fn cli_status(
    db: &SqlitePool,
    settings: &UpdateSettings,
) -> Result<UpdateDashboardResponse, String> {
    load_dashboard(db, settings)
        .await
        .map_err(|error| error.message().to_owned())
}

pub async fn cli_check(
    db: &SqlitePool,
    settings: &UpdateSettings,
) -> Result<(UpdateCheckOutcome, UpdateDashboardResponse), String> {
    let outcome = check_for_updates(db, settings, true)
        .await
        .map_err(|error| error.message().to_owned())?;
    let state = load_state(db)
        .await
        .map_err(|error| format!("Could not load update state: {error}"))?;
    let metadata = json!({
        "outcome": outcome.as_str(),
        "latest_version": state.latest_version,
        "eligible": state.latest_eligible,
        "reason": state.latest_ineligibility_reason
    })
    .to_string();
    write_audit(
        db,
        "cli",
        None,
        "update.checked",
        "updates",
        "github",
        outcome.as_str(),
        Some(&metadata),
    )
    .await
    .map_err(|error| format!("Could not write audit log: {error}"))?;
    let dashboard = load_dashboard(db, settings)
        .await
        .map_err(|error| error.message().to_owned())?;
    Ok((outcome, dashboard))
}

pub async fn cli_apply(
    db: &SqlitePool,
    settings: &UpdateSettings,
) -> Result<UpdateDashboardResponse, String> {
    request_apply_internal(db, settings, "manual", "cli", None)
        .await
        .map_err(|error| error.message().to_owned())?;
    load_dashboard(db, settings)
        .await
        .map_err(|error| error.message().to_owned())
}

/// Render a compact, secret-free update status for the CLI.
pub fn render_status_text(dashboard: &UpdateDashboardResponse) -> String {
    let mut output = String::new();
    output.push_str(&format!(
        "Dmail update status\nRunning version: {}\n",
        dashboard.current_version
    ));
    output.push_str(&format!(
        "Policy: {} ({}) · every {}h · maintenance {:02}:00-{:02}:00 UTC{}\n",
        if dashboard.policy.enabled {
            "enabled"
        } else {
            "disabled"
        },
        dashboard.policy.mode.as_str(),
        dashboard.policy.check_interval_hours,
        dashboard.policy.maintenance_start_hour,
        dashboard.policy.maintenance_end_hour,
        if dashboard.maintenance_window_open {
            " (window open)"
        } else {
            ""
        }
    ));
    match &dashboard.state.last_checked_at {
        Some(checked) => {
            output.push_str(&format!(
                "Last check: {} at {}{}\n",
                dashboard
                    .state
                    .last_check_status
                    .as_deref()
                    .unwrap_or("unknown"),
                checked,
                dashboard
                    .state
                    .last_check_error
                    .as_deref()
                    .map(|error| format!(" — {error}"))
                    .unwrap_or_default()
            ));
        }
        None => output.push_str("Last check: never\n"),
    }
    if let Some(backoff) = &dashboard.state.backoff_until {
        output.push_str(&format!("Backoff until: {backoff}\n"));
    }
    if let Some(latest) = &dashboard.latest {
        output.push_str(&format!(
            "Latest stable release: {} ({}) published {}\n",
            latest.version,
            latest.release_url,
            latest.published_at.as_deref().unwrap_or("unknown")
        ));
        output.push_str(&format!(
            "  Eligible: {} · install ready: {}{}\n",
            yes_no(latest.eligible),
            yes_no(latest.install_ready),
            latest
                .install_block_reason
                .as_deref()
                .map(|reason| format!(" — {reason}"))
                .unwrap_or_default()
        ));
        if let Some(manifest) = &latest.manifest {
            output.push_str(&format!(
                "  Image digest: {}\n  Manifest verified for commit {} with Stalwart {}; min updater {}\n",
                manifest.image_digest,
                manifest.commit,
                manifest.stalwart.version,
                manifest.min_updater_version
            ));
        }
    } else {
        output.push_str("Latest stable release: none known\n");
    }
    output.push_str(&format!(
        "Updater: {} {}{}\n",
        dashboard.updater.status,
        dashboard
            .updater
            .version
            .as_deref()
            .map(|version| format!("(version {version})"))
            .unwrap_or_default(),
        dashboard
            .updater
            .message
            .as_deref()
            .map(|message| format!(" — {message}"))
            .unwrap_or_default()
    ));
    if dashboard.manual_update.required {
        output.push_str("Manual update required:\n");
        if let Some(reason) = &dashboard.manual_update.reason {
            output.push_str(&format!("  Reason: {reason}\n"));
        }
        for step in &dashboard.manual_update.instructions {
            output.push_str(&format!("  - {step}\n"));
        }
    }
    if !dashboard.runs.is_empty() {
        output.push_str("Recent update runs:\n");
        for run in &dashboard.runs {
            output.push_str(&format!(
                "  #{} {} -> {} [{}] trigger={} started={}{}\n",
                run.id,
                run.from_version,
                run.to_version,
                run.status,
                run.trigger,
                run.started_at,
                run.error
                    .as_deref()
                    .map(|error| format!(" error={error}"))
                    .unwrap_or_default()
            ));
        }
    }
    output
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Start the background update check and auto-apply scheduler.
pub fn spawn_update_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SCHEDULER_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = scheduler_tick(&state).await {
                tracing::warn!(?error, "update scheduler tick failed");
            }
        }
    });
}

/// Run one update scheduler pass. Exposed for tests and local diagnostics.
pub async fn run_update_scheduler_tick(state: AppState) -> Result<(), ApiError> {
    scheduler_tick(&state).await
}

async fn scheduler_tick(state: &AppState) -> Result<(), ApiError> {
    sync_pending_update_runs(state).await?;
    let policy = load_policy(&state.db).await?;
    if policy.enabled
        && update_check_due(&state.db, policy.check_interval_hours).await?
        && let Ok(_guard) = state.update_check_lock.try_lock()
    {
        match check_for_updates(&state.db, &state.update_settings, false).await {
            Ok(outcome) => {
                tracing::debug!(
                    outcome = outcome.as_str(),
                    "scheduled update check completed"
                );
            }
            Err(error) => {
                tracing::warn!(?error, "scheduled update check skipped");
            }
        }
    }
    if let Err(error) = maybe_notify_update_available(state).await {
        tracing::warn!(?error, "could not dispatch update notification");
    }
    if policy.enabled && policy.mode == UpdateMode::AutoApply {
        let hour = current_utc_hour();
        if maintenance_window_open(
            policy.maintenance_start_hour,
            policy.maintenance_end_hour,
            hour,
        ) {
            attempt_auto_apply(state).await?;
        }
    }
    Ok(())
}

async fn attempt_auto_apply(state: &AppState) -> Result<(), ApiError> {
    let stored = load_state(&state.db).await?;
    let Some(version) = stored.latest_version.clone() else {
        return Ok(());
    };
    if !stored.latest_eligible {
        return Ok(());
    }
    if stored.last_auto_apply_version.as_deref() == Some(version.as_str()) {
        return Ok(());
    }
    let Some(manifest_json) = stored.latest_manifest_json.as_deref() else {
        return Ok(());
    };
    let Ok(manifest) = serde_json::from_str::<ReleaseManifest>(manifest_json) else {
        return Ok(());
    };
    let updater = updater_status(&state.update_settings).await;
    if !updater.available || updater_version_satisfies(&updater, &manifest) != Ok(true) {
        return Ok(());
    }
    let result =
        request_apply_internal(&state.db, &state.update_settings, "auto", "system", None).await;
    if let Err(error) = &result {
        tracing::warn!(
            error = %error.message(),
            version = %version,
            "automatic update request was not accepted"
        );
    }
    mark_auto_apply_attempt(&state.db, &version).await?;
    Ok(())
}

async fn mark_auto_apply_attempt(db: &SqlitePool, version: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE update_state
         SET last_auto_apply_version = ?,
             last_auto_apply_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(version)
    .execute(db)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Policy and state persistence
// ---------------------------------------------------------------------------

fn validate_policy_request(payload: &UpdatePolicyRequest) -> Result<(), String> {
    if !(1..=168).contains(&payload.check_interval_hours) {
        return Err("Check interval must be between 1 and 168 hours.".to_owned());
    }
    if !(0..=23).contains(&payload.maintenance_start_hour)
        || !(0..=23).contains(&payload.maintenance_end_hour)
    {
        return Err("Maintenance window hours must be between 0 and 23 UTC.".to_owned());
    }
    if payload.maintenance_start_hour == payload.maintenance_end_hour {
        return Err("Maintenance window start and end hours must differ.".to_owned());
    }
    Ok(())
}

async fn load_policy(db: &SqlitePool) -> Result<UpdatePolicy, sqlx::Error> {
    let row = sqlx::query(
        "SELECT enabled, mode, check_interval_hours, maintenance_start_hour,
                maintenance_end_hour, updated_at
         FROM update_policy WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(UpdatePolicy::default());
    };
    Ok(UpdatePolicy {
        enabled: row.try_get::<i64, _>("enabled")? != 0,
        mode: UpdateMode::from_db(&row.try_get::<String, _>("mode")?),
        check_interval_hours: row.try_get("check_interval_hours")?,
        maintenance_start_hour: row.try_get("maintenance_start_hour")?,
        maintenance_end_hour: row.try_get("maintenance_end_hour")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn load_state(db: &SqlitePool) -> Result<StoredUpdateState, sqlx::Error> {
    let row = sqlx::query(
        "SELECT etag, last_checked_at, last_check_status, last_check_error, backoff_until,
                latest_version, latest_tag, latest_name, latest_release_url, latest_published_at,
                latest_notes, latest_manifest_json, latest_manifest_asset_url,
                latest_manifest_sha256_url, latest_manifest_signature_url, latest_eligible,
                latest_ineligibility_reason, latest_verified_at, notified_version,
                banner_dismissed_version, last_auto_apply_version, last_auto_apply_at, updated_at
         FROM update_state WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(StoredUpdateState::default());
    };
    Ok(StoredUpdateState {
        etag: row.try_get("etag")?,
        last_checked_at: row.try_get("last_checked_at")?,
        last_check_status: row.try_get("last_check_status")?,
        last_check_error: row.try_get("last_check_error")?,
        backoff_until: row.try_get("backoff_until")?,
        latest_version: row.try_get("latest_version")?,
        latest_tag: row.try_get("latest_tag")?,
        latest_name: row.try_get("latest_name")?,
        latest_release_url: row.try_get("latest_release_url")?,
        latest_published_at: row.try_get("latest_published_at")?,
        latest_notes: row.try_get("latest_notes")?,
        latest_manifest_json: row.try_get("latest_manifest_json")?,
        latest_manifest_asset_url: row.try_get("latest_manifest_asset_url")?,
        latest_manifest_sha256_url: row.try_get("latest_manifest_sha256_url")?,
        latest_manifest_signature_url: row.try_get("latest_manifest_signature_url")?,
        latest_eligible: row.try_get::<i64, _>("latest_eligible")? != 0,
        latest_ineligibility_reason: row.try_get("latest_ineligibility_reason")?,
        latest_verified_at: row.try_get("latest_verified_at")?,
        notified_version: row.try_get("notified_version")?,
        banner_dismissed_version: row.try_get("banner_dismissed_version")?,
        last_auto_apply_version: row.try_get("last_auto_apply_version")?,
        last_auto_apply_at: row.try_get("last_auto_apply_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn save_state(db: &SqlitePool, state: &StoredUpdateState) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE update_state
         SET etag = ?,
             last_checked_at = ?,
             last_check_status = ?,
             last_check_error = ?,
             backoff_until = ?,
             latest_version = ?,
             latest_tag = ?,
             latest_name = ?,
             latest_release_url = ?,
             latest_published_at = ?,
             latest_notes = ?,
             latest_manifest_json = ?,
             latest_manifest_asset_url = ?,
             latest_manifest_sha256_url = ?,
             latest_manifest_signature_url = ?,
             latest_eligible = ?,
             latest_ineligibility_reason = ?,
             latest_verified_at = ?,
             notified_version = ?,
             banner_dismissed_version = ?,
             last_auto_apply_version = ?,
             last_auto_apply_at = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(&state.etag)
    .bind(&state.last_checked_at)
    .bind(&state.last_check_status)
    .bind(&state.last_check_error)
    .bind(&state.backoff_until)
    .bind(&state.latest_version)
    .bind(&state.latest_tag)
    .bind(&state.latest_name)
    .bind(&state.latest_release_url)
    .bind(&state.latest_published_at)
    .bind(&state.latest_notes)
    .bind(&state.latest_manifest_json)
    .bind(&state.latest_manifest_asset_url)
    .bind(&state.latest_manifest_sha256_url)
    .bind(&state.latest_manifest_signature_url)
    .bind(i64::from(state.latest_eligible))
    .bind(&state.latest_ineligibility_reason)
    .bind(&state.latest_verified_at)
    .bind(&state.notified_version)
    .bind(&state.banner_dismissed_version)
    .bind(&state.last_auto_apply_version)
    .bind(&state.last_auto_apply_at)
    .execute(db)
    .await?;
    Ok(())
}

async fn active_backoff(db: &SqlitePool) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar::<_, String>(
        "SELECT backoff_until FROM update_state
         WHERE id = 1
           AND backoff_until IS NOT NULL
           AND julianday(backoff_until) > julianday('now')",
    )
    .fetch_optional(db)
    .await
}

async fn update_check_due(db: &SqlitePool, interval_hours: i64) -> Result<bool, sqlx::Error> {
    let due = sqlx::query_scalar::<_, i64>(
        "SELECT CASE
            WHEN backoff_until IS NOT NULL
                 AND julianday(backoff_until) > julianday('now') THEN 0
            WHEN last_check_status = 'rate_limited' THEN 1
            WHEN last_checked_at IS NULL THEN 1
            WHEN (julianday('now') - julianday(last_checked_at)) * 24.0 >= ? THEN 1
            ELSE 0
         END
         FROM update_state WHERE id = 1",
    )
    .bind(interval_hours as f64)
    .fetch_optional(db)
    .await?;
    Ok(due.unwrap_or(1) != 0)
}

// ---------------------------------------------------------------------------
// GitHub release fetching and manifest verification
// ---------------------------------------------------------------------------

fn current_version() -> Version {
    Version::parse(VERSION).unwrap_or_else(|_| Version::new(0, 0, 0))
}

fn parse_stable_tag(tag: &str) -> Option<Version> {
    let raw = tag.strip_prefix('v')?;
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for part in &parts {
        if part.is_empty()
            || !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
    }
    let version = Version::parse(raw).ok()?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        return None;
    }
    Some(version)
}

fn asset_url(value: &Value, name: &str) -> Option<String> {
    value
        .get("assets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|asset| asset.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|asset| {
            asset
                .get("browser_download_url")
                .and_then(Value::as_str)
                .or_else(|| asset.get("url").and_then(Value::as_str))
        })
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(str::to_owned)
}

fn sanitize_notes(value: &str) -> String {
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    let filtered: String = normalized
        .chars()
        .map(|ch| {
            if ch == '\n' || ch == '\t' || !ch.is_control() {
                ch
            } else {
                ' '
            }
        })
        .collect();
    truncate_chars(filtered.trim(), RELEASE_NOTES_MAX_CHARS)
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut truncated: String = value.chars().take(max_chars).collect();
    truncated.push('…');
    truncated
}

fn canonical_release_url(tag: &str) -> String {
    format!("https://github.com/{OFFICIAL_REPOSITORY}/releases/tag/{tag}")
}

fn evaluate_release(value: &Value) -> ReleaseEvaluation {
    let draft = value.get("draft").and_then(Value::as_bool).unwrap_or(false);
    let prerelease = value
        .get("prerelease")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if draft || prerelease {
        return ReleaseEvaluation::Invalid(
            "GitHub returned a draft or pre-release instead of a stable release.".to_owned(),
        );
    }
    let Some(tag) = value
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
    else {
        return ReleaseEvaluation::Invalid("GitHub release has no tag name.".to_owned());
    };
    let Some(version) = parse_stable_tag(tag) else {
        return ReleaseEvaluation::Invalid(
            "GitHub release tag is not a stable vX.Y.Z version.".to_owned(),
        );
    };
    if version <= current_version() {
        return ReleaseEvaluation::UpToDate;
    }
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| truncate_chars(name, RELEASE_NAME_MAX_CHARS))
        .unwrap_or_else(|| format!("Dmail {version}"));
    let notes = value
        .get("body")
        .and_then(Value::as_str)
        .map(sanitize_notes)
        .unwrap_or_default();
    let expected_prefix = format!("https://github.com/{OFFICIAL_REPOSITORY}/releases/");
    let release_url = value
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|url| url.starts_with(&expected_prefix))
        .map(str::to_owned)
        .unwrap_or_else(|| canonical_release_url(tag));
    let published_at = value
        .get("published_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .map(str::to_owned);
    ReleaseEvaluation::Candidate(Box::new(ReleaseCandidate {
        version,
        tag: tag.to_owned(),
        name,
        release_url,
        published_at,
        notes,
        assets: ReleaseAssets {
            manifest_url: asset_url(value, "release.json"),
            checksum_url: asset_url(value, "release.json.sha256"),
            signature_url: asset_url(value, "release.json.sig"),
        },
    }))
}

fn compute_rate_limit_backoff(
    retry_after: Option<&str>,
    rate_limit_reset: Option<&str>,
    now_unix: u64,
) -> u64 {
    let mut seconds = DEFAULT_RATE_LIMIT_BACKOFF_SECONDS;
    if let Some(retry) = retry_after.and_then(|value| value.trim().parse::<u64>().ok()) {
        seconds = retry;
    } else if let Some(reset) = rate_limit_reset.and_then(|value| value.trim().parse::<u64>().ok())
        && reset > now_unix
    {
        seconds = reset.saturating_sub(now_unix).saturating_add(5);
    }
    seconds.clamp(1, MAX_RATE_LIMIT_BACKOFF_SECONDS)
}

fn sanitize_http_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "request timed out".to_owned()
    } else if error.is_connect() {
        "connection failed".to_owned()
    } else {
        truncate_chars(&error.to_string(), 200)
    }
}

async fn read_limited(response: Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    if let Some(length) = response.content_length()
        && length > max_bytes as u64
    {
        return Err("response is too large".to_owned());
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("response read failed: {}", sanitize_http_error(&error)))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err("response is too large".to_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn fetch_asset(client: &Client, url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "asset URL is invalid".to_owned())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err("asset URL must be an HTTP(S) URL without credentials".to_owned());
    }
    let response = client
        .get(parsed)
        .header(header::USER_AGENT, format!("Dmail/{VERSION}"))
        .send()
        .await
        .map_err(|error| format!("asset download failed: {}", sanitize_http_error(&error)))?;
    if !response.status().is_success() {
        return Err(format!(
            "asset download returned HTTP {}",
            response.status().as_u16()
        ));
    }
    read_limited(response, max_bytes).await
}

fn valid_image_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.contains('@')
        && !value.chars().any(char::is_whitespace)
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'/' | b':' | b'-')
        })
}

fn valid_sha256_digest(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("sha256:") else {
        return false;
    };
    rest.len() == 64
        && rest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_commit(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_manifest_shape(manifest: &ReleaseManifest) -> Result<(), String> {
    if manifest.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "Release manifest schema {} is not supported.",
            manifest.schema_version
        ));
    }
    if manifest.product != "dmail" {
        return Err("Release manifest is not for Dmail.".to_owned());
    }
    if manifest.version.chars().count() > 32 || Version::parse(&manifest.version).is_err() {
        return Err("Release manifest has an invalid version or tag.".to_owned());
    }
    if manifest.tag != format!("v{}", manifest.version) {
        return Err("Release manifest version and tag do not match.".to_owned());
    }
    if !valid_commit(&manifest.commit) {
        return Err("Release manifest has an invalid commit SHA.".to_owned());
    }
    if !valid_image_reference(&manifest.image) {
        return Err("Release manifest has an invalid image reference.".to_owned());
    }
    if manifest.image != OFFICIAL_IMAGE {
        return Err("Release manifest image must be the official Dmail image.".to_owned());
    }
    if !valid_sha256_digest(&manifest.image_digest) {
        return Err("Release manifest has an invalid image digest.".to_owned());
    }
    if Version::parse(&manifest.min_updater_version).is_err() {
        return Err("Release manifest has an invalid minimum updater version.".to_owned());
    }
    if manifest.compose_schema != COMPOSE_SCHEMA_VERSION {
        return Err(format!(
            "Release manifest requires unsupported Compose schema {}.",
            manifest.compose_schema
        ));
    }
    if manifest.stalwart.version.trim().is_empty() || manifest.stalwart.version.len() > 32 {
        return Err("Release manifest has an invalid Stalwart version.".to_owned());
    }
    if !valid_image_reference(&manifest.stalwart.image) {
        return Err("Release manifest has an invalid Stalwart image reference.".to_owned());
    }
    if manifest.stalwart.image != OFFICIAL_STALWART_IMAGE {
        return Err("Release manifest Stalwart image is not supported.".to_owned());
    }
    if !valid_sha256_digest(&manifest.stalwart.digest) {
        return Err("Release manifest has an invalid Stalwart image digest.".to_owned());
    }
    Ok(())
}

fn assess_manifest_compatibility(
    manifest: &ReleaseManifest,
    candidate_version: &Version,
    current: &Version,
) -> Result<(), String> {
    if candidate_version.to_string() != manifest.version
        || manifest.tag != format!("v{}", manifest.version)
    {
        return Err("Release manifest does not match the release version and tag.".to_owned());
    }
    if current.major != candidate_version.major {
        return Err("Major version updates require manual installation.".to_owned());
    }
    if !manifest.auto_update_safe {
        return Err("This release is marked manual-only (auto_update_safe is false).".to_owned());
    }
    if !manifest.migration_reversible {
        return Err(
            "This release includes database migrations that cannot be rolled back automatically."
                .to_owned(),
        );
    }
    if manifest.stalwart.version != SUPPORTED_STALWART_VERSION {
        return Err(format!(
            "This release requires Stalwart {}; engine upgrades must be performed manually.",
            manifest.stalwart.version
        ));
    }
    Ok(())
}

async fn verify_release_manifest(
    asset_client: &Client,
    settings: &UpdateSettings,
    candidate: &ReleaseCandidate,
) -> (Option<ReleaseManifest>, bool, Option<String>) {
    let Some(manifest_url) = candidate.assets.manifest_url.as_deref() else {
        return (
            None,
            false,
            Some("Release manifest asset is missing.".to_owned()),
        );
    };
    let Some(checksum_url) = candidate.assets.checksum_url.as_deref() else {
        return (
            None,
            false,
            Some("Release manifest checksum asset is missing.".to_owned()),
        );
    };
    let Some(signature_url) = candidate.assets.signature_url.as_deref() else {
        return (
            None,
            false,
            Some("Release manifest signature asset is missing.".to_owned()),
        );
    };
    if settings.public_key.len() != 32 {
        return (
            None,
            false,
            Some("Release signature verification key is not configured correctly.".to_owned()),
        );
    }
    let manifest_bytes = match fetch_asset(asset_client, manifest_url, MANIFEST_MAX_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                None,
                false,
                Some(format!("Could not download release manifest: {error}")),
            );
        }
    };
    let checksum_bytes = match fetch_asset(asset_client, checksum_url, CHECKSUM_MAX_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                None,
                false,
                Some(format!("Could not download release checksum: {error}")),
            );
        }
    };
    let signature_bytes = match fetch_asset(asset_client, signature_url, SIGNATURE_MAX_BYTES).await
    {
        Ok(bytes) => bytes,
        Err(error) => {
            return (
                None,
                false,
                Some(format!("Could not download release signature: {error}")),
            );
        }
    };
    let checksum_text = String::from_utf8_lossy(&checksum_bytes);
    let Some(expected_checksum) = checksum_text.split_whitespace().next() else {
        return (
            None,
            false,
            Some("Release checksum file is empty.".to_owned()),
        );
    };
    if expected_checksum.len() != 64
        || !expected_checksum
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return (
            None,
            false,
            Some("Release checksum file is invalid.".to_owned()),
        );
    }
    let actual_checksum = HEXLOWER.encode(&Sha256::digest(&manifest_bytes));
    if !expected_checksum.eq_ignore_ascii_case(&actual_checksum) {
        return (
            None,
            false,
            Some("Release manifest checksum does not match.".to_owned()),
        );
    }
    let signature_text = String::from_utf8_lossy(&signature_bytes);
    let signature = match BASE64_STANDARD.decode(signature_text.trim().replace(['\n', '\r'], "")) {
        Ok(bytes) if bytes.len() == 64 => bytes,
        _ => {
            return (
                None,
                false,
                Some("Release manifest signature is malformed.".to_owned()),
            );
        }
    };
    let public_key = UnparsedPublicKey::new(&ED25519, settings.public_key.as_slice());
    if public_key.verify(&manifest_bytes, &signature).is_err() {
        return (
            None,
            false,
            Some("Release manifest signature is invalid.".to_owned()),
        );
    }
    let manifest: ReleaseManifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(manifest) => manifest,
        Err(_) => {
            return (
                None,
                false,
                Some("Release manifest is not valid JSON for this schema.".to_owned()),
            );
        }
    };
    if let Err(reason) = validate_manifest_shape(&manifest) {
        return (None, false, Some(reason));
    }
    if manifest.version != candidate.version.to_string() || manifest.tag != candidate.tag {
        return (
            None,
            false,
            Some("Release manifest does not match the release version and tag.".to_owned()),
        );
    }
    let current = current_version();
    match assess_manifest_compatibility(&manifest, &candidate.version, &current) {
        Ok(()) => (Some(manifest), true, None),
        Err(reason) => (Some(manifest), false, Some(reason)),
    }
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

async fn check_for_updates(
    db: &SqlitePool,
    settings: &UpdateSettings,
    _manual: bool,
) -> Result<UpdateCheckOutcome, ApiError> {
    if let Some(until) = active_backoff(db).await? {
        return Err(ApiError::too_many_requests(
            "update_rate_limited",
            format!("GitHub API backoff is active until {until}."),
        ));
    }
    let mut state = load_state(db).await?;
    let now = SystemTime::now();
    let checked_at = format_rfc3339(now);
    let api_client = Client::builder()
        .timeout(UPDATE_CHECK_TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .user_agent(format!("Dmail/{VERSION}"))
        .build()
        .map_err(|error| {
            tracing::error!(%error, "could not build GitHub HTTP client");
            ApiError::internal()
        })?;
    let asset_client = Client::builder()
        .timeout(ASSET_TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .redirect(Policy::limited(5))
        .user_agent(format!("Dmail/{VERSION}"))
        .build()
        .map_err(|error| {
            tracing::error!(%error, "could not build release asset HTTP client");
            ApiError::internal()
        })?;
    let url = format!(
        "{}/repos/{OFFICIAL_REPOSITORY}/releases/latest",
        settings.github_api_base.trim_end_matches('/')
    );
    let mut request = api_client
        .get(&url)
        .header(header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(etag) = state.etag.as_deref().filter(|value| !value.is_empty()) {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            state.last_checked_at = Some(checked_at);
            state.last_check_status = Some("error".to_owned());
            state.last_check_error = Some(format!(
                "GitHub release request failed: {}",
                sanitize_http_error(&error)
            ));
            state.backoff_until = None;
            save_state(db, &state).await?;
            return Ok(UpdateCheckOutcome::Error);
        }
    };
    let status = response.status();
    let response_etag = response
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if status == StatusCode::NOT_MODIFIED {
        state.last_checked_at = Some(checked_at);
        state.last_check_status = Some(
            if state.latest_version.is_some() {
                "success"
            } else {
                "up_to_date"
            }
            .to_owned(),
        );
        state.last_check_error = None;
        state.backoff_until = None;
        let outcome = if state.latest_version.is_some() {
            UpdateCheckOutcome::Success
        } else {
            UpdateCheckOutcome::UpToDate
        };
        save_state(db, &state).await?;
        return Ok(outcome);
    }
    if status == StatusCode::NOT_FOUND {
        state.etag = response_etag;
        state.last_checked_at = Some(checked_at);
        state.last_check_status = Some("up_to_date".to_owned());
        state.last_check_error = None;
        state.backoff_until = None;
        state.clear_latest();
        save_state(db, &state).await?;
        return Ok(UpdateCheckOutcome::UpToDate);
    }
    if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let rate_limit_reset = response
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let backoff_seconds = compute_rate_limit_backoff(
            retry_after.as_deref(),
            rate_limit_reset.as_deref(),
            unix_seconds(now),
        );
        let until = format_rfc3339(now + Duration::from_secs(backoff_seconds));
        state.last_checked_at = Some(checked_at);
        state.last_check_status = Some("rate_limited".to_owned());
        state.last_check_error = Some(format!(
            "GitHub API rate limit or access denied (HTTP {}). Checks paused until {until}.",
            status.as_u16()
        ));
        state.backoff_until = Some(until);
        save_state(db, &state).await?;
        return Ok(UpdateCheckOutcome::RateLimited);
    }
    if !status.is_success() {
        state.last_checked_at = Some(checked_at);
        state.last_check_status = Some("error".to_owned());
        state.last_check_error = Some(format!("GitHub API returned HTTP {}.", status.as_u16()));
        state.backoff_until = None;
        save_state(db, &state).await?;
        return Ok(UpdateCheckOutcome::Error);
    }
    let body = match read_limited(response, RELEASE_JSON_MAX_BYTES).await {
        Ok(body) => body,
        Err(error) => {
            state.last_checked_at = Some(checked_at);
            state.last_check_status = Some("error".to_owned());
            state.last_check_error = Some(format!("GitHub release response failed: {error}"));
            state.backoff_until = None;
            save_state(db, &state).await?;
            return Ok(UpdateCheckOutcome::Error);
        }
    };
    let release_value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            state.last_checked_at = Some(checked_at);
            state.last_check_status = Some("error".to_owned());
            state.last_check_error = Some("GitHub release response was not valid JSON.".to_owned());
            state.backoff_until = None;
            save_state(db, &state).await?;
            return Ok(UpdateCheckOutcome::Error);
        }
    };
    match evaluate_release(&release_value) {
        ReleaseEvaluation::UpToDate => {
            state.etag = response_etag;
            state.last_checked_at = Some(checked_at);
            state.last_check_status = Some("up_to_date".to_owned());
            state.last_check_error = None;
            state.backoff_until = None;
            state.clear_latest();
            save_state(db, &state).await?;
            Ok(UpdateCheckOutcome::UpToDate)
        }
        ReleaseEvaluation::Invalid(message) => {
            state.etag = response_etag;
            state.last_checked_at = Some(checked_at);
            state.last_check_status = Some("error".to_owned());
            state.last_check_error = Some(message);
            state.backoff_until = None;
            state.clear_latest();
            save_state(db, &state).await?;
            Ok(UpdateCheckOutcome::Error)
        }
        ReleaseEvaluation::Candidate(candidate) => {
            let (manifest, eligible, reason) =
                verify_release_manifest(&asset_client, settings, &candidate).await;
            state.etag = response_etag;
            state.last_checked_at = Some(checked_at.clone());
            state.last_check_status = Some("success".to_owned());
            state.last_check_error = None;
            state.backoff_until = None;
            state.latest_version = Some(candidate.version.to_string());
            state.latest_tag = Some(candidate.tag);
            state.latest_name = Some(candidate.name);
            state.latest_release_url = Some(candidate.release_url);
            state.latest_published_at = candidate.published_at;
            state.latest_notes = Some(candidate.notes);
            state.latest_manifest_json = manifest
                .as_ref()
                .and_then(|value| serde_json::to_string(value).ok());
            state.latest_manifest_asset_url = candidate.assets.manifest_url;
            state.latest_manifest_sha256_url = candidate.assets.checksum_url;
            state.latest_manifest_signature_url = candidate.assets.signature_url;
            state.latest_eligible = eligible;
            state.latest_ineligibility_reason = reason;
            state.latest_verified_at = manifest.as_ref().map(|_| checked_at);
            save_state(db, &state).await?;
            Ok(UpdateCheckOutcome::Success)
        }
    }
}

// ---------------------------------------------------------------------------
// Dashboard, updates runs, and updater client
// ---------------------------------------------------------------------------

fn manual_update_instructions(tag: &str, release_url: &str) -> Vec<String> {
    vec![
        "Review the release notes and back up Dmail and Stalwart from Admin → Backup & restore (or the documented backup runbook).".to_owned(),
        "Keep .env, secrets/, and the Stalwart config.json in a safe place before changing versions.".to_owned(),
        format!(
            "Check out the release tag and start the published image (no local rebuild): git fetch --tags && git checkout {tag} && ./scripts/setup.sh"
        ),
        format!(
            "Or follow the manual upgrade steps in docs/INSTALL.md and the release page {release_url}."
        ),
        "Verify /healthz and run Dmail Doctor after restart. Do not upgrade Stalwart unless the release notes require it.".to_owned(),
    ]
}

fn load_manifest(state: &StoredUpdateState) -> Option<ReleaseManifest> {
    state
        .latest_manifest_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<ReleaseManifest>(raw).ok())
}

fn updater_version_satisfies(
    updater: &UpdateUpdaterStatus,
    manifest: &ReleaseManifest,
) -> Result<bool, String> {
    let required = Version::parse(&manifest.min_updater_version)
        .map_err(|_| "Release manifest has an invalid minimum updater version.".to_owned())?;
    let Some(version_text) = updater.version.as_deref() else {
        return Err("dmail-updater did not report its version.".to_owned());
    };
    let have = Version::parse(version_text)
        .map_err(|_| "dmail-updater did not report a valid version.".to_owned())?;
    Ok(have >= required)
}

fn current_utc_hour() -> i64 {
    ((unix_seconds(SystemTime::now()) % 86_400) / 3_600) as i64
}

fn maintenance_window_open(start_hour: i64, end_hour: i64, hour: i64) -> bool {
    if start_hour == end_hour {
        return false;
    }
    if start_hour < end_hour {
        hour >= start_hour && hour < end_hour
    } else {
        hour >= start_hour || hour < end_hour
    }
}

async fn load_dashboard(
    db: &SqlitePool,
    settings: &UpdateSettings,
) -> Result<UpdateDashboardResponse, ApiError> {
    let policy = load_policy(db).await?;
    let stored = load_state(db).await?;
    let updater = updater_status(settings).await;
    let manifest = load_manifest(&stored);

    let current = current_version();
    let mut latest = stored.latest_version.as_ref().and_then(|version| {
        let parsed = Version::parse(version).ok()?;
        if parsed <= current {
            return None;
        }
        let tag = stored
            .latest_tag
            .clone()
            .unwrap_or_else(|| format!("v{version}"));
        let release_url = stored
            .latest_release_url
            .clone()
            .unwrap_or_else(|| canonical_release_url(&tag));
        let reason = stored.latest_ineligibility_reason.clone();
        Some(UpdateReleaseInfo {
            version: version.clone(),
            tag,
            name: stored
                .latest_name
                .clone()
                .unwrap_or_else(|| format!("Dmail {version}")),
            release_url,
            published_at: stored.latest_published_at.clone(),
            notes: stored.latest_notes.clone().unwrap_or_default(),
            manifest: manifest.clone(),
            eligible: stored.latest_eligible,
            ineligibility_reason: reason,
            install_ready: false,
            install_block_reason: None,
        })
    });

    if let Some(release) = latest.as_mut() {
        let block_reason = if !release.eligible {
            release
                .ineligibility_reason
                .clone()
                .or_else(|| Some("This release requires a manual update.".to_owned()))
        } else if release.manifest.is_none() {
            Some("Release manifest is not verified.".to_owned())
        } else if !updater.available {
            Some(
                "The host-side dmail-updater service is not available. Follow the manual update instructions."
                    .to_owned(),
            )
        } else {
            match release.manifest.as_ref() {
                Some(manifest) => match updater_version_satisfies(&updater, manifest) {
                    Ok(true) => None,
                    Ok(false) => Some(format!(
                        "dmail-updater {} is older than the required {}.",
                        updater.version.as_deref().unwrap_or("unknown"),
                        manifest.min_updater_version
                    )),
                    Err(message) => Some(message),
                },
                None => Some("Release manifest is not verified.".to_owned()),
            }
        };
        release.install_ready = block_reason.is_none();
        release.install_block_reason = block_reason;
    }

    let update_available = latest.is_some();
    let install_ready = latest.as_ref().is_some_and(|release| release.install_ready);
    let banner_visible = latest.as_ref().is_some_and(|release| {
        stored.banner_dismissed_version.as_deref() != Some(release.version.as_str())
    });
    let manual_reason = latest
        .as_ref()
        .and_then(|release| release.install_block_reason.clone());
    let manual_update = UpdateManualInfo {
        required: update_available && !install_ready,
        reason: if update_available {
            manual_reason
        } else {
            None
        },
        instructions: latest
            .as_ref()
            .map(|release| manual_update_instructions(&release.tag, &release.release_url))
            .unwrap_or_default(),
    };
    let banner = UpdateBannerInfo {
        visible: banner_visible,
        version: if banner_visible {
            latest.as_ref().map(|release| release.version.clone())
        } else {
            None
        },
    };
    let runs = load_runs(db).await?;
    let state = UpdateStateInfo {
        last_checked_at: stored.last_checked_at,
        last_check_status: stored.last_check_status,
        last_check_error: stored.last_check_error,
        backoff_until: stored.backoff_until,
        notified_version: stored.notified_version,
        banner_dismissed_version: stored.banner_dismissed_version,
        updated_at: stored.updated_at,
    };
    Ok(UpdateDashboardResponse {
        current_version: VERSION,
        update_available,
        maintenance_window_open: maintenance_window_open(
            policy.maintenance_start_hour,
            policy.maintenance_end_hour,
            current_utc_hour(),
        ),
        banner,
        policy,
        state,
        latest,
        updater,
        manual_update,
        runs,
    })
}

async fn load_runs(db: &SqlitePool) -> Result<Vec<UpdateRunItem>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, from_version, to_version, trigger, status, image_digest,
                signature_verified, rollback_attempted, rollback_succeeded,
                started_at, finished_at, duration_ms, error, created_by
         FROM update_runs ORDER BY id DESC LIMIT ?",
    )
    .bind(RUN_HISTORY_LIMIT)
    .fetch_all(db)
    .await?;
    let mut runs = Vec::with_capacity(rows.len());
    for row in rows {
        runs.push(UpdateRunItem {
            id: row.try_get("id")?,
            from_version: row.try_get("from_version")?,
            to_version: row.try_get("to_version")?,
            trigger: row.try_get("trigger")?,
            status: row.try_get("status")?,
            image_digest: row.try_get("image_digest")?,
            signature_verified: row.try_get::<i64, _>("signature_verified")? != 0,
            rollback_attempted: row.try_get::<i64, _>("rollback_attempted")? != 0,
            rollback_succeeded: row
                .try_get::<Option<i64>, _>("rollback_succeeded")?
                .map(|value| value != 0),
            started_at: row.try_get("started_at")?,
            finished_at: row.try_get("finished_at")?,
            duration_ms: row.try_get("duration_ms")?,
            error: row.try_get("error")?,
            created_by: row.try_get("created_by")?,
        });
    }
    Ok(runs)
}

async fn updater_status(settings: &UpdateSettings) -> UpdateUpdaterStatus {
    let unavailable = |message: &str| UpdateUpdaterStatus {
        available: false,
        status: "unavailable".to_owned(),
        version: None,
        protocol: None,
        busy: None,
        message: Some(message.to_owned()),
    };
    let stream = match timeout(
        UPDATER_IO_TIMEOUT,
        UnixStream::connect(&settings.updater_socket),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => {
            return unavailable("dmail-updater socket is not available.");
        }
        Err(_) => {
            return unavailable("dmail-updater connection timed out.");
        }
    };
    match updater_command(stream, &json!({ "command": "status" })).await {
        Ok(payload) => {
            if payload.get("ok").and_then(Value::as_bool) != Some(true)
                || payload.get("service").and_then(Value::as_str) != Some("dmail-updater")
            {
                return UpdateUpdaterStatus {
                    available: false,
                    status: "error".to_owned(),
                    version: None,
                    protocol: None,
                    busy: None,
                    message: Some(
                        "dmail-updater returned an unexpected status response.".to_owned(),
                    ),
                };
            }
            let protocol = payload
                .get("protocol")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok());
            if protocol != Some(UPDATER_PROTOCOL_VERSION) {
                return UpdateUpdaterStatus {
                    available: false,
                    status: "error".to_owned(),
                    version: None,
                    protocol,
                    busy: None,
                    message: Some("dmail-updater uses an unsupported protocol version.".to_owned()),
                };
            }
            let version = payload
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            UpdateUpdaterStatus {
                available: true,
                status: "available".to_owned(),
                version,
                protocol,
                busy: payload.get("busy").and_then(Value::as_bool),
                message: None,
            }
        }
        Err(message) => UpdateUpdaterStatus {
            available: false,
            status: "error".to_owned(),
            version: None,
            protocol: None,
            busy: None,
            message: Some(message),
        },
    }
}

async fn updater_command(mut stream: UnixStream, payload: &Value) -> Result<Value, String> {
    let mut line = serde_json::to_string(payload)
        .map_err(|error| format!("could not encode updater request: {error}"))?;
    line.push('\n');
    timeout(UPDATER_IO_TIMEOUT, stream.write_all(line.as_bytes()))
        .await
        .map_err(|_| "dmail-updater request timed out.".to_owned())?
        .map_err(|error| format!("could not write to dmail-updater: {error}"))?;
    timeout(UPDATER_IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| "dmail-updater request timed out.".to_owned())?
        .map_err(|error| format!("could not flush dmail-updater request: {error}"))?;
    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    timeout(UPDATER_IO_TIMEOUT, reader.read_line(&mut response_line))
        .await
        .map_err(|_| "dmail-updater response timed out.".to_owned())?
        .map_err(|error| format!("could not read from dmail-updater: {error}"))?;
    if response_line.len() > UPDATER_MAX_RESPONSE_BYTES {
        return Err("dmail-updater response was too large.".to_owned());
    }
    serde_json::from_str(response_line.trim())
        .map_err(|_| "dmail-updater returned invalid JSON.".to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn write_audit(
    db: &SqlitePool,
    actor_type: &str,
    actor_id: Option<i64>,
    action: &str,
    target_type: &str,
    target_id: &str,
    result: &str,
    metadata: Option<&str>,
) -> Result<(), sqlx::Error> {
    let mut transaction = db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type,
            actor_id,
            action,
            target_type,
            target_id,
            result,
            metadata,
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

enum UpdaterApplyError {
    Unavailable,
    Rejected(String),
}

fn sanitize_updater_message(message: &str) -> String {
    truncate_chars(message.trim(), 240)
}

async fn send_updater_apply(
    settings: &UpdateSettings,
    payload: &Value,
) -> Result<(), UpdaterApplyError> {
    let stream = match timeout(
        UPDATER_IO_TIMEOUT,
        UnixStream::connect(&settings.updater_socket),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) | Err(_) => return Err(UpdaterApplyError::Unavailable),
    };
    let response = match updater_command(stream, payload).await {
        Ok(response) => response,
        Err(message) => {
            if message.contains("connect") || message.contains("timed out") {
                return Err(UpdaterApplyError::Unavailable);
            }
            return Err(UpdaterApplyError::Rejected(sanitize_updater_message(
                &message,
            )));
        }
    };
    if response.get("ok").and_then(Value::as_bool) == Some(true)
        && response.get("accepted").and_then(Value::as_bool) == Some(true)
    {
        return Ok(());
    }
    let message = response
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("update was not accepted");
    Err(UpdaterApplyError::Rejected(sanitize_updater_message(
        message,
    )))
}

async fn request_apply_internal(
    db: &SqlitePool,
    settings: &UpdateSettings,
    trigger: &'static str,
    actor_type: &'static str,
    actor_id: Option<i64>,
) -> Result<(), ApiError> {
    let stored = load_state(db).await?;
    let Some(version) = stored.latest_version.clone() else {
        return Err(ApiError::bad_request(
            "No newer Dmail release is available to install.",
        ));
    };
    let Some(tag) = stored.latest_tag.clone() else {
        return Err(ApiError::bad_request(
            "Release metadata is incomplete; check for updates again.",
        ));
    };
    let Some(release_url) = stored.latest_release_url.clone() else {
        return Err(ApiError::bad_request(
            "Release metadata is incomplete; check for updates again.",
        ));
    };
    if !stored.latest_eligible {
        let reason = stored
            .latest_ineligibility_reason
            .as_deref()
            .unwrap_or("This release requires a manual update.");
        let metadata = json!({
            "version": version,
            "tag": tag,
            "trigger": trigger,
            "reason": reason
        })
        .to_string();
        let _ = write_audit(
            db,
            actor_type,
            actor_id,
            "update.apply_blocked",
            "updates",
            &version,
            "failed",
            Some(&metadata),
        )
        .await;
        return Err(ApiError::conflict(
            "manual_update_required",
            format!("This release requires a manual update: {reason}"),
        ));
    }
    let Some(manifest_json) = stored.latest_manifest_json.clone() else {
        return Err(ApiError::conflict(
            "manual_update_required",
            "Release manifest is not verified; follow the manual update instructions.",
        ));
    };
    let manifest: ReleaseManifest = serde_json::from_str(&manifest_json).map_err(|_| {
        ApiError::conflict(
            "manual_update_required",
            "Release manifest is not valid; follow the manual update instructions.",
        )
    })?;
    let Some(manifest_url) = stored.latest_manifest_asset_url.clone() else {
        return Err(ApiError::conflict(
            "manual_update_required",
            "Release manifest metadata is incomplete; follow the manual update instructions.",
        ));
    };
    let Some(checksum_url) = stored.latest_manifest_sha256_url.clone() else {
        return Err(ApiError::conflict(
            "manual_update_required",
            "Release manifest metadata is incomplete; follow the manual update instructions.",
        ));
    };
    let Some(signature_url) = stored.latest_manifest_signature_url.clone() else {
        return Err(ApiError::conflict(
            "manual_update_required",
            "Release manifest metadata is incomplete; follow the manual update instructions.",
        ));
    };

    let updater = updater_status(settings).await;
    if !updater.available {
        let metadata = json!({
            "version": version,
            "trigger": trigger,
            "reason": "updater_unavailable"
        })
        .to_string();
        let _ = write_audit(
            db,
            actor_type,
            actor_id,
            "update.apply_blocked",
            "updates",
            &version,
            "failed",
            Some(&metadata),
        )
        .await;
        return Err(ApiError::service_unavailable(
            "updater_unavailable",
            "The host-side dmail-updater service is not available. Follow the manual update instructions.",
        ));
    }
    match updater_version_satisfies(&updater, &manifest) {
        Ok(true) => {}
        Ok(false) => {
            let message = format!(
                "dmail-updater {} is older than the required {}.",
                updater.version.as_deref().unwrap_or("unknown"),
                manifest.min_updater_version
            );
            let metadata = json!({
                "version": version,
                "trigger": trigger,
                "reason": "updater_version_too_old"
            })
            .to_string();
            let _ = write_audit(
                db,
                actor_type,
                actor_id,
                "update.apply_blocked",
                "updates",
                &version,
                "failed",
                Some(&metadata),
            )
            .await;
            return Err(ApiError::conflict("updater_version_too_old", message));
        }
        Err(message) => {
            let metadata = json!({
                "version": version,
                "trigger": trigger,
                "reason": "updater_version_invalid"
            })
            .to_string();
            let _ = write_audit(
                db,
                actor_type,
                actor_id,
                "update.apply_blocked",
                "updates",
                &version,
                "failed",
                Some(&metadata),
            )
            .await;
            return Err(ApiError::conflict("updater_version_too_old", message));
        }
    }

    let mut transaction = db.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO update_runs
            (from_version, to_version, trigger, status, image_digest, manifest_json, signature_verified, created_by)
         VALUES (?, ?, ?, 'requested', ?, ?, 1, ?)",
    )
    .bind(VERSION)
    .bind(&version)
    .bind(trigger)
    .bind(&manifest.image_digest)
    .bind(&manifest_json)
    .bind(actor_id)
    .execute(&mut *transaction)
    .await?;
    let run_id = inserted.last_insert_rowid();
    transaction.commit().await?;

    let payload = json!({
        "command": "apply",
        "protocol": UPDATER_PROTOCOL_VERSION,
        "run_id": run_id,
        "version": version,
        "tag": tag,
        "image": manifest.image,
        "image_digest": manifest.image_digest,
        "commit": manifest.commit,
        "manifest_url": manifest_url,
        "manifest_sha256_url": checksum_url,
        "manifest_signature_url": signature_url,
        "release_url": release_url,
        "requested_by": trigger
    });
    match send_updater_apply(settings, &payload).await {
        Ok(()) => {
            let metadata = json!({
                "run_id": run_id,
                "version": version,
                "tag": tag,
                "image_digest": manifest.image_digest,
                "trigger": trigger
            })
            .to_string();
            write_audit(
                db,
                actor_type,
                actor_id,
                "update.apply_requested",
                "updates",
                &version,
                "success",
                Some(&metadata),
            )
            .await?;
            tracing::info!(
                run_id,
                version = %version,
                trigger,
                "update request accepted by dmail-updater"
            );
            Ok(())
        }
        Err(UpdaterApplyError::Unavailable) => {
            mark_run_rejected(db, run_id, "dmail-updater became unavailable").await?;
            let metadata = json!({
                "run_id": run_id,
                "version": version,
                "trigger": trigger,
                "reason": "updater_unavailable"
            })
            .to_string();
            let _ = write_audit(
                db,
                actor_type,
                actor_id,
                "update.apply_blocked",
                "updates",
                &version,
                "failed",
                Some(&metadata),
            )
            .await;
            Err(ApiError::service_unavailable(
                "updater_unavailable",
                "The host-side dmail-updater service is not available. Follow the manual update instructions.",
            ))
        }
        Err(UpdaterApplyError::Rejected(message)) => {
            mark_run_rejected(db, run_id, &message).await?;
            let metadata = json!({
                "run_id": run_id,
                "version": version,
                "trigger": trigger,
                "reason": "updater_rejected",
                "error": message
            })
            .to_string();
            let _ = write_audit(
                db,
                actor_type,
                actor_id,
                "update.apply_requested",
                "updates",
                &version,
                "failed",
                Some(&metadata),
            )
            .await;
            Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "updater_error",
                format!("dmail-updater could not accept the update: {message}"),
            ))
        }
    }
}

async fn mark_run_rejected(db: &SqlitePool, run_id: i64, message: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE update_runs
         SET status = 'rejected',
             finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             duration_ms = 0,
             error = ?
         WHERE id = ? AND status = 'requested'",
    )
    .bind(truncate_chars(message.trim(), 500))
    .bind(run_id)
    .execute(db)
    .await?;
    Ok(())
}

async fn query_updater_run_status(
    settings: &UpdateSettings,
    run_id: i64,
) -> Result<Option<UpdaterRunResult>, String> {
    let stream = match timeout(
        UPDATER_IO_TIMEOUT,
        UnixStream::connect(&settings.updater_socket),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return Err("dmail-updater socket is not available.".to_owned()),
        Err(_) => return Err("dmail-updater connection timed out.".to_owned()),
    };
    let payload = updater_command(
        stream,
        &json!({ "command": "run_status", "run_id": run_id }),
    )
    .await?;
    if payload.get("ok").and_then(Value::as_bool) != Some(true) {
        let message = payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("dmail-updater run status failed");
        return Err(truncate_chars(message.trim(), 200));
    }
    if payload.get("found").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    let run = payload
        .get("run")
        .and_then(Value::as_object)
        .ok_or_else(|| "dmail-updater returned no run result.".to_owned())?;
    let status = run
        .get("status")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "dmail-updater run result has no status.".to_owned())?;
    if !matches!(status.as_str(), "success" | "failed" | "rolled_back") {
        return Err("dmail-updater returned an unsupported run status.".to_owned());
    }
    let result_run_id = run.get("run_id").and_then(Value::as_i64).unwrap_or(run_id);
    if result_run_id != run_id {
        return Err("dmail-updater returned a mismatched run result.".to_owned());
    }
    let finished_at = run
        .get("finished_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .map(str::to_owned);
    let duration_ms = run
        .get("duration_ms")
        .and_then(Value::as_i64)
        .filter(|value| *value >= 0);
    let rollback_attempted = run
        .get("rollback_attempted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rollback_succeeded = run.get("rollback_succeeded").and_then(Value::as_bool);
    let error = run
        .get("error")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| truncate_chars(value, 500));
    Ok(Some(UpdaterRunResult {
        status,
        finished_at,
        duration_ms,
        rollback_attempted,
        rollback_succeeded,
        error,
    }))
}

async fn sync_pending_update_runs(state: &AppState) -> Result<(), ApiError> {
    let rows = sqlx::query(
        "SELECT id, from_version, to_version
         FROM update_runs
         WHERE status IN ('requested', 'running')
         ORDER BY id
         LIMIT 20",
    )
    .fetch_all(&state.db)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let status = updater_status(&state.update_settings).await;
    if !status.available {
        return Ok(());
    }
    for row in rows {
        let run_id: i64 = row.try_get("id")?;
        let from_version: String = row.try_get("from_version")?;
        let to_version: String = row.try_get("to_version")?;
        let result = match query_updater_run_status(&state.update_settings, run_id).await {
            Ok(Some(result)) => result,
            Ok(None) => continue,
            Err(error) => {
                tracing::debug!(run_id, %error, "could not query updater run status");
                continue;
            }
        };
        let updated = sqlx::query(
            "UPDATE update_runs
             SET status = ?,
                 finished_at = COALESCE(?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                 duration_ms = ?,
                 rollback_attempted = ?,
                 rollback_succeeded = ?,
                 error = ?
             WHERE id = ? AND status IN ('requested', 'running')",
        )
        .bind(&result.status)
        .bind(&result.finished_at)
        .bind(result.duration_ms)
        .bind(i64::from(result.rollback_attempted))
        .bind(result.rollback_succeeded.map(i64::from))
        .bind(&result.error)
        .bind(run_id)
        .execute(&state.db)
        .await?;
        if updated.rows_affected() == 0 {
            continue;
        }
        let action = match result.status.as_str() {
            "success" => "update.completed",
            "rolled_back" => "update.rolled_back",
            _ => "update.failed",
        };
        let metadata = json!({
            "run_id": run_id,
            "from_version": from_version,
            "to_version": to_version,
            "status": result.status,
            "duration_ms": result.duration_ms,
            "rollback_attempted": result.rollback_attempted,
            "rollback_succeeded": result.rollback_succeeded,
            "error": result.error
        })
        .to_string();
        write_audit(
            &state.db,
            "system",
            None,
            action,
            "updates",
            &to_version,
            &result.status,
            Some(&metadata),
        )
        .await?;
        if let Err(error) = notifications::notify_update_result(
            state,
            run_id,
            &from_version,
            &to_version,
            &result.status,
            result.error.as_deref(),
            result.rollback_attempted,
            result.rollback_succeeded,
        )
        .await
        {
            tracing::warn!(
                ?error,
                run_id,
                "could not dispatch update result notification"
            );
        }
        tracing::info!(
            run_id,
            status = %result.status,
            to_version = %to_version,
            "update run result synchronized"
        );
    }
    Ok(())
}

async fn maybe_notify_update_available(state: &AppState) -> Result<(), ApiError> {
    let stored = load_state(&state.db).await?;
    let Some(version) = stored.latest_version.clone() else {
        return Ok(());
    };
    if stored.notified_version.as_deref() == Some(version.as_str()) {
        return Ok(());
    }
    let Some(tag) = stored.latest_tag.as_deref() else {
        return Ok(());
    };
    let release_url = stored
        .latest_release_url
        .clone()
        .unwrap_or_else(|| canonical_release_url(tag));
    let attempted = notifications::notify_update_available(
        state,
        &version,
        &release_url,
        stored.latest_eligible,
        stored.latest_ineligibility_reason.as_deref(),
    )
    .await?;
    if attempted {
        sqlx::query(
            "UPDATE update_state
             SET notified_version = ?,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = 1",
        )
        .bind(&version)
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(version: &str) -> ReleaseManifest {
        ReleaseManifest {
            schema_version: 1,
            product: "dmail".to_owned(),
            version: version.to_owned(),
            tag: format!("v{version}"),
            commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            image: "ghcr.io/danar112/dmail-mail-server".to_owned(),
            image_digest: format!("sha256:{}", "ab".repeat(32)),
            min_updater_version: "0.4.0-alpha.9".to_owned(),
            compose_schema: 1,
            stalwart: StalwartCompatibility {
                version: "1.3.2".to_owned(),
                image: "stalwartlabs/stalwart:v1.3.2".to_owned(),
                digest: format!("sha256:{}", "cd".repeat(32)),
            },
            auto_update_safe: true,
            migration_reversible: true,
        }
    }

    #[test]
    fn parses_only_stable_v_tags() {
        assert_eq!(
            parse_stable_tag("v1.2.3").map(|v| v.to_string()),
            Some("1.2.3".to_owned())
        );
        assert_eq!(parse_stable_tag("v0.4.0"), Version::parse("0.4.0").ok());
        assert!(parse_stable_tag("1.2.3").is_none());
        assert!(parse_stable_tag("v1.2").is_none());
        assert!(parse_stable_tag("v1.2.3-rc.1").is_none());
        assert!(parse_stable_tag("v1.2.3+build").is_none());
        assert!(parse_stable_tag("v01.2.3").is_none());
        assert!(parse_stable_tag("v1.2.x").is_none());
    }

    #[test]
    fn validates_policy_ranges() {
        let base = UpdatePolicyRequest {
            enabled: true,
            mode: UpdateMode::NotifyOnly,
            check_interval_hours: 6,
            maintenance_start_hour: 3,
            maintenance_end_hour: 5,
        };
        assert!(validate_policy_request(&base).is_ok());
        assert!(
            validate_policy_request(&UpdatePolicyRequest {
                check_interval_hours: 0,
                ..base
            })
            .is_err()
        );
        assert!(
            validate_policy_request(&UpdatePolicyRequest {
                check_interval_hours: 169,
                ..base
            })
            .is_err()
        );
        assert!(
            validate_policy_request(&UpdatePolicyRequest {
                maintenance_start_hour: 24,
                ..base
            })
            .is_err()
        );
        assert!(
            validate_policy_request(&UpdatePolicyRequest {
                maintenance_end_hour: 3,
                ..base
            })
            .is_err()
        );
    }

    #[test]
    fn maintenance_windows_handle_wraparound() {
        assert!(maintenance_window_open(3, 5, 3));
        assert!(maintenance_window_open(3, 5, 4));
        assert!(!maintenance_window_open(3, 5, 5));
        assert!(!maintenance_window_open(3, 5, 2));
        assert!(maintenance_window_open(23, 2, 23));
        assert!(maintenance_window_open(23, 2, 1));
        assert!(!maintenance_window_open(23, 2, 2));
        assert!(!maintenance_window_open(3, 3, 3));
    }

    #[test]
    fn validates_manifest_shape_and_compatibility() {
        let manifest = sample_manifest("0.4.0");
        assert!(validate_manifest_shape(&manifest).is_ok());
        let mut pre = sample_manifest("0.4.0-alpha.30");
        assert!(validate_manifest_shape(&pre).is_ok());
        pre.commit = "a".repeat(64);
        assert!(validate_manifest_shape(&pre).is_ok());
        let current = Version::parse("0.4.0-alpha.9").unwrap();
        let candidate = Version::parse("0.4.0").unwrap();
        assert!(assess_manifest_compatibility(&manifest, &candidate, &current).is_ok());

        let mut major = sample_manifest("1.0.0");
        assert!(
            assess_manifest_compatibility(
                &major,
                &Version::parse("1.0.0").unwrap(),
                &Version::parse("0.9.0").unwrap()
            )
            .is_err()
        );
        major.auto_update_safe = false;
        assert!(validate_manifest_shape(&major).is_ok());
        assert!(
            assess_manifest_compatibility(
                &major,
                &Version::parse("1.0.0").unwrap(),
                &Version::parse("1.0.0").unwrap()
            )
            .is_err()
        );

        let mut bad_digest = sample_manifest("0.4.0");
        bad_digest.image_digest = "sha256:xyz".to_owned();
        assert!(validate_manifest_shape(&bad_digest).is_err());

        let mut bad_image = sample_manifest("0.4.0");
        bad_image.image = "evil.example/other/image".to_owned();
        assert!(validate_manifest_shape(&bad_image).is_err());

        let mut bad_stalwart_image = sample_manifest("0.4.0");
        bad_stalwart_image.stalwart.image = "evil.example/stalwart:v1".to_owned();
        assert!(validate_manifest_shape(&bad_stalwart_image).is_err());

        let mut bad_stalwart = sample_manifest("0.4.0");
        bad_stalwart.stalwart.version = "1.4.0".to_owned();
        assert!(validate_manifest_shape(&bad_stalwart).is_ok());
        assert!(assess_manifest_compatibility(&bad_stalwart, &candidate, &current).is_err());

        let mut migration = sample_manifest("0.4.0");
        migration.migration_reversible = false;
        assert!(assess_manifest_compatibility(&migration, &candidate, &current).is_err());
    }

    #[test]
    fn evaluates_release_tags_draft_prerelease_and_downgrade() {
        let newer = json!({
            "draft": false,
            "prerelease": false,
            "tag_name": "v0.4.0",
            "name": "Dmail 0.4.0",
            "body": "Notes\r\n<script>alert(1)</script>",
            "html_url": "https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0",
            "published_at": "2026-12-29T00:00:00Z",
            "assets": [
                {"name": "release.json", "browser_download_url": "https://example.test/release.json"},
                {"name": "release.json.sha256", "browser_download_url": "https://example.test/release.json.sha256"},
                {"name": "release.json.sig", "browser_download_url": "https://example.test/release.json.sig"}
            ]
        });
        match evaluate_release(&newer) {
            ReleaseEvaluation::Candidate(candidate) => {
                assert_eq!(candidate.version.to_string(), "0.4.0");
                assert!(candidate.notes.contains("<script>"));
                assert_eq!(
                    candidate.assets.manifest_url.as_deref(),
                    Some("https://example.test/release.json")
                );
            }
            _ => panic!("expected candidate"),
        }
        let draft = json!({"draft": true, "prerelease": false, "tag_name": "v0.4.0"});
        assert!(matches!(
            evaluate_release(&draft),
            ReleaseEvaluation::Invalid(_)
        ));
        let prerelease = json!({"draft": false, "prerelease": true, "tag_name": "v0.4.0"});
        assert!(matches!(
            evaluate_release(&prerelease),
            ReleaseEvaluation::Invalid(_)
        ));
        let malformed_tag = json!({"draft": false, "prerelease": false, "tag_name": "v0.4.0-rc.1"});
        assert!(matches!(
            evaluate_release(&malformed_tag),
            ReleaseEvaluation::Invalid(_)
        ));
        let old = json!({"draft": false, "prerelease": false, "tag_name": "v0.4.0-alpha.9"});
        assert!(matches!(
            evaluate_release(&old),
            ReleaseEvaluation::Invalid(_)
        ));
        let same_major_old = json!({"draft": false, "prerelease": false, "tag_name": "v0.3.0"});
        assert!(matches!(
            evaluate_release(&same_major_old),
            ReleaseEvaluation::UpToDate
        ));
    }

    #[test]
    fn computes_rate_limit_backoff_from_headers() {
        assert_eq!(compute_rate_limit_backoff(Some("60"), None, 1_000), 60);
        assert_eq!(
            compute_rate_limit_backoff(Some("9999999"), None, 1_000),
            MAX_RATE_LIMIT_BACKOFF_SECONDS
        );
        assert_eq!(compute_rate_limit_backoff(None, Some("1060"), 1_000), 65);
        assert_eq!(
            compute_rate_limit_backoff(None, None, 1_000),
            DEFAULT_RATE_LIMIT_BACKOFF_SECONDS
        );
        assert_eq!(compute_rate_limit_backoff(Some("0"), None, 1_000), 1);
    }

    #[test]
    fn truncates_and_cleans_release_notes() {
        let notes = sanitize_notes("hello\r\nworld\u{0000}!");
        assert_eq!(notes, "hello\nworld !");
        let long = "a".repeat(RELEASE_NOTES_MAX_CHARS + 20);
        let shortened = truncate_chars(&long, RELEASE_NOTES_MAX_CHARS);
        assert!(shortened.ends_with('…'));
        assert_eq!(shortened.chars().count(), RELEASE_NOTES_MAX_CHARS + 1);
    }

    #[test]
    fn validates_settings_overrides() {
        assert!(valid_http_base("https://api.github.com"));
        assert!(valid_http_base("http://127.0.0.1:8080"));
        assert!(!valid_http_base("ftp://example.test"));
        assert!(!valid_http_base("https://user:pass@example.test"));
        assert_eq!(
            decode_hex_key(DEFAULT_UPDATE_PUBLIC_KEY_HEX).unwrap().len(),
            32
        );
        assert!(decode_hex_key("not-hex").is_err());
    }
}
