//! HTTP application for Dmail Mail Server.

mod admin;
mod antiabuse;
mod antispam;
mod auth;
mod autoconfig;
mod backup;
pub mod crypto;
mod db;
pub mod diagnostics;
pub mod doctor;
mod error;
pub mod logging;
mod logs;
mod mail;
mod mail_labels;
mod mail_rules;
mod notifications;
mod outbound;
mod password;
mod queue;
pub mod recovery;
mod relay;
mod s3;
mod security;
mod setup;
pub mod stalwart;
pub mod totp;
pub mod updates;
mod webmail;

use std::{path::PathBuf, sync::Arc};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::{get, patch, post},
};
use serde::Serialize;
use sqlx::SqlitePool;
use tower_http::services::{ServeDir, ServeFile};

pub use admin::{run_audit_retention_tick, spawn_audit_retention_scheduler};
mod backup_crypto;
pub use backup::{
    BackupVerification, restore_sqlite_snapshot, restore_sqlite_snapshot_with_key,
    snapshot_sqlite_database, spawn_backup_scheduler, verify_backup_path,
};
pub use backup_crypto::{
    decrypt_backup_directory as decrypt_stalwart_backup_directory, parse_backup_key,
};
pub use crypto::MasterKey;
pub use db::{connect_database, connect_in_memory_database};
use doctor::DoctorSettings;
pub use notifications::{run_notification_monitor_tick, spawn_notification_monitor};
use stalwart::StalwartClient;
pub use updates::{UpdateSettings, run_update_scheduler_tick, spawn_update_scheduler};

/// Short service name used in health and metadata responses.
pub const SERVICE_NAME: &str = "dmail";

/// Running Dmail server version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Git commit supplied at build time, or `"dev"` for local builds.
pub const BUILD_COMMIT: &str = match option_env!("DMAIL_BUILD_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};

const API_BODY_LIMIT_BYTES: usize = 16 * 1024;
// Base64 overhead plus JSON framing must fit the maximum configurable 20 MB attachment.
const MAIL_SEND_BODY_LIMIT_BYTES: usize = 32 * 1024 * 1024;

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    pub(crate) db: SqlitePool,
    pub(crate) setup_token: Option<Arc<str>>,
    pub(crate) master_key: Arc<MasterKey>,
    pub(crate) cookie_secure: bool,
    pub(crate) stalwart: Option<StalwartClient>,
    pub(crate) doctor_settings: DoctorSettings,
    pub(crate) backup_dir: Arc<PathBuf>,
    pub(crate) stalwart_backup_path: Arc<PathBuf>,
    pub(crate) backup_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) notification_smtp_host: Arc<str>,
    pub(crate) notification_smtp_port: u16,
    pub(crate) update_settings: UpdateSettings,
    pub(crate) update_check_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub fn new(
        db: SqlitePool,
        setup_token: Option<String>,
        master_key: MasterKey,
        cookie_secure: bool,
    ) -> Self {
        let backup_dir = std::env::var_os("DMAIL_BACKUP_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/backups"));
        let stalwart_backup_path = std::env::var_os("DMAIL_STALWART_BACKUP_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| backup_dir.join("stalwart"));
        let notification_smtp_host: Arc<str> = std::env::var("DMAIL_NOTIFICATION_SMTP_HOST")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_owned())
            .into();
        let notification_smtp_port = std::env::var("DMAIL_NOTIFICATION_SMTP_PORT")
            .ok()
            .and_then(|value| value.trim().parse::<u16>().ok())
            .filter(|port| *port != 0)
            .unwrap_or(25);
        Self {
            db,
            setup_token: setup_token.map(Arc::from),
            master_key: Arc::new(master_key),
            cookie_secure,
            stalwart: None,
            doctor_settings: DoctorSettings::default(),
            backup_dir: Arc::new(backup_dir),
            stalwart_backup_path: Arc::new(stalwart_backup_path),
            backup_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            notification_smtp_host,
            notification_smtp_port,
            update_settings: UpdateSettings::default(),
            update_check_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Attach a Stalwart management client for domain and mailbox operations.
    #[must_use]
    pub fn with_stalwart(mut self, stalwart: Option<StalwartClient>) -> Self {
        self.stalwart = stalwart;
        self
    }

    /// Configure Dmail Doctor hostname and DNS settings.
    #[must_use]
    pub fn with_doctor_settings(mut self, settings: DoctorSettings) -> Self {
        self.doctor_settings = settings;
        self
    }

    /// Configure where Dmail writes SQLite snapshots and where Stalwart writes
    /// local data-store backups. Both paths are visible inside the containers
    /// through the shared backup volume.
    #[must_use]
    pub fn with_backup_paths(mut self, backup_dir: PathBuf, stalwart_backup_path: PathBuf) -> Self {
        self.backup_dir = Arc::new(backup_dir);
        self.stalwart_backup_path = Arc::new(stalwart_backup_path);
        self
    }

    /// Configure the local SMTP host used for notification emails.
    #[must_use]
    pub fn with_notification_smtp(mut self, host: String, port: u16) -> Self {
        self.notification_smtp_host = host.into();
        self.notification_smtp_port = port;
        self
    }

    /// Configure GitHub/update verification and host-updater socket settings.
    #[must_use]
    pub fn with_update_settings(mut self, settings: UpdateSettings) -> Self {
        self.update_settings = settings;
        self
    }
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct MetaResponse {
    name: &'static str,
    description: &'static str,
    version: &'static str,
    commit: &'static str,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    code: &'static str,
    message: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: SERVICE_NAME,
        version: VERSION,
    })
}

async fn meta() -> Json<MetaResponse> {
    Json(MetaResponse {
        name: "Dmail",
        description: "Dmail Mail Server",
        version: VERSION,
        commit: BUILD_COMMIT,
    })
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    let defaults = [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ),
        (
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ),
        (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
    ];
    for (name, value) in defaults {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

async fn api_not_found() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            code: "not_found",
            message: "API route not found",
        }),
    )
}

/// Build the Dmail HTTP router.
///
/// When `web_dir` is provided, the built SvelteKit client is served from that
/// directory. `/` serves `index.html`; unknown non-API routes fall back to
/// `200.html` so the client-side router can handle them.
pub fn app(state: AppState, web_dir: Option<PathBuf>) -> Router {
    let api_v1 = Router::new()
        .route("/meta", get(meta))
        .route("/setup/status", get(setup::status))
        .route("/setup", post(setup::complete))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/logout-all", post(auth::logout_all))
        .route("/auth/session", get(auth::session_info))
        .route("/auth/totp/setup", post(auth::totp_setup))
        .route("/auth/totp/enable", post(auth::totp_enable))
        .route("/auth/totp/verify", post(auth::totp_verify))
        .route("/admin/overview", get(admin::overview))
        .route(
            "/admin/admins",
            get(admin::list_admins).post(admin::create_admin),
        )
        .route("/admin/audit-logs", get(admin::audit_logs))
        .route("/admin/audit-logs/export", get(admin::export_audit_logs))
        .route(
            "/admin/audit-settings",
            get(admin::get_audit_settings).put(admin::update_audit_settings),
        )
        .route(
            "/admin/domains",
            get(admin::list_domains).post(admin::create_domain),
        )
        .route(
            "/admin/domains/{id}/dns-check",
            post(admin::check_domain_dns),
        )
        .route(
            "/admin/domains/{id}/dkim/rotate",
            post(admin::rotate_domain_dkim),
        )
        .route(
            "/admin/mailboxes",
            get(admin::list_mailboxes).post(admin::create_mailbox),
        )
        .route(
            "/admin/mailboxes/{id}",
            patch(admin::update_mailbox).delete(admin::delete_mailbox),
        )
        .route(
            "/admin/mailboxes/{id}/aliases",
            post(admin::create_mailbox_alias),
        )
        .route(
            "/admin/mailboxes/{id}/aliases/{key}",
            axum::routing::delete(admin::delete_mailbox_alias),
        )
        .route(
            "/admin/domains/{id}/catch-all",
            patch(admin::update_domain_catch_all),
        )
        .route(
            "/admin/mailing-lists",
            get(admin::list_mailing_lists).post(admin::create_mailing_list),
        )
        .route(
            "/admin/mailing-lists/{id}",
            patch(admin::update_mailing_list).delete(admin::delete_mailing_list),
        )
        .route(
            "/admin/outbound",
            get(outbound::get_outbound).put(outbound::update_outbound),
        )
        .route("/admin/outbound/test", post(outbound::test_outbound))
        .route(
            "/admin/antispam",
            get(antispam::get_antispam).put(antispam::update_antispam),
        )
        .route(
            "/admin/antiabuse",
            get(antiabuse::get_antiabuse).put(antiabuse::update_antiabuse),
        )
        .route(
            "/admin/security",
            get(security::get_security).put(security::update_security),
        )
        .route(
            "/admin/backups",
            get(backup::get_backups).put(backup::update_backups),
        )
        .route("/admin/backups/test", post(backup::test_backup_connection))
        .route("/admin/backups/run", post(backup::run_backup_now))
        .route(
            "/admin/notifications",
            get(notifications::get_notifications).put(notifications::update_notifications),
        )
        .route(
            "/admin/notifications/test",
            post(notifications::test_notifications),
        )
        .route("/admin/logs", get(logs::list_logs))
        .route("/admin/queue", get(queue::list_queue))
        .route("/admin/queue/{id}/retry", post(queue::retry_queued_message))
        .route(
            "/admin/queue/{id}",
            axum::routing::delete(queue::delete_queued_message),
        )
        .route("/admin/doctor", get(admin::doctor))
        .route("/admin/diagnostics", get(diagnostics::download_diagnostics))
        .route(
            "/admin/updates",
            get(updates::get_updates).put(updates::update_policy),
        )
        .route("/admin/updates/check", post(updates::check_updates))
        .route("/admin/updates/apply", post(updates::apply_update))
        .route("/admin/updates/dismiss", post(updates::dismiss_banner))
        .route("/mail/auth/login", post(mail::login))
        .route("/mail/auth/totp", post(mail::verify_totp))
        .route("/mail/auth/logout", post(mail::logout))
        .route("/mail/auth/session", get(mail::session_info))
        .route(
            "/mail/account",
            get(mail::get_account).patch(mail::update_account),
        )
        .route("/mail/account/password", post(mail::change_password))
        .route(
            "/mail/preferences",
            get(mail::get_preferences).patch(mail::update_preferences),
        )
        .route(
            "/mail/filters",
            get(mail_rules::list_filters).post(mail_rules::create_filter),
        )
        .route(
            "/mail/filters/{id}",
            patch(mail_rules::update_filter).delete(mail_rules::delete_filter),
        )
        .route(
            "/mail/vacation",
            get(mail_rules::get_vacation).patch(mail_rules::update_vacation),
        )
        .route(
            "/mail/sender-lists",
            get(mail_rules::list_sender_lists).post(mail_rules::create_sender_list_entry),
        )
        .route(
            "/mail/sender-lists/{id}",
            axum::routing::delete(mail_rules::delete_sender_list_entry),
        )
        .route(
            "/mail/labels",
            get(mail_labels::list_labels).post(mail_labels::create_label),
        )
        .route(
            "/mail/labels/{id}",
            axum::routing::delete(mail_labels::delete_label),
        )
        .route("/mail/totp/setup", post(mail::totp_setup))
        .route("/mail/totp/enable", post(mail::totp_enable))
        .route("/mail/totp/disable", post(mail::totp_disable))
        .route(
            "/mail/app-passwords",
            get(mail::list_app_passwords).post(mail::create_app_password),
        )
        .route(
            "/mail/app-passwords/{id}",
            axum::routing::delete(mail::delete_app_password),
        )
        .route("/mail/folders", get(webmail::list_folders))
        .route("/mail/recipients", get(webmail::list_recipient_suggestions))
        .route(
            "/mail/messages",
            get(webmail::list_messages)
                .post(webmail::send_message)
                .layer(DefaultBodyLimit::max(MAIL_SEND_BODY_LIMIT_BYTES)),
        )
        .route("/mail/messages/bulk", post(webmail::bulk_update_messages))
        .route("/mail/threads/{id}", get(webmail::get_thread))
        .route(
            "/mail/messages/{id}",
            get(webmail::get_message)
                .patch(webmail::update_message)
                .delete(webmail::delete_message),
        )
        .route(
            "/mail/drafts",
            post(webmail::save_draft).layer(DefaultBodyLimit::max(MAIL_SEND_BODY_LIMIT_BYTES)),
        )
        .route(
            "/mail/drafts/{id}",
            axum::routing::delete(webmail::delete_draft),
        )
        .route("/mail/events", get(webmail::mail_events))
        .route(
            "/mail/attachments/{blob_id}",
            get(webmail::download_attachment),
        );

    let api = Router::new()
        .nest("/v1", api_v1)
        .layer(DefaultBodyLimit::max(API_BODY_LIMIT_BYTES))
        .fallback(api_not_found);

    let mut router = Router::new()
        .route("/healthz", get(health))
        .nest("/api", api)
        .merge(autoconfig::router());

    if let Some(web_dir) = web_dir {
        let index_file = web_dir.join("index.html");
        let fallback_file = web_dir.join("200.html");
        let fallback = if fallback_file.is_file() {
            fallback_file
        } else {
            index_file
        };
        router = router.fallback_service(ServeDir::new(web_dir).fallback(ServeFile::new(fallback)));
    }

    router
        .layer(axum::middleware::from_fn(logging::request_context))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}
