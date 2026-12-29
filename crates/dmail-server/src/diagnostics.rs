//! Redacted diagnostics bundle for bug reports: system info, settings summary,
//! Doctor report, Dmail/Stalwart logs, and recent audit events.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    sync::{Arc, Mutex, OnceLock},
    time::SystemTime,
};

use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, header},
    response::Response,
};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{Layer, layer::Context, registry::LookupSpan};

use crate::{
    AppState, BUILD_COMMIT, VERSION,
    auth::{AuditEntry, VerifiedAdmin, insert_audit},
    doctor::{DoctorContext, DoctorReport, format_rfc3339, run_doctor},
    error::ApiError,
};

const BUNDLE_VERSION: u32 = 1;
const LOG_CAPTURE_CAPACITY: usize = 500;
const MAX_EVENT_CHARS: usize = 500;
const STALWART_LOG_LIMIT: usize = 200;
const AUDIT_LOG_LIMIT: i64 = 100;
const REDACTED: &str = "[REDACTED]";

static LOG_CAPTURE: OnceLock<LogCapture> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct CapturedLog {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Clone)]
pub struct LogCapture {
    entries: Arc<Mutex<VecDeque<CapturedLog>>>,
    capacity: usize,
}

impl LogCapture {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            capacity,
        }
    }

    pub fn push(&self, entry: CapturedLog) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() >= self.capacity {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    pub fn snapshot(&self) -> Vec<CapturedLog> {
        self.entries
            .lock()
            .map(|entries| entries.iter().cloned().collect())
            .unwrap_or_default()
    }
}

pub fn init_log_capture() -> LogCapture {
    let capture = LogCapture::new(LOG_CAPTURE_CAPACITY);
    let _ = LOG_CAPTURE.set(capture.clone());
    capture
}

fn global_log_capture() -> Option<&'static LogCapture> {
    LOG_CAPTURE.get()
}

pub struct CaptureLayer {
    capture: LogCapture,
}

pub fn capture_layer(capture: LogCapture) -> CaptureLayer {
    CaptureLayer { capture }
}

impl<S> Layer<S> for CaptureLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let metadata = event.metadata();
        let entry = CapturedLog {
            timestamp: format_rfc3339(SystemTime::now()),
            level: metadata.level().as_str().to_owned(),
            target: metadata.target().to_owned(),
            message: visitor.finish(),
        };
        self.capture.push(entry);
    }
}

#[derive(Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl FieldVisitor {
    fn record_value(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields.push((field.name().to_owned(), value));
        }
    }

    fn finish(self) -> String {
        let mut text = self.message.unwrap_or_default();
        for (name, value) in self.fields {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(&format!("{name}={value}"));
        }
        text.chars().take(MAX_EVENT_CHARS).collect()
    }
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_value(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_value(field, value.to_owned());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_value(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_value(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_value(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_value(field, value.to_string());
    }
}

#[derive(Debug, Serialize)]
struct DiagnosticsBundle {
    bundle_version: u32,
    generated_at: String,
    dmail: DmailInfo,
    environment: BTreeMap<String, String>,
    system: SystemInfo,
    doctor: Value,
    counts: CountsInfo,
    stalwart_logs: Vec<DiagnosticLog>,
    dmail_logs: Vec<DiagnosticLog>,
    audit_logs: Vec<AuditSnapshot>,
    collection_notes: Vec<String>,
    redaction: RedactionInfo,
}

#[derive(Debug, Serialize)]
struct DmailInfo {
    version: &'static str,
    build_commit: &'static str,
    setup_completed: bool,
    stalwart_configured: bool,
}

#[derive(Debug, Default, Serialize)]
struct SystemInfo {
    hostname: Option<String>,
    os_release: Option<String>,
    kernel: Option<String>,
    cpu_count: Option<usize>,
    uptime_seconds: Option<u64>,
    memory_total_kb: Option<u64>,
    memory_available_kb: Option<u64>,
    disks: Vec<DiskInfo>,
}

#[derive(Debug, Serialize)]
struct DiskInfo {
    path: String,
    filesystem: String,
    total_kb: Option<u64>,
    used_kb: Option<u64>,
    available_kb: Option<u64>,
    used_percent: Option<u8>,
}

#[derive(Debug, Serialize)]
struct DiagnosticLog {
    timestamp: String,
    level: String,
    source: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct AuditSnapshot {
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
struct CountsInfo {
    admins: i64,
    audit_events: i64,
    domains: Option<usize>,
    mailboxes: Option<usize>,
    queued_messages: Option<usize>,
}

#[derive(Debug, Serialize)]
struct RedactionInfo {
    rules: Vec<&'static str>,
}

pub(crate) async fn download_diagnostics(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Response, ApiError> {
    let bundle = build_bundle(&state).await?;
    let body = serde_json::to_string_pretty(&bundle).map_err(|error| {
        tracing::error!(%error, "could not serialize diagnostics bundle");
        ApiError::internal()
    })?;
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "diagnostics.downloaded",
            target_type: "diagnostics",
            target_id: "bundle",
            result: "success",
            metadata: Some(&serde_json::json!({ "bytes": body.len() }).to_string()),
        },
    )
    .await?;
    transaction.commit().await?;

    let timestamp = format_rfc3339(SystemTime::now());
    let filename = format!(
        "dmail-diagnostics-{}{}{}{}{}{}Z.json",
        &timestamp[0..4],
        &timestamp[5..7],
        &timestamp[8..10],
        &timestamp[11..13],
        &timestamp[14..16],
        &timestamp[17..19]
    );
    let mut response = Response::new(Body::from(body));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

async fn build_bundle(state: &AppState) -> Result<DiagnosticsBundle, ApiError> {
    let row = sqlx::query(
        "SELECT
            (SELECT setup_completed_at IS NOT NULL FROM instance_state WHERE id = 1) AS setup_completed,
            (SELECT COUNT(*) FROM admins) AS admins,
            (SELECT COUNT(*) FROM audit_logs) AS audit_events",
    )
    .fetch_one(&state.db)
    .await?;
    let mut notes = Vec::new();
    let mut environment = BTreeMap::new();
    for key in [
        "DMAIL_BIND_ADDR",
        "DMAIL_DATABASE_PATH",
        "DMAIL_WEB_DIR",
        "DMAIL_BACKUP_DIR",
        "DMAIL_STALWART_BACKUP_PATH",
        "DMAIL_COOKIE_SECURE",
        "DMAIL_MAIL_HOSTNAME",
        "DMAIL_DOCTOR_DNS_SERVER",
        "DMAIL_NOTIFICATION_SMTP_HOST",
        "DMAIL_NOTIFICATION_SMTP_PORT",
    ] {
        if let Ok(value) = std::env::var(key) {
            environment.insert(key.to_owned(), redact_text(&value));
        }
    }
    for key in [
        "DMAIL_MASTER_KEY",
        "DMAIL_SETUP_TOKEN",
        "DMAIL_STALWART_TOKEN",
    ] {
        environment.insert(
            format!("{key}_SET"),
            std::env::var(key)
                .map(|value| (!value.trim().is_empty()).to_string())
                .unwrap_or_else(|_| "false".to_owned()),
        );
    }

    let doctor_report = run_doctor(DoctorContext {
        db: Some(&state.db),
        stalwart: state.stalwart.as_ref(),
        settings: &state.doctor_settings,
        master_key: Some(&state.master_key),
    })
    .await;
    let doctor = redact_doctor_report(&doctor_report)?;

    let mut stalwart_logs = Vec::new();
    let mut domains = None;
    let mut mailboxes = None;
    let mut queued = None;
    match state.stalwart.as_ref() {
        Some(client) => {
            match client.list_logs(None, None, STALWART_LOG_LIMIT).await {
                Ok(logs) => {
                    for entry in logs {
                        stalwart_logs.push(DiagnosticLog {
                            timestamp: redact_text(&entry.timestamp),
                            level: redact_text(&entry.level),
                            source: redact_text(&entry.event),
                            message: redact_text(&entry.details),
                        });
                    }
                }
                Err(error) => notes.push(format!(
                    "Stalwart logs were unavailable: {}",
                    redact_text(&error.to_string())
                )),
            }
            if let Ok(list) = client.list_domains().await {
                domains = Some(list.len());
            }
            if let Ok(list) = client.list_mailboxes().await {
                mailboxes = Some(list.len());
            }
            if let Ok(page) = client.list_queued_messages(None, 1, 0).await {
                queued = Some(page.total);
            }
        }
        None => notes
            .push("Stalwart is not configured; Stalwart logs and counts were skipped.".to_owned()),
    }

    let dmail_logs = global_log_capture()
        .map(LogCapture::snapshot)
        .unwrap_or_default()
        .into_iter()
        .map(|entry| DiagnosticLog {
            timestamp: redact_text(&entry.timestamp),
            level: redact_text(&entry.level),
            source: redact_text(&entry.target),
            message: redact_text(&entry.message),
        })
        .collect::<Vec<_>>();

    let audit_rows = sqlx::query(
        "SELECT actor_type, actor_id, action, target_type, target_id, result, metadata, created_at
         FROM audit_logs ORDER BY id DESC LIMIT ?",
    )
    .bind(AUDIT_LOG_LIMIT)
    .fetch_all(&state.db)
    .await?;
    let mut audit_logs = Vec::with_capacity(audit_rows.len());
    for row in audit_rows {
        audit_logs.push(AuditSnapshot {
            actor_type: redact_text(&row.try_get::<String, _>("actor_type")?),
            actor_id: row.try_get("actor_id")?,
            action: redact_text(&row.try_get::<String, _>("action")?),
            target_type: row
                .try_get::<Option<String>, _>("target_type")?
                .map(|value| redact_text(&value)),
            target_id: row
                .try_get::<Option<String>, _>("target_id")?
                .map(|value| redact_text(&value)),
            result: redact_text(&row.try_get::<String, _>("result")?),
            metadata: row
                .try_get::<Option<String>, _>("metadata")?
                .map(|value| redact_text(&value)),
            created_at: redact_text(&row.try_get::<String, _>("created_at")?),
        });
    }

    Ok(DiagnosticsBundle {
        bundle_version: BUNDLE_VERSION,
        generated_at: format_rfc3339(SystemTime::now()),
        dmail: DmailInfo {
            version: VERSION,
            build_commit: BUILD_COMMIT,
            setup_completed: row.try_get::<i64, _>("setup_completed")? != 0,
            stalwart_configured: state.stalwart.is_some(),
        },
        environment,
        system: collect_system_info(),
        doctor,
        counts: CountsInfo {
            admins: row.try_get("admins")?,
            audit_events: row.try_get("audit_events")?,
            domains,
            mailboxes,
            queued_messages: queued,
        },
        stalwart_logs,
        dmail_logs,
        audit_logs,
        collection_notes: notes,
        redaction: RedactionInfo {
            rules: vec![
                "private_key_blocks",
                "sensitive_key_values",
                "authorization_and_cookie_headers",
                "bearer_and_basic_tokens",
                "url_userinfo",
                "encrypted_secret_values",
                "email_local_parts",
                "common_access_key_patterns",
            ],
        },
    })
}

fn redact_doctor_report(report: &DoctorReport) -> Result<Value, ApiError> {
    let mut value = serde_json::to_value(report).map_err(|error| {
        tracing::error!(%error, "could not serialize doctor report");
        ApiError::internal()
    })?;
    redact_json_value(&mut value);
    Ok(value)
}

fn redact_json_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_text(text),
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_json_value(item);
            }
        }
        _ => {}
    }
}

fn collect_system_info() -> SystemInfo {
    let hostname = read_trimmed("/proc/sys/kernel/hostname");
    let os_release = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|content| {
            content.lines().find_map(|line| {
                line.strip_prefix("PRETTY_NAME=")
                    .map(|value| value.trim_matches('"').to_owned())
            })
        });
    let kernel = read_trimmed("/proc/sys/kernel/osrelease");
    let cpu_count = std::thread::available_parallelism()
        .ok()
        .map(|value| value.get());
    let uptime_seconds = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|value| value.split_whitespace().next()?.parse::<f64>().ok())
        .map(|value| value.max(0.0) as u64);
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let memory_total_kb = parse_meminfo_kb(&meminfo, "MemTotal:");
    let memory_available_kb = parse_meminfo_kb(&meminfo, "MemAvailable:");
    let mut disks = Vec::new();
    for path in ["/data", "/"] {
        if path == "/data" && !std::path::Path::new("/data").is_dir() {
            continue;
        }
        if let Some(info) = read_disk_info(path) {
            disks.push(info);
        }
    }
    SystemInfo {
        hostname: hostname.map(|value| redact_text(&value)),
        os_release: os_release.map(|value| redact_text(&value)),
        kernel,
        cpu_count,
        uptime_seconds,
        memory_total_kb,
        memory_available_kb,
        disks,
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse_meminfo_kb(contents: &str, key: &str) -> Option<u64> {
    contents.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
    })
}

fn read_disk_info(path: &str) -> Option<DiskInfo> {
    let output = std::process::Command::new("df")
        .args(["-Pk", path])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    let fields = line.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 6 {
        return None;
    }
    Some(DiskInfo {
        path: path.to_owned(),
        filesystem: redact_text(fields[0]),
        total_kb: fields[1].parse().ok(),
        used_kb: fields[2].parse().ok(),
        available_kb: fields[3].parse().ok(),
        used_percent: fields[4].trim_end_matches('%').parse().ok(),
    })
}

const SENSITIVE_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "set-cookie",
    "api_key",
    "apikey",
    "x-api-key",
    "master_key",
    "setup_token",
    "totp_secret",
    "recovery_code",
    "webhook_secret",
    "access_key",
    "private_key",
    "credential",
    "credentials",
];

const GITHUB_CLASSIC_TOKEN_PREFIX: &str = concat!("ghp", "_");
const GITHUB_PAT_PREFIX: &str = concat!("github", "_pat_");

fn redact_text(input: &str) -> String {
    let without_keys = redact_private_key_blocks(input);
    let mut lines_out = Vec::new();
    for line in without_keys.split_inclusive('\n') {
        let line_without_newline = line.strip_suffix('\n').unwrap_or(line);
        let suffix = if line.ends_with('\n') { "\n" } else { "" };
        let url_redacted = redact_url_userinfo(line_without_newline);
        let key_redacted = redact_sensitive_assignments(&url_redacted);
        let tokens_redacted = redact_token_patterns(&key_redacted);
        let emails_redacted = redact_email_addresses(&tokens_redacted);
        lines_out.push(format!("{emails_redacted}{suffix}"));
    }
    lines_out.concat()
}

fn redact_private_key_blocks(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    loop {
        let Some(begin_rel) = lower[cursor..].find("-----begin ") else {
            output.push_str(&input[cursor..]);
            break;
        };
        let begin = cursor + begin_rel;
        let header_probe_end = (begin + 80).min(lower.len());
        let Some(key_rel) = lower[begin..header_probe_end].find("private key-----") else {
            output.push_str(&input[cursor..begin + 15]);
            cursor = begin + 15;
            continue;
        };
        let header_end = begin + key_rel + "private key-----".len();
        let Some(end_prefix_rel) = lower[header_end..].find("-----end ") else {
            output.push_str(&input[cursor..begin]);
            output.push_str("[REDACTED PRIVATE KEY]");
            break;
        };
        let end_prefix = header_end + end_prefix_rel;
        let Some(trailing_rel) = lower[end_prefix + 9..].find("-----") else {
            output.push_str(&input[cursor..begin]);
            output.push_str("[REDACTED PRIVATE KEY]");
            break;
        };
        let end = end_prefix + 9 + trailing_rel + 5;
        output.push_str(&input[cursor..begin]);
        output.push_str("[REDACTED PRIVATE KEY]");
        cursor = end;
    }
    output
}

fn redact_url_userinfo(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;
    while let Some(relative) = lower[index..].find("://") {
        let scheme_end = index + relative + 3;
        output.push_str(&line[index..scheme_end]);
        let rest = &line[scheme_end..];
        let end = rest
            .find(|character: char| {
                character.is_whitespace() || matches!(character, '"' | '\'' | ')' | ']')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..end];
        let slash = authority.find('/').unwrap_or(authority.len());
        if let Some(at) = authority[..slash].rfind('@') {
            output.push_str(REDACTED);
            output.push_str(&authority[at..]);
        } else {
            output.push_str(authority);
        }
        index = scheme_end + end;
    }
    output.push_str(&line[index..]);
    output
}

fn redact_sensitive_assignments(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;
    while index < bytes.len() {
        if let Some((keyword, redact_to_eol)) = match_sensitive_keyword(&lower, index) {
            let mut cursor = index + keyword.len();
            if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                cursor += 1;
            }
            while cursor < bytes.len() && bytes[cursor] == b' ' {
                cursor += 1;
            }
            if cursor < bytes.len() && (bytes[cursor] == b':' || bytes[cursor] == b'=') {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor] == b' ' {
                    cursor += 1;
                }
                output.push_str(&line[index..cursor]);
                if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                    let quote = bytes[cursor];
                    output.push(quote as char);
                    output.push_str(REDACTED);
                    cursor += 1;
                    while cursor < bytes.len() && bytes[cursor] != quote {
                        if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                            cursor += 2;
                        } else {
                            cursor += 1;
                        }
                    }
                    if cursor < bytes.len() {
                        output.push(quote as char);
                        cursor += 1;
                    }
                } else if redact_to_eol {
                    output.push_str(REDACTED);
                    cursor = bytes.len();
                } else {
                    output.push_str(REDACTED);
                    while cursor < bytes.len()
                        && !matches!(
                            bytes[cursor],
                            b' ' | b'\t'
                                | b'\r'
                                | b'\n'
                                | b','
                                | b';'
                                | b'&'
                                | b')'
                                | b']'
                                | b'}'
                                | b'"'
                                | b'\''
                        )
                    {
                        cursor += 1;
                    }
                }
                index = cursor;
                continue;
            }
        }
        if (lower_bytes[index..].starts_with(b"bearer ")
            || lower_bytes[index..].starts_with(b"basic "))
            && (index == 0 || !is_word_byte(lower_bytes[index - 1]))
        {
            let word_end = index + 7;
            output.push_str(&line[index..word_end]);
            let mut cursor = word_end;
            output.push_str(REDACTED);
            while cursor < bytes.len()
                && !matches!(
                    bytes[cursor],
                    b' ' | b'\t'
                        | b'\r'
                        | b'\n'
                        | b','
                        | b';'
                        | b'&'
                        | b')'
                        | b']'
                        | b'}'
                        | b'"'
                        | b'\''
                )
            {
                cursor += 1;
            }
            index = cursor;
            continue;
        }
        let character = line[index..].chars().next().unwrap_or('\0');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn match_sensitive_keyword(lower: &str, index: usize) -> Option<(&'static str, bool)> {
    let bytes = lower.as_bytes();
    if index > 0 && is_word_byte(bytes[index - 1]) {
        return None;
    }
    for keyword in SENSITIVE_KEYWORDS {
        if lower[index..].starts_with(keyword) {
            let end = index + keyword.len();
            if end < bytes.len() && is_word_byte(bytes[end]) {
                continue;
            }
            let redact_to_eol = matches!(*keyword, "authorization" | "cookie" | "set-cookie");
            return Some((keyword, redact_to_eol));
        }
    }
    None
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn redact_token_patterns(line: &str) -> String {
    let mut output = redact_prefixed_tokens(line);
    output = redact_v1_secrets(&output);
    output = redact_long_hex(&output);
    output
}

fn redact_prefixed_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;
    while index < bytes.len() {
        let mut matched_prefix = None;
        for prefix in [
            GITHUB_CLASSIC_TOKEN_PREFIX,
            GITHUB_PAT_PREFIX,
            "sk-",
            "akia",
            "xoxb-",
            "xoxp-",
        ] {
            if lower[index..].starts_with(prefix) && (index == 0 || !is_word_byte(bytes[index - 1]))
            {
                matched_prefix = Some(prefix.len());
                break;
            }
        }
        if let Some(prefix_len) = matched_prefix {
            output.push_str(REDACTED);
            let mut cursor = index + prefix_len;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'_' | b'-'))
            {
                cursor += 1;
            }
            index = cursor;
            continue;
        }
        let character = line[index..].chars().next().unwrap_or('\0');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn redact_v1_secrets(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;
    while index < bytes.len() {
        if line[index..].starts_with("v1:") && (index == 0 || !is_word_byte(bytes[index - 1])) {
            let mut cursor = index + 3;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'_' | b'-'))
            {
                cursor += 1;
            }
            if cursor - index >= 19 {
                output.push_str(REDACTED);
                index = cursor;
                continue;
            }
        }
        let character = line[index..].chars().next().unwrap_or('\0');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn redact_long_hex(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_hexdigit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_hexdigit() {
                index += 1;
            }
            let length = index - start;
            if length >= 32
                && (start == 0 || !is_word_byte(bytes[start - 1]))
                && (index == bytes.len() || !is_word_byte(bytes[index]))
            {
                output.push_str("[REDACTED_HEX]");
            } else {
                output.push_str(&line[start..index]);
            }
            continue;
        }
        let character = line[index..].chars().next().unwrap_or('\0');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn redact_email_addresses(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut output = String::with_capacity(line.len());
    let mut index = 0;
    while index < bytes.len() {
        if is_email_local_byte(bytes[index])
            && (index == 0 || !is_email_local_byte(bytes[index - 1]))
        {
            let mut local_end = index;
            while local_end < bytes.len() && is_email_local_byte(bytes[local_end]) {
                local_end += 1;
            }
            if local_end < bytes.len() && bytes[local_end] == b'@' {
                let domain_start = local_end + 1;
                let mut domain_end = domain_start;
                while domain_end < bytes.len() && is_email_domain_byte(bytes[domain_end]) {
                    domain_end += 1;
                }
                let domain = &line[domain_start..domain_end];
                let local_len = local_end - index;
                if local_len > 0
                    && local_len <= 64
                    && domain.len() <= 253
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                {
                    output.push_str("***@");
                    output.push_str(domain);
                    index = domain_end;
                    continue;
                }
            }
        }
        let character = line[index..].chars().next().unwrap_or('\0');
        output.push(character);
        index += character.len_utf8();
    }
    output
}

fn is_email_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_assignments_headers_urls_and_tokens() {
        let input = concat!(
            "password=hunter2 token: abc123 \"secret\": \"top-secret-value\"\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig\n",
            "Cookie: session=abc; other=def\n",
            "url=https://user:pass@example.test/hook?token=query-secret&x=1\n",
            "raw Bearer standalone-token and Basic dXNlcjpwYXNz\n",
            "v1:abcdefghijklmnopqrstuvwxyz0123456789\n",
            "master_key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "email alice@example.com and ***@example.com\n",
            concat!("ghp", "_abcdefghijklmnopqrstuvwxyz0123456789\n"),
        );
        let redacted = redact_text(input);
        for secret in [
            "hunter2",
            "abc123",
            "top-secret-value",
            "eyJhbGciOiJIUzI1NiJ9",
            "session=abc",
            "query-secret",
            "user:pass",
            "standalone-token",
            "dXNlcjpwYXNz",
            "abcdefghijklmnopqrstuvwxyz0123456789",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "alice@",
            concat!("ghp", "_abcdefghijklmnopqrstuvwxyz0123456789"),
        ] {
            assert!(
                !redacted.contains(secret),
                "secret leaked: {secret}\n{redacted}"
            );
        }
        assert!(redacted.contains("***@example.com"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_private_key_blocks() {
        let input = "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\nafter\n"; // synthetic redaction fixture; secret-scan: allow
        let redacted = redact_text(input);
        assert!(redacted.contains("[REDACTED PRIVATE KEY]"));
        assert!(!redacted.contains("MIIEvQIBADANBg"));
        assert!(redacted.starts_with("before\n"));
        assert!(redacted.ends_with("after\n"));
    }

    #[test]
    fn captures_structured_log_fields() {
        let capture = LogCapture::new(2);
        capture.push(CapturedLog {
            timestamp: "t1".to_owned(),
            level: "INFO".to_owned(),
            target: "test".to_owned(),
            message: "first".to_owned(),
        });
        capture.push(CapturedLog {
            timestamp: "t2".to_owned(),
            level: "WARN".to_owned(),
            target: "test".to_owned(),
            message: "second".to_owned(),
        });
        capture.push(CapturedLog {
            timestamp: "t3".to_owned(),
            level: "ERROR".to_owned(),
            target: "test".to_owned(),
            message: "third".to_owned(),
        });
        let snapshot = capture.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].message, "second");
        assert_eq!(snapshot[1].message, "third");
    }

    #[test]
    fn redacts_json_values_recursively() {
        let mut value = serde_json::json!({
            "detail": "Authorization: Bearer abc123",
            "nested": ["alice@example.com", 42]
        });
        redact_json_value(&mut value);
        assert!(!value.to_string().contains("abc123"));
        assert!(!value.to_string().contains("alice@example.com"));
        assert!(value.to_string().contains("***@example.com"));
    }
}
