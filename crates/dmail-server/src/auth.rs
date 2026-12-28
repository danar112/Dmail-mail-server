use axum::{
    Json,
    extract::{FromRequestParts, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};
use subtle::ConstantTimeEq;

use crate::{
    AppState,
    crypto::{generate_token, hash_token, random_bytes},
    error::ApiError,
    password::{hash_password, verify_password},
    security::load_policy,
    totp,
};

const SESSION_COOKIE: &str = "dmail_session";
const CSRF_COOKIE: &str = "dmail_csrf";
const CSRF_HEADER: &str = "x-csrf-token";

const RECOVERY_CODE_COUNT: usize = 10;

#[derive(Debug, Deserialize)]
pub(crate) struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CodeRequest {
    code: String,
}

#[derive(Debug, Serialize)]
struct AdminSummary {
    id: i64,
    email: String,
    name: String,
    role: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct LoginResponse {
    admin: AdminSummary,
    next: &'static str,
}

#[derive(Debug, Serialize)]
pub(crate) struct SessionResponse {
    authenticated: bool,
    verified: bool,
    next: Option<&'static str>,
    admin: Option<AdminSummary>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminResponse {
    admin: AdminSummary,
}

#[derive(Debug, Serialize)]
pub(crate) struct TotpSetupResponse {
    secret: String,
    otpauth_uri: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct TotpEnableResponse {
    admin: AdminSummary,
    recovery_codes: Vec<String>,
}

#[derive(Debug)]
struct AdminRecord {
    id: i64,
    email: String,
    name: String,
    role: String,
    password_hash: String,
    is_active: i64,
    totp_secret: Option<String>,
    totp_enabled: bool,
    totp_last_step: Option<i64>,
    failed_login_attempts: i64,
    is_locked: bool,
    lock_expired: bool,
}

impl AdminRecord {
    fn summary(&self) -> AdminSummary {
        AdminSummary {
            id: self.id,
            email: self.email.clone(),
            name: self.name.clone(),
            role: self.role.clone(),
        }
    }
}

#[derive(Debug)]
struct SessionContext {
    session_id: i64,
    admin_id: i64,
    verified: bool,
    email: String,
    name: String,
    role: String,
    totp_enabled: bool,
}

impl SessionContext {
    fn summary(&self) -> AdminSummary {
        AdminSummary {
            id: self.admin_id,
            email: self.email.clone(),
            name: self.name.clone(),
            role: self.role.clone(),
        }
    }
}

/// A verified, TOTP-complete administrator extracted from the session cookie.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedAdmin {
    pub(crate) admin_id: i64,
    pub(crate) role: String,
}

impl FromRequestParts<AppState> for VerifiedAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = require_session(state, &parts.headers).await?;
        if !session.verified {
            return Err(ApiError::forbidden(
                "totp_required",
                "Verify two-factor authentication before using the admin API.",
            ));
        }
        Ok(Self {
            admin_id: session.admin_id,
            role: session.role,
        })
    }
}

pub(crate) async fn login(
    State(state): State<AppState>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let payload = parse_json(payload)?;
    let policy = load_policy(&state.db).await?;
    let session_ttl_seconds = policy.admin_session_hours.saturating_mul(3600);
    let email = payload.email.trim().to_ascii_lowercase();

    if email.is_empty() || payload.password.is_empty() {
        return Err(invalid_credentials());
    }

    let Some(admin) = load_admin_by_email(&state.db, &email).await? else {
        // Spend comparable time for unknown accounts to reduce email enumeration.
        let _ = hash_password(payload.password).await;
        return Err(invalid_credentials());
    };

    if admin.is_active == 0 {
        let _ = verify_password(payload.password, admin.password_hash.clone()).await;
        return Err(invalid_credentials());
    }

    if admin.is_locked {
        return Err(too_many_attempts());
    }

    match verify_password(payload.password, admin.password_hash.clone()).await {
        Ok(true) => {}
        Ok(false) => {
            register_failed_attempt(&state, &admin, "auth.login_failed").await?;
            return Err(invalid_credentials());
        }
        Err(error) => {
            tracing::error!(%error, admin_id = admin.id, "password verification failed");
            return Err(ApiError::internal());
        }
    }

    // A correct password clears previous failures, even before TOTP is verified.
    sqlx::query(
        "UPDATE admins
         SET failed_login_attempts = 0, locked_until = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(admin.id)
    .execute(&state.db)
    .await?;

    let session_token = generate_token().map_err(|error| {
        tracing::error!(%error, "session token generation failed");
        ApiError::internal()
    })?;
    let csrf_token = generate_token().map_err(|error| {
        tracing::error!(%error, "CSRF token generation failed");
        ApiError::internal()
    })?;

    sqlx::query(
        "INSERT INTO admin_sessions (admin_id, token_hash, totp_verified, expires_at)
         VALUES (?, ?, 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?))",
    )
    .bind(admin.id)
    .bind(hash_token(&session_token))
    .bind(format!("+{session_ttl_seconds} seconds"))
    .execute(&state.db)
    .await?;

    let next = if admin.totp_enabled {
        "totp_verify"
    } else {
        "totp_setup"
    };

    let mut response = (
        StatusCode::OK,
        Json(LoginResponse {
            admin: admin.summary(),
            next,
        }),
    )
        .into_response();
    set_session_cookies(
        &mut response,
        &state,
        &session_token,
        &csrf_token,
        session_ttl_seconds,
    );
    Ok(response)
}

pub(crate) async fn session_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionResponse>, ApiError> {
    let Some(session) = load_session(&state, &headers).await? else {
        return Ok(Json(SessionResponse {
            authenticated: false,
            verified: false,
            next: None,
            admin: None,
        }));
    };

    let next = if session.verified {
        None
    } else if session.totp_enabled {
        Some("totp_verify")
    } else {
        Some("totp_setup")
    };

    Ok(Json(SessionResponse {
        authenticated: true,
        verified: session.verified,
        next,
        admin: Some(session.summary()),
    }))
}

pub(crate) async fn totp_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TotpSetupResponse>, ApiError> {
    let session = require_session(&state, &headers).await?;
    verify_csrf(&headers)?;
    let admin = load_admin_by_id(&state.db, session.admin_id)
        .await?
        .ok_or_else(not_authenticated)?;

    if admin.totp_enabled {
        return Err(ApiError::conflict(
            "totp_already_enabled",
            "Two-factor authentication is already enabled for this account.",
        ));
    }

    let secret = totp::generate_secret().map_err(|error| {
        tracing::error!(%error, "TOTP secret generation failed");
        ApiError::internal()
    })?;
    let encrypted = state.master_key.encrypt_secret(&secret).map_err(|error| {
        tracing::error!(%error, "TOTP secret encryption failed");
        ApiError::internal()
    })?;

    sqlx::query(
        "UPDATE admins
         SET totp_secret = ?, totp_enabled_at = NULL, totp_last_step = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(encrypted)
    .bind(admin.id)
    .execute(&state.db)
    .await?;

    let secret_base32 = totp::encode_base32(&secret);
    let otpauth_uri = totp::provisioning_uri(&admin.email, &secret_base32);

    Ok(Json(TotpSetupResponse {
        secret: secret_base32,
        otpauth_uri,
    }))
}

pub(crate) async fn totp_enable(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CodeRequest>, JsonRejection>,
) -> Result<Json<TotpEnableResponse>, ApiError> {
    let session = require_session(&state, &headers).await?;
    verify_csrf(&headers)?;
    let payload = parse_json(payload)?;
    let admin = load_admin_by_id(&state.db, session.admin_id)
        .await?
        .ok_or_else(not_authenticated)?;

    if admin.totp_enabled {
        return Err(ApiError::conflict(
            "totp_already_enabled",
            "Two-factor authentication is already enabled for this account.",
        ));
    }
    if admin.is_locked {
        return Err(too_many_attempts());
    }

    let encrypted_secret = admin.totp_secret.clone().ok_or_else(|| {
        ApiError::conflict(
            "totp_setup_required",
            "Start TOTP setup before enabling two-factor authentication.",
        )
    })?;
    let secret = decrypt_totp_secret(&state, &encrypted_secret)?;
    let now = totp::current_unix_time().map_err(|error| {
        tracing::error!(%error, "system clock error during TOTP verification");
        ApiError::internal()
    })?;

    let matched_step = match totp::verify_at(&secret, payload.code.trim(), now) {
        Ok(Some(step))
            if admin
                .totp_last_step
                .is_none_or(|last_step| step > u64::try_from(last_step).unwrap_or(0)) =>
        {
            step
        }
        Ok(_) => {
            register_failed_attempt(&state, &admin, "auth.totp_failed").await?;
            return Err(invalid_code());
        }
        Err(error) => {
            tracing::error!(%error, admin_id = admin.id, "TOTP verification failed");
            return Err(ApiError::internal());
        }
    };

    let (recovery_codes, recovery_hashes) = generate_recovery_codes().map_err(|error| {
        tracing::error!(%error, "recovery code generation failed");
        ApiError::internal()
    })?;

    let mut transaction = state.db.begin().await?;

    sqlx::query(
        "UPDATE admins
         SET totp_enabled_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             totp_last_step = ?,
             failed_login_attempts = 0,
             locked_until = NULL,
             last_login_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(i64::try_from(matched_step).map_err(|_| ApiError::internal())?)
    .bind(admin.id)
    .execute(&mut *transaction)
    .await?;

    sqlx::query("DELETE FROM recovery_codes WHERE admin_id = ?")
        .bind(admin.id)
        .execute(&mut *transaction)
        .await?;

    for hash in &recovery_hashes {
        sqlx::query("INSERT INTO recovery_codes (admin_id, code_hash) VALUES (?, ?)")
            .bind(admin.id)
            .bind(hash)
            .execute(&mut *transaction)
            .await?;
    }

    sqlx::query("UPDATE admin_sessions SET totp_verified = 1 WHERE id = ?")
        .bind(session.session_id)
        .execute(&mut *transaction)
        .await?;

    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.id),
            action: "auth.totp_enabled",
            target_type: "admin",
            target_id: &admin.id.to_string(),
            result: "success",
            metadata: Some(r#"{"method":"totp"}"#),
        },
    )
    .await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.id),
            action: "auth.login_succeeded",
            target_type: "admin",
            target_id: &admin.id.to_string(),
            result: "success",
            metadata: Some(r#"{"method":"totp_enrollment"}"#),
        },
    )
    .await?;

    transaction.commit().await?;

    tracing::info!(admin_id = admin.id, "admin TOTP enabled");

    Ok(Json(TotpEnableResponse {
        admin: admin.summary(),
        recovery_codes,
    }))
}

pub(crate) async fn totp_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CodeRequest>, JsonRejection>,
) -> Result<Json<AdminResponse>, ApiError> {
    let session = require_session(&state, &headers).await?;
    verify_csrf(&headers)?;
    let payload = parse_json(payload)?;

    if session.verified {
        return Ok(Json(AdminResponse {
            admin: session.summary(),
        }));
    }

    let admin = load_admin_by_id(&state.db, session.admin_id)
        .await?
        .ok_or_else(not_authenticated)?;

    if !admin.totp_enabled {
        return Err(ApiError::conflict(
            "totp_setup_required",
            "Two-factor authentication has not been enabled for this account yet.",
        ));
    }
    if admin.is_locked {
        return Err(too_many_attempts());
    }

    let code = payload.code.trim().to_owned();
    let method = if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        let encrypted_secret = admin.totp_secret.clone().ok_or_else(ApiError::internal)?;
        let secret = decrypt_totp_secret(&state, &encrypted_secret)?;
        let now = totp::current_unix_time().map_err(|error| {
            tracing::error!(%error, "system clock error during TOTP verification");
            ApiError::internal()
        })?;

        let matched_step = match totp::verify_at(&secret, &code, now) {
            Ok(Some(step)) => step,
            Ok(None) => {
                register_failed_attempt(&state, &admin, "auth.totp_failed").await?;
                return Err(invalid_code());
            }
            Err(error) => {
                tracing::error!(%error, admin_id = admin.id, "TOTP verification failed");
                return Err(ApiError::internal());
            }
        };

        let step = i64::try_from(matched_step).map_err(|_| ApiError::internal())?;
        let updated = sqlx::query(
            "UPDATE admins
             SET totp_last_step = ?
             WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
        )
        .bind(step)
        .bind(admin.id)
        .bind(step)
        .execute(&state.db)
        .await?;

        if updated.rows_affected() != 1 {
            register_failed_attempt(&state, &admin, "auth.totp_failed").await?;
            return Err(invalid_code());
        }
        "totp"
    } else {
        let normalized = normalize_recovery_code(&code);
        if normalized.is_empty() {
            register_failed_attempt(&state, &admin, "auth.recovery_code_failed").await?;
            return Err(invalid_code());
        }

        let consumed = sqlx::query(
            "UPDATE recovery_codes
             SET used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE admin_id = ? AND code_hash = ? AND used_at IS NULL",
        )
        .bind(admin.id)
        .bind(hash_token(&normalized))
        .execute(&state.db)
        .await?;

        if consumed.rows_affected() != 1 {
            register_failed_attempt(&state, &admin, "auth.recovery_code_failed").await?;
            return Err(invalid_code());
        }
        "recovery_code"
    };

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE admins
         SET failed_login_attempts = 0, locked_until = NULL,
             last_login_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(admin.id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("UPDATE admin_sessions SET totp_verified = 1 WHERE id = ?")
        .bind(session.session_id)
        .execute(&mut *transaction)
        .await?;

    let metadata = if method == "totp" {
        r#"{"method":"totp"}"#
    } else {
        r#"{"method":"recovery_code"}"#
    };
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.id),
            action: "auth.login_succeeded",
            target_type: "admin",
            target_id: &admin.id.to_string(),
            result: "success",
            metadata: Some(metadata),
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(admin_id = admin.id, method, "admin authenticated");

    Ok(Json(AdminResponse {
        admin: admin.summary(),
    }))
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = load_session(&state, &headers).await?;
    let mut response = StatusCode::NO_CONTENT.into_response();

    if let Some(session) = session {
        verify_csrf(&headers)?;
        sqlx::query(
            "UPDATE admin_sessions
             SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ? AND revoked_at IS NULL",
        )
        .bind(session.session_id)
        .execute(&state.db)
        .await?;

        let mut transaction = state.db.begin().await?;
        insert_audit(
            &mut transaction,
            AuditEntry {
                actor_type: "admin",
                actor_id: Some(session.admin_id),
                action: "auth.logout",
                target_type: "admin_session",
                target_id: &session.session_id.to_string(),
                result: "success",
                metadata: None,
            },
        )
        .await?;
        transaction.commit().await?;
    }

    clear_session_cookies(&mut response, &state);
    Ok(response)
}

pub(crate) async fn logout_all(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = require_session(&state, &headers).await?;
    verify_csrf(&headers)?;

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE admin_sessions
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE admin_id = ? AND revoked_at IS NULL",
    )
    .bind(session.admin_id)
    .execute(&mut *transaction)
    .await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(session.admin_id),
            action: "auth.logout_all",
            target_type: "admin",
            target_id: &session.admin_id.to_string(),
            result: "success",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;

    let mut response = StatusCode::NO_CONTENT.into_response();
    clear_session_cookies(&mut response, &state);
    Ok(response)
}

fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    payload
        .map(|Json(value)| value)
        .map_err(|_| ApiError::bad_request("Request body must be valid JSON."))
}

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "The email or password is incorrect.",
    )
}

fn invalid_code() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_code",
        "The verification code is invalid or has already been used.",
    )
}

fn not_authenticated() -> ApiError {
    ApiError::unauthorized("not_authenticated", "Sign in to continue.")
}

fn too_many_attempts() -> ApiError {
    ApiError::too_many_requests(
        "too_many_attempts",
        "Too many failed attempts. Try again later.",
    )
}

fn decrypt_totp_secret(state: &AppState, encrypted: &str) -> Result<Vec<u8>, ApiError> {
    state.master_key.decrypt_secret(encrypted).map_err(|error| {
        tracing::error!(%error, "TOTP secret decryption failed");
        ApiError::internal()
    })
}

async fn load_admin_by_email(
    pool: &SqlitePool,
    email: &str,
) -> Result<Option<AdminRecord>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, email, name, role, password_hash, is_active, totp_secret, totp_enabled_at,
                totp_last_step, failed_login_attempts,
                (locked_until IS NOT NULL AND locked_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS is_locked,
                (locked_until IS NOT NULL AND locked_until <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS lock_expired
         FROM admins WHERE email = ?",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;

    row.as_ref().map(admin_from_row).transpose()
}

async fn load_admin_by_id(
    pool: &SqlitePool,
    admin_id: i64,
) -> Result<Option<AdminRecord>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, email, name, role, password_hash, is_active, totp_secret, totp_enabled_at,
                totp_last_step, failed_login_attempts,
                (locked_until IS NOT NULL AND locked_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS is_locked,
                (locked_until IS NOT NULL AND locked_until <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS lock_expired
         FROM admins WHERE id = ?",
    )
    .bind(admin_id)
    .fetch_optional(pool)
    .await?;

    row.as_ref().map(admin_from_row).transpose()
}

fn admin_from_row(row: &SqliteRow) -> Result<AdminRecord, sqlx::Error> {
    Ok(AdminRecord {
        id: row.try_get("id")?,
        email: row.try_get("email")?,
        name: row.try_get("name")?,
        role: row.try_get("role")?,
        password_hash: row.try_get("password_hash")?,
        is_active: row.try_get("is_active")?,
        totp_secret: row.try_get("totp_secret")?,
        totp_enabled: row
            .try_get::<Option<String>, _>("totp_enabled_at")?
            .is_some(),
        totp_last_step: row.try_get("totp_last_step")?,
        failed_login_attempts: row.try_get("failed_login_attempts")?,
        is_locked: row.try_get::<i64, _>("is_locked")? != 0,
        lock_expired: row.try_get::<i64, _>("lock_expired")? != 0,
    })
}

async fn register_failed_attempt(
    state: &AppState,
    admin: &AdminRecord,
    audit_action: &str,
) -> Result<(), ApiError> {
    let policy = load_policy(&state.db).await?;
    let base_attempts = if admin.lock_expired {
        0
    } else {
        admin.failed_login_attempts
    };
    let attempts = base_attempts.saturating_add(1);

    if attempts >= policy.admin_max_failed_attempts {
        sqlx::query(
            "UPDATE admins
             SET failed_login_attempts = ?,
                 locked_until = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?),
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?",
        )
        .bind(attempts)
        .bind(format!("+{} minutes", policy.admin_lockout_minutes))
        .bind(admin.id)
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query(
            "UPDATE admins
             SET failed_login_attempts = ?, locked_until = NULL,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?",
        )
        .bind(attempts)
        .bind(admin.id)
        .execute(&state.db)
        .await?;
    }

    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "anonymous",
            actor_id: None,
            action: audit_action,
            target_type: "admin",
            target_id: &admin.id.to_string(),
            result: "failure",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

async fn load_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<SessionContext>, ApiError> {
    let Some(token) = cookie_value(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    if token.is_empty() {
        return Ok(None);
    }

    let policy = load_policy(&state.db).await?;
    let row = sqlx::query(
        "SELECT s.id AS session_id, s.admin_id, s.totp_verified,
                a.email, a.name, a.role, a.totp_enabled_at
         FROM admin_sessions s
         JOIN admins a ON a.id = s.admin_id
         WHERE s.token_hash = ?
           AND s.revoked_at IS NULL
           AND a.is_active = 1
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           AND s.last_seen_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
    )
    .bind(hash_token(&token))
    .bind(format!("-{} minutes", policy.admin_idle_minutes))
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let session = SessionContext {
        session_id: row.try_get("session_id")?,
        admin_id: row.try_get("admin_id")?,
        verified: row.try_get::<i64, _>("totp_verified")? != 0,
        email: row.try_get("email")?,
        name: row.try_get("name")?,
        role: row.try_get("role")?,
        totp_enabled: row
            .try_get::<Option<String>, _>("totp_enabled_at")?
            .is_some(),
    };

    sqlx::query(
        "UPDATE admin_sessions
         SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(session.session_id)
    .execute(&state.db)
    .await?;

    Ok(Some(session))
}

async fn require_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionContext, ApiError> {
    load_session(state, headers)
        .await?
        .ok_or_else(not_authenticated)
}

pub(crate) fn verify_csrf(headers: &HeaderMap) -> Result<(), ApiError> {
    let cookie = cookie_value(headers, CSRF_COOKIE).unwrap_or_default();
    let header_value = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();

    if cookie.is_empty()
        || header_value.is_empty()
        || !constant_time_eq(cookie.as_bytes(), header_value.as_bytes())
    {
        return Err(ApiError::forbidden(
            "invalid_csrf_token",
            "The CSRF token is missing or invalid.",
        ));
    }
    Ok(())
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((cookie_name, cookie_value)) = pair.trim().split_once('=') else {
                continue;
            };
            if cookie_name == name {
                return Some(cookie_value.to_owned());
            }
        }
    }
    None
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

fn set_session_cookies(
    response: &mut Response,
    state: &AppState,
    session_token: &str,
    csrf_token: &str,
    ttl_seconds: i64,
) {
    append_cookie(
        response,
        build_cookie(
            SESSION_COOKIE,
            session_token,
            ttl_seconds,
            true,
            state.cookie_secure,
        ),
    );
    append_cookie(
        response,
        build_cookie(
            CSRF_COOKIE,
            csrf_token,
            ttl_seconds,
            false,
            state.cookie_secure,
        ),
    );
}

fn clear_session_cookies(response: &mut Response, state: &AppState) {
    append_cookie(
        response,
        build_cookie(SESSION_COOKIE, "", 0, true, state.cookie_secure),
    );
    append_cookie(
        response,
        build_cookie(CSRF_COOKIE, "", 0, false, state.cookie_secure),
    );
}

fn build_cookie(
    name: &str,
    value: &str,
    max_age_seconds: i64,
    http_only: bool,
    secure: bool,
) -> String {
    let mut cookie = format!("{name}={value}; Path=/; Max-Age={max_age_seconds}; SameSite=Lax");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn append_cookie(response: &mut Response, cookie: String) {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn generate_recovery_codes() -> Result<(Vec<String>, Vec<String>), crate::crypto::CryptoError> {
    let mut plaintext_codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);

    while plaintext_codes.len() < RECOVERY_CODE_COUNT {
        let bytes = random_bytes::<10>()?;
        let encoded = BASE32_NOPAD.encode(&bytes).to_ascii_lowercase();
        let hash = hash_token(&encoded);
        if hashes.contains(&hash) {
            continue;
        }

        let formatted = encoded
            .as_bytes()
            .chunks(4)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>()
            .join("-");

        plaintext_codes.push(formatted);
        hashes.push(hash);
    }

    Ok((plaintext_codes, hashes))
}

fn normalize_recovery_code(input: &str) -> String {
    let normalized: String = input
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect();

    if normalized.len() == 16 {
        normalized
    } else {
        String::new()
    }
}

pub(crate) struct AuditEntry<'a> {
    pub(crate) actor_type: &'a str,
    pub(crate) actor_id: Option<i64>,
    pub(crate) action: &'a str,
    pub(crate) target_type: &'a str,
    pub(crate) target_id: &'a str,
    pub(crate) result: &'a str,
    pub(crate) metadata: Option<&'a str>,
}

pub(crate) async fn insert_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    entry: AuditEntry<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_logs
         (actor_type, actor_id, action, target_type, target_id, result, metadata)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(entry.actor_type)
    .bind(entry.actor_id)
    .bind(entry.action)
    .bind(entry.target_type)
    .bind(entry.target_id)
    .bind(entry.result)
    .bind(entry.metadata)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
