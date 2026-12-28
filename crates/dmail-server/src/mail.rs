//! Mailbox user authentication and self-service account portal.
//!
//! User passwords are verified against Stalwart once at sign-in and never stored.
//! Each web session receives a short-lived Stalwart app password (encrypted in
//! SQLite while the session is active) which is used as the BFF's JMAP credential.

use std::time::{Duration, SystemTime};

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use subtle::ConstantTimeEq;

use crate::{
    AppState,
    admin::{map_stalwart_error, require_stalwart},
    auth::{AuditEntry, insert_audit},
    crypto::{generate_token, hash_token, random_bytes},
    error::ApiError,
    security::load_policy,
    stalwart::{AppPasswordInfo, MailboxChanges},
    totp,
};

const MAIL_SESSION_COOKIE: &str = "dmail_mail_session";
const MAIL_CSRF_COOKIE: &str = "dmail_mail_csrf";
const MAIL_CSRF_HEADER: &str = "x-csrf-token";
const MAIL_CHALLENGE_TTL_SECONDS: i64 = 10 * 60;
const RECOVERY_CODE_COUNT: usize = 10;
const MAX_PASSWORD_LENGTH: usize = 128;
const MAX_DISPLAY_NAME_LENGTH: usize = 100;
const MAX_APP_PASSWORD_LABEL_LENGTH: usize = 80;
const MAX_APP_PASSWORD_DAYS: u32 = 365;
const SESSION_APP_PASSWORD_DESCRIPTION: &str = "Dmail web session";
const MIN_APP_PASSWORD_QUOTA: u64 = 100;

#[derive(Debug, Deserialize)]
pub(crate) struct MailLoginRequest {
    email: String,
    password: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MailCodeRequest {
    code: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailIdentity {
    email: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailLoginResponse {
    next: Option<&'static str>,
    user: MailIdentity,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailSessionResponse {
    authenticated: bool,
    verified: bool,
    next: Option<&'static str>,
    user: Option<MailIdentity>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailAccountResponse {
    email: String,
    display_name: Option<String>,
    used_disk_quota: u64,
    max_disk_quota: Option<u64>,
    totp_enabled: bool,
    updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateMailAccountRequest {
    display_name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ChangeMailPasswordRequest {
    current_password: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateMailPreferencesRequest {
    theme: Option<String>,
    language: Option<String>,
    timezone: Option<String>,
    signature: Option<String>,
    density: Option<String>,
    keyboard_shortcuts: Option<bool>,
    group_threads: Option<bool>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailPreferencesResponse {
    theme: String,
    language: String,
    timezone: Option<String>,
    signature: Option<String>,
    density: String,
    keyboard_shortcuts: bool,
    group_threads: bool,
    updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MessageResponse {
    message: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailTotpSetupResponse {
    secret: String,
    otpauth_uri: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailTotpEnableResponse {
    recovery_codes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MailAppPasswordListResponse {
    items: Vec<AppPasswordInfo>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateMailAppPasswordRequest {
    description: String,
    expires_in_days: Option<u32>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CreateMailAppPasswordResponse {
    id: String,
    description: String,
    secret: String,
    expires_at: Option<String>,
}

#[derive(Debug)]
struct MailSessionContext {
    session_id: i64,
    account_id: String,
    email: String,
    verified: bool,
    app_password_id: Option<String>,
    app_password_encrypted: Option<String>,
    totp_enabled: bool,
}

/// Verified mailbox user extracted from the user session cookie.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedMailbox {
    pub(crate) account_id: String,
    pub(crate) email: String,
    pub(crate) app_password_id: Option<String>,
    pub(crate) app_password_encrypted: Option<String>,
}

impl FromRequestParts<AppState> for VerifiedMailbox {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = load_session(state, &parts.headers)
            .await?
            .ok_or_else(mail_not_authenticated)?;
        if !session.verified {
            return Err(ApiError::forbidden(
                "totp_required",
                "Verify two-factor authentication before using the mailbox account API.",
            ));
        }
        Ok(Self {
            account_id: session.account_id,
            email: session.email,
            app_password_id: session.app_password_id,
            app_password_encrypted: session.app_password_encrypted,
        })
    }
}

pub(crate) async fn login(
    State(state): State<AppState>,
    payload: Result<Json<MailLoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let policy = load_policy(&state.db).await?;
    let email = payload.email.trim().to_ascii_lowercase();
    if email.is_empty() || payload.password.is_empty() {
        return Err(invalid_credentials());
    }
    if !email.contains('@') || email.len() > 254 {
        return Err(invalid_credentials());
    }
    if is_locked(&state, &email).await? {
        return Err(too_many_attempts());
    }

    let client = require_stalwart(&state)?;
    let mailbox = client
        .find_mailbox_by_email(&email)
        .await
        .map_err(map_stalwart_error)?;
    let Some(mailbox) = mailbox else {
        register_failed_attempt(&state, &email, None, "mail.login_failed").await?;
        return Err(invalid_credentials());
    };

    let verified = client
        .verify_mailbox_password(&email, &payload.password)
        .await
        .map_err(map_stalwart_error)?;
    if !verified {
        register_failed_attempt(&state, &email, Some(&mailbox.id), "mail.login_failed").await?;
        return Err(invalid_credentials());
    }

    // Clear the failure counter after a correct password, before TOTP.
    clear_attempts(&state, &email).await?;

    let totp_enabled = totp_enabled_for(&state.db, &mailbox.id).await?;
    let session_token = generate_token().map_err(crypto_internal)?;
    let csrf_token = generate_token().map_err(crypto_internal)?;

    if totp_enabled {
        sqlx::query(
            "INSERT INTO mailbox_sessions (account_id, email, token_hash, verified, expires_at)
             VALUES (?, ?, ?, 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?))",
        )
        .bind(&mailbox.id)
        .bind(&email)
        .bind(hash_token(&session_token))
        .bind(format!("+{MAIL_CHALLENGE_TTL_SECONDS} seconds"))
        .execute(&state.db)
        .await?;
        audit_mail(
            &state,
            "anonymous",
            "mail.login_password_accepted",
            &mailbox.id,
            "success",
            Some(r#"{"method":"password"}"#),
        )
        .await?;
        let mut response = Json(MailLoginResponse {
            next: Some("totp_verify"),
            user: MailIdentity { email },
        })
        .into_response();
        set_session_cookies(
            &mut response,
            &state,
            &session_token,
            &csrf_token,
            MAIL_CHALLENGE_TTL_SECONDS,
        );
        return Ok(response);
    }

    let (app_password_id, app_password_encrypted, expires_at) =
        create_session_app_password(&state, &mailbox.id).await?;
    sqlx::query(
        "INSERT INTO mailbox_sessions
         (account_id, email, token_hash, verified, app_password_id, app_password_encrypted, expires_at)
         VALUES (?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(&mailbox.id)
    .bind(&email)
    .bind(hash_token(&session_token))
    .bind(&app_password_id)
    .bind(&app_password_encrypted)
    .bind(&expires_at)
    .execute(&state.db)
    .await?;
    delete_failed_attempts(&state, &email).await?;
    audit_mail(
        &state,
        "mailbox",
        "mail.login_succeeded",
        &mailbox.id,
        "success",
        Some(r#"{"method":"password"}"#),
    )
    .await?;

    let mut response = Json(MailLoginResponse {
        next: None,
        user: MailIdentity { email },
    })
    .into_response();
    set_session_cookies(
        &mut response,
        &state,
        &session_token,
        &csrf_token,
        policy.mailbox_session_hours.saturating_mul(3600),
    );
    Ok(response)
}

pub(crate) async fn verify_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<MailCodeRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let policy = load_policy(&state.db).await?;
    let session = load_session(&state, &headers)
        .await?
        .ok_or_else(mail_not_authenticated)?;
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if is_locked(&state, &session.email).await? {
        return Err(too_many_attempts());
    }
    if !session.verified {
        let row = sqlx::query(
            "SELECT totp_secret, enabled_at, last_step FROM mailbox_totp WHERE account_id = ?",
        )
        .bind(&session.account_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| {
            ApiError::conflict(
                "totp_not_configured",
                "Two-factor authentication is not configured for this mailbox.",
            )
        })?;
        let encrypted_secret: String = row.try_get("totp_secret")?;
        let enabled_at: Option<String> = row.try_get("enabled_at")?;
        if enabled_at.is_none() {
            return Err(ApiError::conflict(
                "totp_not_configured",
                "Two-factor authentication is not active for this mailbox.",
            ));
        }
        let last_step: Option<i64> = row.try_get("last_step")?;
        let secret = decrypt_secret(&state, &encrypted_secret)?;
        let code = payload.code.trim();
        let now = totp::current_unix_time().map_err(|error| {
            tracing::error!(%error, "system clock error during mailbox TOTP verification");
            ApiError::internal()
        })?;
        let mut method = "totp";
        let matched_step = if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
            match totp::verify_at(&secret, code, now) {
                Ok(Some(step))
                    if last_step.is_none_or(|last| step > u64::try_from(last).unwrap_or(0)) =>
                {
                    Some(step)
                }
                Ok(_) => {
                    register_failed_attempt(
                        &state,
                        &session.email,
                        Some(&session.account_id),
                        "mail.totp_failed",
                    )
                    .await?;
                    return Err(invalid_code());
                }
                Err(error) => {
                    tracing::error!(%error, "mailbox TOTP verification failed");
                    return Err(ApiError::internal());
                }
            }
        } else {
            let normalized = normalize_recovery_code(code);
            if normalized.is_empty() {
                register_failed_attempt(
                    &state,
                    &session.email,
                    Some(&session.account_id),
                    "mail.recovery_code_failed",
                )
                .await?;
                return Err(invalid_code());
            }
            let hash = hash_token(&normalized);
            let used = sqlx::query(
                "UPDATE mailbox_recovery_codes
                 SET used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE account_id = ? AND code_hash = ? AND used_at IS NULL",
            )
            .bind(&session.account_id)
            .bind(&hash)
            .execute(&state.db)
            .await?;
            if used.rows_affected() != 1 {
                register_failed_attempt(
                    &state,
                    &session.email,
                    Some(&session.account_id),
                    "mail.recovery_code_failed",
                )
                .await?;
                return Err(invalid_code());
            }
            method = "recovery_code";
            None
        };

        let (app_password_id, app_password_encrypted, expires_at) =
            create_session_app_password(&state, &session.account_id).await?;
        sqlx::query(
            "UPDATE mailbox_sessions
             SET verified = 1, app_password_id = ?, app_password_encrypted = ?,
                 expires_at = ?, last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?",
        )
        .bind(&app_password_id)
        .bind(&app_password_encrypted)
        .bind(&expires_at)
        .bind(session.session_id)
        .execute(&state.db)
        .await?;
        if let Some(step) = matched_step {
            sqlx::query(
                "UPDATE mailbox_totp SET last_step = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE account_id = ?",
            )
            .bind(i64::try_from(step).unwrap_or(0))
            .bind(&session.account_id)
            .execute(&state.db)
            .await?;
        }
        delete_failed_attempts(&state, &session.email).await?;
        audit_mail(
            &state,
            "mailbox",
            "mail.login_succeeded",
            &session.account_id,
            "success",
            Some(&format!(r#"{{"method":"{method}"}}"#)),
        )
        .await?;

        let mut response = Json(MailLoginResponse {
            next: None,
            user: MailIdentity {
                email: session.email.clone(),
            },
        })
        .into_response();
        if let Some(token) = cookie_value(&headers, MAIL_SESSION_COOKIE) {
            let csrf = cookie_value(&headers, MAIL_CSRF_COOKIE).unwrap_or_default();
            set_session_cookies(
                &mut response,
                &state,
                &token,
                &csrf,
                policy.mailbox_session_hours.saturating_mul(3600),
            );
        }
        return Ok(response);
    }

    // Already verified: return the current identity without re-enrolling credentials.
    let _ = payload;
    Ok(Json(MailLoginResponse {
        next: None,
        user: MailIdentity {
            email: session.email,
        },
    })
    .into_response())
}

pub(crate) async fn session_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MailSessionResponse>, ApiError> {
    let Some(session) = load_session(&state, &headers).await? else {
        return Ok(Json(MailSessionResponse {
            authenticated: false,
            verified: false,
            next: None,
            user: None,
        }));
    };
    let next = if session.verified {
        None
    } else if session.totp_enabled {
        Some("totp_verify")
    } else {
        None
    };
    Ok(Json(MailSessionResponse {
        authenticated: true,
        verified: session.verified,
        next,
        user: Some(MailIdentity {
            email: session.email,
        }),
    }))
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(session) = load_session(&state, &headers).await? {
        verify_csrf(&headers)?;
        revoke_session(
            &state,
            session.session_id,
            &session.account_id,
            session.app_password_id.as_deref(),
        )
        .await?;
        audit_mail(
            &state,
            "mailbox",
            "mail.logout",
            &session.account_id,
            "success",
            None,
        )
        .await?;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    clear_session_cookies(&mut response, &state);
    Ok(response)
}

pub(crate) async fn get_account(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<MailAccountResponse>, ApiError> {
    Ok(Json(load_account(&state, &mailbox).await?))
}

pub(crate) async fn update_account(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<UpdateMailAccountRequest>, JsonRejection>,
) -> Result<Json<MailAccountResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let display_name = payload.display_name.trim();
    if display_name.chars().count() > MAX_DISPLAY_NAME_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Display name must be at most {MAX_DISPLAY_NAME_LENGTH} characters."
        )));
    }
    if display_name.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Display name cannot contain control characters.",
        ));
    }
    let description = if display_name.is_empty() {
        None
    } else {
        Some(display_name)
    };
    let client = require_stalwart(&state)?;
    client
        .update_mailbox_description(&mailbox.account_id, description)
        .await
        .map_err(map_stalwart_error)?;
    audit_mail(
        &state,
        "mailbox",
        "mail.account_updated",
        &mailbox.account_id,
        "success",
        None,
    )
    .await?;
    Ok(Json(load_account(&state, &mailbox).await?))
}

pub(crate) async fn change_password(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<ChangeMailPasswordRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if payload.current_password.is_empty() {
        return Err(ApiError::bad_request("Enter your current password."));
    }
    let policy = load_policy(&state.db).await?;
    let minimum_length = usize::try_from(policy.min_mailbox_password_length).unwrap_or(12);
    let new_password = &payload.new_password;
    let length = new_password.chars().count();
    if length < minimum_length {
        return Err(ApiError::bad_request(format!(
            "New password must be at least {minimum_length} characters."
        )));
    }
    if length > MAX_PASSWORD_LENGTH {
        return Err(ApiError::bad_request(format!(
            "New password must be at most {MAX_PASSWORD_LENGTH} characters."
        )));
    }
    if new_password.chars().all(char::is_whitespace) {
        return Err(ApiError::bad_request(
            "New password cannot be only whitespace.",
        ));
    }
    if new_password == &payload.current_password {
        return Err(ApiError::bad_request(
            "New password must be different from the current password.",
        ));
    }

    let client = require_stalwart(&state)?;
    let verified = client
        .verify_mailbox_password(&mailbox.email, &payload.current_password)
        .await
        .map_err(map_stalwart_error)?;
    if !verified {
        audit_mail(
            &state,
            "mailbox",
            "mail.password_change_failed",
            &mailbox.account_id,
            "failure",
            None,
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_current_password",
            "Current password is incorrect.",
        ));
    }
    client
        .update_mailbox(
            &mailbox.account_id,
            MailboxChanges {
                password: Some(new_password),
                quota_bytes: None,
                active: None,
            },
        )
        .await
        .map_err(map_stalwart_error)?;

    // Revoke every web session and its app password for this mailbox.
    if let Ok(passwords) = client.list_app_passwords(&mailbox.account_id).await {
        for password in passwords {
            if password.description == SESSION_APP_PASSWORD_DESCRIPTION {
                let _ = client
                    .delete_app_password(&mailbox.account_id, &password.id)
                    .await;
            }
        }
    }
    sqlx::query(
        "UPDATE mailbox_sessions
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE account_id = ? AND revoked_at IS NULL",
    )
    .bind(&mailbox.account_id)
    .execute(&state.db)
    .await?;
    audit_mail(
        &state,
        "mailbox",
        "mail.password_changed",
        &mailbox.account_id,
        "success",
        None,
    )
    .await?;

    let mut response = Json(MessageResponse {
        message: "Password changed. Sign in again with your new password.".to_owned(),
    })
    .into_response();
    clear_session_cookies(&mut response, &state);
    Ok(response)
}

pub(crate) async fn get_preferences(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<MailPreferencesResponse>, ApiError> {
    Ok(Json(
        load_preferences(&state.db, &mailbox.account_id).await?,
    ))
}

pub(crate) async fn update_preferences(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<UpdateMailPreferencesRequest>, JsonRejection>,
) -> Result<Json<MailPreferencesResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if payload.theme.is_none()
        && payload.language.is_none()
        && payload.timezone.is_none()
        && payload.signature.is_none()
        && payload.density.is_none()
        && payload.keyboard_shortcuts.is_none()
        && payload.group_threads.is_none()
    {
        return Err(ApiError::bad_request(
            "Choose at least one preference to update.",
        ));
    }
    let current = load_preferences(&state.db, &mailbox.account_id).await?;
    let theme = match payload.theme {
        Some(theme) => match theme.as_str() {
            "system" | "light" | "dark" => theme,
            _ => {
                return Err(ApiError::bad_request(
                    "Theme must be system, light, or dark.",
                ));
            }
        },
        None => current.theme,
    };
    let language = match payload.language {
        Some(language) => {
            if language != "en" {
                return Err(ApiError::bad_request(
                    "Only English (en) is available in this release.",
                ));
            }
            language
        }
        None => current.language,
    };
    let timezone = match payload.timezone {
        Some(value) => {
            let value = value.trim();
            if value.is_empty() {
                None
            } else {
                if value.chars().count() > 64
                    || !value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-' | b'/')
                    })
                {
                    return Err(ApiError::bad_request(
                        "Timezone must be an IANA name such as Europe/Jakarta.",
                    ));
                }
                Some(value.to_owned())
            }
        }
        None => current.timezone,
    };
    let signature = match payload.signature {
        Some(value) => {
            if value.chars().count() > 2000 {
                return Err(ApiError::bad_request(
                    "Signature must be at most 2000 characters.",
                ));
            }
            if value.chars().any(|character| {
                character.is_control()
                    && character != '\n'
                    && character != '\r'
                    && character != '\t'
            }) {
                return Err(ApiError::bad_request(
                    "Signature contains unsupported control characters.",
                ));
            }
            let trimmed = value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => current.signature,
    };
    let density = match payload.density {
        Some(density) => match density.as_str() {
            "comfortable" | "compact" => density,
            _ => {
                return Err(ApiError::bad_request(
                    "Density must be comfortable or compact.",
                ));
            }
        },
        None => current.density,
    };
    let keyboard_shortcuts = payload
        .keyboard_shortcuts
        .unwrap_or(current.keyboard_shortcuts);
    let group_threads = payload.group_threads.unwrap_or(current.group_threads);

    sqlx::query(
        "INSERT INTO mailbox_preferences
         (account_id, theme, language, timezone, signature, density, keyboard_shortcuts, group_threads)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(account_id) DO UPDATE SET
             theme = excluded.theme,
             language = excluded.language,
             timezone = excluded.timezone,
             signature = excluded.signature,
             density = excluded.density,
             keyboard_shortcuts = excluded.keyboard_shortcuts,
             group_threads = excluded.group_threads,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
    )
    .bind(&mailbox.account_id)
    .bind(&theme)
    .bind(&language)
    .bind(&timezone)
    .bind(&signature)
    .bind(&density)
    .bind(i64::from(keyboard_shortcuts))
    .bind(i64::from(group_threads))
    .execute(&state.db)
    .await?;
    audit_mail(
        &state,
        "mailbox",
        "mail.preferences_updated",
        &mailbox.account_id,
        "success",
        None,
    )
    .await?;
    Ok(Json(
        load_preferences(&state.db, &mailbox.account_id).await?,
    ))
}

async fn load_preferences(
    db: &SqlitePool,
    account_id: &str,
) -> Result<MailPreferencesResponse, ApiError> {
    let row = sqlx::query(
        "SELECT theme, language, timezone, signature, density, keyboard_shortcuts,
                group_threads, updated_at
         FROM mailbox_preferences WHERE account_id = ?",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok(match row {
        Some(row) => MailPreferencesResponse {
            theme: row.try_get("theme")?,
            language: row.try_get("language")?,
            timezone: row.try_get("timezone")?,
            signature: row.try_get("signature")?,
            density: row.try_get("density")?,
            keyboard_shortcuts: row.try_get::<i64, _>("keyboard_shortcuts")? != 0,
            group_threads: row.try_get::<i64, _>("group_threads")? != 0,
            updated_at: row.try_get("updated_at")?,
        },
        None => MailPreferencesResponse {
            theme: "system".to_owned(),
            language: "en".to_owned(),
            timezone: None,
            signature: None,
            density: "comfortable".to_owned(),
            keyboard_shortcuts: true,
            group_threads: true,
            updated_at: None,
        },
    })
}

pub(crate) async fn totp_setup(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
) -> Result<Json<MailTotpSetupResponse>, ApiError> {
    verify_csrf(&headers)?;
    if totp_enabled_for(&state.db, &mailbox.account_id).await? {
        return Err(ApiError::conflict(
            "totp_already_enabled",
            "Two-factor authentication is already enabled for this mailbox.",
        ));
    }
    let secret = totp::generate_secret().map_err(|error| {
        tracing::error!(%error, "mailbox TOTP secret generation failed");
        ApiError::internal()
    })?;
    let encrypted = state
        .master_key
        .encrypt_secret(&secret)
        .map_err(crypto_internal)?;
    sqlx::query(
        "INSERT INTO mailbox_totp (account_id, email, totp_secret, enabled_at, last_step)
         VALUES (?, ?, ?, NULL, NULL)
         ON CONFLICT(account_id) DO UPDATE SET
             email = excluded.email,
             totp_secret = excluded.totp_secret,
             enabled_at = NULL,
             last_step = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
    )
    .bind(&mailbox.account_id)
    .bind(&mailbox.email)
    .bind(encrypted)
    .execute(&state.db)
    .await?;
    let secret_base32 = totp::encode_base32(&secret);
    let otpauth_uri = totp::provisioning_uri(&mailbox.email, &secret_base32);
    Ok(Json(MailTotpSetupResponse {
        secret: secret_base32,
        otpauth_uri,
    }))
}

pub(crate) async fn totp_enable(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<MailCodeRequest>, JsonRejection>,
) -> Result<Json<MailTotpEnableResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if totp_enabled_for(&state.db, &mailbox.account_id).await? {
        return Err(ApiError::conflict(
            "totp_already_enabled",
            "Two-factor authentication is already enabled for this mailbox.",
        ));
    }
    let row = sqlx::query("SELECT totp_secret, last_step FROM mailbox_totp WHERE account_id = ?")
        .bind(&mailbox.account_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| {
            ApiError::conflict(
                "totp_setup_required",
                "Start two-factor authentication setup before enabling it.",
            )
        })?;
    let encrypted: String = row.try_get("totp_secret")?;
    let last_step: Option<i64> = row.try_get("last_step")?;
    let secret = decrypt_secret(&state, &encrypted)?;
    let now = totp::current_unix_time().map_err(|error| {
        tracing::error!(%error, "system clock error during mailbox TOTP setup");
        ApiError::internal()
    })?;
    let matched_step = match totp::verify_at(&secret, payload.code.trim(), now) {
        Ok(Some(step)) if last_step.is_none_or(|last| step > u64::try_from(last).unwrap_or(0)) => {
            step
        }
        Ok(_) => {
            register_failed_attempt(
                &state,
                &mailbox.email,
                Some(&mailbox.account_id),
                "mail.totp_failed",
            )
            .await?;
            return Err(invalid_code());
        }
        Err(error) => {
            tracing::error!(%error, "mailbox TOTP verify failed");
            return Err(ApiError::internal());
        }
    };
    let (recovery_codes, recovery_hashes) = generate_recovery_codes().map_err(crypto_internal)?;
    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE mailbox_totp
         SET enabled_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
             last_step = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE account_id = ?",
    )
    .bind(i64::try_from(matched_step).unwrap_or(0))
    .bind(&mailbox.account_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM mailbox_recovery_codes WHERE account_id = ?")
        .bind(&mailbox.account_id)
        .execute(&mut *transaction)
        .await?;
    for hash in &recovery_hashes {
        sqlx::query("INSERT INTO mailbox_recovery_codes (account_id, code_hash) VALUES (?, ?)")
            .bind(&mailbox.account_id)
            .bind(hash)
            .execute(&mut *transaction)
            .await?;
    }
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "mailbox",
            actor_id: None,
            action: "mail.totp_enabled",
            target_type: "mailbox",
            target_id: &mailbox.account_id,
            result: "success",
            metadata: Some(r#"{"method":"totp"}"#),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(MailTotpEnableResponse { recovery_codes }))
}

pub(crate) async fn totp_disable(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<MailCodeRequest>, JsonRejection>,
) -> Result<Json<MessageResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let row = sqlx::query(
        "SELECT totp_secret, enabled_at, last_step FROM mailbox_totp WHERE account_id = ?",
    )
    .bind(&mailbox.account_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| {
        ApiError::conflict(
            "totp_not_enabled",
            "Two-factor authentication is not enabled for this mailbox.",
        )
    })?;
    let enabled_at: Option<String> = row.try_get("enabled_at")?;
    if enabled_at.is_none() {
        return Err(ApiError::conflict(
            "totp_not_enabled",
            "Two-factor authentication is not enabled for this mailbox.",
        ));
    }
    let encrypted: String = row.try_get("totp_secret")?;
    let last_step: Option<i64> = row.try_get("last_step")?;
    let secret = decrypt_secret(&state, &encrypted)?;
    let code = payload.code.trim();
    let valid = if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
        let now = totp::current_unix_time().map_err(|error| {
            tracing::error!(%error, "system clock error while disabling TOTP");
            ApiError::internal()
        })?;
        match totp::verify_at(&secret, code, now) {
            Ok(Some(step))
                if last_step.is_none_or(|last| step > u64::try_from(last).unwrap_or(0)) =>
            {
                true
            }
            Ok(_) => false,
            Err(error) => {
                tracing::error!(%error, "mailbox TOTP verification failed");
                return Err(ApiError::internal());
            }
        }
    } else {
        let normalized = normalize_recovery_code(code);
        if normalized.is_empty() {
            false
        } else {
            let hash = hash_token(&normalized);
            let used = sqlx::query(
                "UPDATE mailbox_recovery_codes
                 SET used_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE account_id = ? AND code_hash = ? AND used_at IS NULL",
            )
            .bind(&mailbox.account_id)
            .bind(&hash)
            .execute(&state.db)
            .await?;
            used.rows_affected() == 1
        }
    };
    if !valid {
        register_failed_attempt(
            &state,
            &mailbox.email,
            Some(&mailbox.account_id),
            "mail.totp_failed",
        )
        .await?;
        return Err(invalid_code());
    }
    sqlx::query("DELETE FROM mailbox_totp WHERE account_id = ?")
        .bind(&mailbox.account_id)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM mailbox_recovery_codes WHERE account_id = ?")
        .bind(&mailbox.account_id)
        .execute(&state.db)
        .await?;
    audit_mail(
        &state,
        "mailbox",
        "mail.totp_disabled",
        &mailbox.account_id,
        "success",
        None,
    )
    .await?;
    Ok(Json(MessageResponse {
        message: "Two-factor authentication disabled.".to_owned(),
    }))
}

pub(crate) async fn list_app_passwords(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<MailAppPasswordListResponse>, ApiError> {
    let client = require_stalwart(&state)?;
    let items = client
        .list_app_passwords(&mailbox.account_id)
        .await
        .map_err(map_stalwart_error)?
        .into_iter()
        .filter(|item| item.description != SESSION_APP_PASSWORD_DESCRIPTION)
        .collect();
    Ok(Json(MailAppPasswordListResponse { items }))
}

pub(crate) async fn create_app_password(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<CreateMailAppPasswordRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateMailAppPasswordResponse>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let description = payload.description.trim();
    if description.is_empty() {
        return Err(ApiError::bad_request(
            "Enter a label for the app password, for example Phone.",
        ));
    }
    if description.chars().count() > MAX_APP_PASSWORD_LABEL_LENGTH {
        return Err(ApiError::bad_request(format!(
            "App password label must be at most {MAX_APP_PASSWORD_LABEL_LENGTH} characters."
        )));
    }
    if description.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "App password label cannot contain control characters.",
        ));
    }
    if description.eq_ignore_ascii_case(SESSION_APP_PASSWORD_DESCRIPTION) {
        return Err(ApiError::bad_request(
            "That app password label is reserved for Dmail web sessions.",
        ));
    }
    let expires_in_days = payload.expires_in_days;
    let expires_at = match expires_in_days {
        Some(days) if !(1..=MAX_APP_PASSWORD_DAYS).contains(&days) => {
            return Err(ApiError::bad_request(format!(
                "App password expiry must be between 1 and {MAX_APP_PASSWORD_DAYS} days."
            )));
        }
        Some(days) => Some(format_rfc3339(
            SystemTime::now() + Duration::from_secs(u64::from(days) * 86_400),
        )),
        None => None,
    };
    let client = require_stalwart(&state)?;
    client
        .ensure_app_password_quota(&mailbox.account_id, MIN_APP_PASSWORD_QUOTA)
        .await
        .map_err(map_stalwart_error)?;
    let created = client
        .create_app_password(&mailbox.account_id, description, expires_at.as_deref())
        .await
        .map_err(map_stalwart_error)?;
    audit_mail(
        &state,
        "mailbox",
        "mail.app_password_created",
        &mailbox.account_id,
        "success",
        Some(&json!({ "app_password_id": created.id, "label": description }).to_string()),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreateMailAppPasswordResponse {
            id: created.id,
            description: description.to_owned(),
            secret: created.secret,
            expires_at,
        }),
    ))
}

pub(crate) async fn delete_app_password(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    Path(password_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    if mailbox.app_password_id.as_deref() == Some(password_id.as_str()) {
        return Err(ApiError::conflict(
            "current_session_credential",
            "This credential belongs to the current web session. Sign out instead.",
        ));
    }
    let client = require_stalwart(&state)?;
    let exists = client
        .list_app_passwords(&mailbox.account_id)
        .await
        .map_err(map_stalwart_error)?
        .into_iter()
        .any(|item| item.id == password_id && item.description != SESSION_APP_PASSWORD_DESCRIPTION);
    if !exists {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "app_password_not_found",
            "App password not found.",
        ));
    }
    client
        .delete_app_password(&mailbox.account_id, &password_id)
        .await
        .map_err(map_stalwart_error)?;
    audit_mail(
        &state,
        "mailbox",
        "mail.app_password_revoked",
        &mailbox.account_id,
        "success",
        Some(&json!({ "app_password_id": password_id }).to_string()),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn load_account(
    state: &AppState,
    mailbox: &VerifiedMailbox,
) -> Result<MailAccountResponse, ApiError> {
    let client = require_stalwart(state)?;
    let account = client
        .get_mailbox(&mailbox.account_id)
        .await
        .map_err(map_stalwart_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "mailbox_unavailable",
                "The mailbox for this session is no longer available.",
            )
        })?;
    let row = sqlx::query("SELECT updated_at FROM mailbox_totp WHERE account_id = ?")
        .bind(&mailbox.account_id)
        .fetch_optional(&state.db)
        .await?;
    let totp_enabled = totp_enabled_for(&state.db, &mailbox.account_id).await?;
    let updated_at = row.and_then(|row| row.try_get::<String, _>("updated_at").ok());
    Ok(MailAccountResponse {
        email: mailbox.email.clone(),
        display_name: account.description,
        used_disk_quota: account.used_disk_quota,
        max_disk_quota: account.max_disk_quota,
        totp_enabled,
        updated_at,
    })
}

async fn create_session_app_password(
    state: &AppState,
    account_id: &str,
) -> Result<(String, String, String), ApiError> {
    let client = require_stalwart(state)?;
    client
        .ensure_app_password_quota(account_id, MIN_APP_PASSWORD_QUOTA)
        .await
        .map_err(map_stalwart_error)?;
    let policy = load_policy(&state.db).await?;
    let expires_at = format_rfc3339(
        SystemTime::now()
            + Duration::from_secs(policy.mailbox_session_hours.saturating_mul(3600) as u64),
    );
    let created = client
        .create_app_password(
            account_id,
            SESSION_APP_PASSWORD_DESCRIPTION,
            Some(&expires_at),
        )
        .await
        .map_err(map_stalwart_error)?;
    let encrypted = state
        .master_key
        .encrypt_secret(created.secret.as_bytes())
        .map_err(crypto_internal)?;
    Ok((created.id, encrypted, expires_at))
}

async fn revoke_session(
    state: &AppState,
    session_id: i64,
    account_id: &str,
    app_password_id: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(app_password_id) = app_password_id
        && let Some(client) = state.stalwart.as_ref()
        && let Err(error) = client
            .delete_app_password(account_id, app_password_id)
            .await
    {
        tracing::warn!(%error, account_id, "could not revoke Stalwart session app password");
    }
    sqlx::query(
        "UPDATE mailbox_sessions
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(session_id)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn load_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<MailSessionContext>, ApiError> {
    let Some(token) = cookie_value(headers, MAIL_SESSION_COOKIE) else {
        return Ok(None);
    };
    if token.is_empty() {
        return Ok(None);
    }
    let policy = load_policy(&state.db).await?;
    let row = sqlx::query(
        "SELECT s.id, s.account_id, s.email, s.verified, s.app_password_id,
                s.app_password_encrypted,
                (t.enabled_at IS NOT NULL) AS totp_enabled
         FROM mailbox_sessions s
         LEFT JOIN mailbox_totp t ON t.account_id = s.account_id
         WHERE s.token_hash = ?
           AND s.revoked_at IS NULL
           AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
           AND s.last_seen_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
    )
    .bind(hash_token(&token))
    .bind(format!("-{} minutes", policy.mailbox_idle_minutes))
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let session = MailSessionContext {
        session_id: row.try_get("id")?,
        account_id: row.try_get("account_id")?,
        email: row.try_get("email")?,
        verified: row.try_get::<i64, _>("verified")? != 0,
        app_password_id: row.try_get("app_password_id")?,
        app_password_encrypted: row.try_get("app_password_encrypted")?,
        totp_enabled: row.try_get::<i64, _>("totp_enabled")? != 0,
    };
    sqlx::query(
        "UPDATE mailbox_sessions
         SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(session.session_id)
    .execute(&state.db)
    .await?;
    Ok(Some(session))
}

async fn totp_enabled_for(db: &SqlitePool, account_id: &str) -> Result<bool, ApiError> {
    let enabled: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM mailbox_totp WHERE account_id = ? AND enabled_at IS NOT NULL",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok(enabled.is_some())
}

async fn is_locked(state: &AppState, email: &str) -> Result<bool, ApiError> {
    let row = sqlx::query(
        "SELECT (locked_until IS NOT NULL AND locked_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS is_locked
         FROM mailbox_login_security WHERE email = ?",
    )
    .bind(email)
    .fetch_optional(&state.db)
    .await?;
    Ok(row
        .map(|row| row.try_get::<i64, _>("is_locked").unwrap_or(0) != 0)
        .unwrap_or(false))
}

async fn register_failed_attempt(
    state: &AppState,
    email: &str,
    target_id: Option<&str>,
    action: &str,
) -> Result<(), ApiError> {
    let row = sqlx::query(
        "SELECT failed_attempts,
                (locked_until IS NOT NULL AND locked_until <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) AS lock_expired
         FROM mailbox_login_security WHERE email = ?",
    )
    .bind(email)
    .fetch_optional(&state.db)
    .await?;
    let (base_attempts, lock_expired) = match row {
        Some(row) => (
            row.try_get::<i64, _>("failed_attempts").unwrap_or(0),
            row.try_get::<i64, _>("lock_expired").unwrap_or(0) != 0,
        ),
        None => (0, false),
    };
    let policy = load_policy(&state.db).await?;
    let attempts = if lock_expired { 1 } else { base_attempts + 1 };
    if attempts >= policy.mailbox_max_failed_attempts {
        sqlx::query(
            "INSERT INTO mailbox_login_security (email, failed_attempts, locked_until)
             VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?))
             ON CONFLICT(email) DO UPDATE SET
                 failed_attempts = excluded.failed_attempts,
                 locked_until = excluded.locked_until,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        )
        .bind(email)
        .bind(attempts)
        .bind(format!("+{} minutes", policy.mailbox_lockout_minutes))
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO mailbox_login_security (email, failed_attempts, locked_until)
             VALUES (?, ?, NULL)
             ON CONFLICT(email) DO UPDATE SET
                 failed_attempts = excluded.failed_attempts,
                 locked_until = NULL,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        )
        .bind(email)
        .bind(attempts)
        .execute(&state.db)
        .await?;
    }
    audit_mail(
        state,
        "anonymous",
        action,
        target_id.unwrap_or(email),
        "failure",
        None,
    )
    .await?;
    Ok(())
}

async fn clear_attempts(state: &AppState, email: &str) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE mailbox_login_security
         SET failed_attempts = 0, locked_until = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE email = ?",
    )
    .bind(email)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn delete_failed_attempts(state: &AppState, email: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM mailbox_login_security WHERE email = ?")
        .bind(email)
        .execute(&state.db)
        .await?;
    Ok(())
}

async fn audit_mail(
    state: &AppState,
    actor_type: &str,
    action: &str,
    target_id: &str,
    result: &str,
    metadata: Option<&str>,
) -> Result<(), ApiError> {
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type,
            actor_id: None,
            action,
            target_type: "mailbox",
            target_id,
            result,
            metadata,
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

fn verify_csrf(headers: &HeaderMap) -> Result<(), ApiError> {
    let cookie = cookie_value(headers, MAIL_CSRF_COOKIE).unwrap_or_default();
    let header_value = headers
        .get(MAIL_CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if cookie.is_empty()
        || header_value.is_empty()
        || !bool::from(cookie.as_bytes().ct_eq(header_value.as_bytes()))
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

fn set_session_cookies(
    response: &mut Response,
    state: &AppState,
    session_token: &str,
    csrf_token: &str,
    max_age_seconds: i64,
) {
    append_cookie(
        response,
        build_cookie(
            MAIL_SESSION_COOKIE,
            session_token,
            max_age_seconds,
            true,
            state.cookie_secure,
        ),
    );
    append_cookie(
        response,
        build_cookie(
            MAIL_CSRF_COOKIE,
            csrf_token,
            max_age_seconds,
            false,
            state.cookie_secure,
        ),
    );
}

fn clear_session_cookies(response: &mut Response, state: &AppState) {
    append_cookie(
        response,
        build_cookie(MAIL_SESSION_COOKIE, "", 0, true, state.cookie_secure),
    );
    append_cookie(
        response,
        build_cookie(MAIL_CSRF_COOKIE, "", 0, false, state.cookie_secure),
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

fn invalid_credentials() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "Incorrect email or password.",
    )
}

fn invalid_code() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_code",
        "The verification code is invalid.",
    )
}

fn too_many_attempts() -> ApiError {
    ApiError::too_many_requests(
        "too_many_attempts",
        "Too many failed sign-in attempts. Try again later.",
    )
}

fn mail_not_authenticated() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "not_authenticated",
        "Sign in to access your mailbox account.",
    )
}

fn decrypt_secret(state: &AppState, encrypted: &str) -> Result<Vec<u8>, ApiError> {
    state.master_key.decrypt_secret(encrypted).map_err(|error| {
        tracing::error!(%error, "mailbox TOTP secret decryption failed");
        ApiError::internal()
    })
}

fn crypto_internal(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "mailbox crypto operation failed");
    ApiError::internal()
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

fn format_rfc3339(time: SystemTime) -> String {
    crate::doctor::format_rfc3339(time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_recovery_codes_and_formats_time() {
        assert_eq!(
            normalize_recovery_code("abcd-efgh-ijkl-mnop"),
            "abcdefghijklmnop"
        );
        assert_eq!(normalize_recovery_code("short"), "");
        let formatted = format_rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(0));
        assert_eq!(formatted, "1970-01-01T00:00:00Z");
    }
}
