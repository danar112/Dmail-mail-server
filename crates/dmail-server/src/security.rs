//! Configurable authentication, lockout, session, and password policy.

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
    admin::require_superadmin,
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    error::ApiError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPolicy {
    pub admin_session_hours: i64,
    pub admin_idle_minutes: i64,
    pub admin_max_failed_attempts: i64,
    pub admin_lockout_minutes: i64,
    pub mailbox_session_hours: i64,
    pub mailbox_idle_minutes: i64,
    pub mailbox_max_failed_attempts: i64,
    pub mailbox_lockout_minutes: i64,
    pub min_admin_password_length: i64,
    pub min_mailbox_password_length: i64,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            admin_session_hours: 12,
            admin_idle_minutes: 30,
            admin_max_failed_attempts: 5,
            admin_lockout_minutes: 15,
            mailbox_session_hours: 12,
            mailbox_idle_minutes: 30,
            mailbox_max_failed_attempts: 5,
            mailbox_lockout_minutes: 15,
            min_admin_password_length: 12,
            min_mailbox_password_length: 12,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct SecurityPolicyResponse {
    #[serde(flatten)]
    policy: SecurityPolicy,
    updated_at: Option<String>,
}

pub(crate) async fn get_security(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
) -> Result<Json<SecurityPolicyResponse>, ApiError> {
    require_superadmin(&admin)?;
    Ok(Json(load_policy_response(&state.db).await?))
}

pub(crate) async fn update_security(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<SecurityPolicy>, JsonRejection>,
) -> Result<Json<SecurityPolicyResponse>, ApiError> {
    require_superadmin(&admin)?;
    verify_csrf(&headers)?;
    let Json(policy) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    validate_policy(&policy)?;

    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "UPDATE security_policy
         SET admin_session_hours = ?,
             admin_idle_minutes = ?,
             admin_max_failed_attempts = ?,
             admin_lockout_minutes = ?,
             mailbox_session_hours = ?,
             mailbox_idle_minutes = ?,
             mailbox_max_failed_attempts = ?,
             mailbox_lockout_minutes = ?,
             min_admin_password_length = ?,
             min_mailbox_password_length = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1",
    )
    .bind(policy.admin_session_hours)
    .bind(policy.admin_idle_minutes)
    .bind(policy.admin_max_failed_attempts)
    .bind(policy.admin_lockout_minutes)
    .bind(policy.mailbox_session_hours)
    .bind(policy.mailbox_idle_minutes)
    .bind(policy.mailbox_max_failed_attempts)
    .bind(policy.mailbox_lockout_minutes)
    .bind(policy.min_admin_password_length)
    .bind(policy.min_mailbox_password_length)
    .execute(&mut *transaction)
    .await?;
    let metadata = json!({
        "admin_session_hours": policy.admin_session_hours,
        "admin_idle_minutes": policy.admin_idle_minutes,
        "admin_max_failed_attempts": policy.admin_max_failed_attempts,
        "admin_lockout_minutes": policy.admin_lockout_minutes,
        "mailbox_session_hours": policy.mailbox_session_hours,
        "mailbox_idle_minutes": policy.mailbox_idle_minutes,
        "mailbox_max_failed_attempts": policy.mailbox_max_failed_attempts,
        "mailbox_lockout_minutes": policy.mailbox_lockout_minutes,
        "min_admin_password_length": policy.min_admin_password_length,
        "min_mailbox_password_length": policy.min_mailbox_password_length
    })
    .to_string();
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "security.updated",
            target_type: "security",
            target_id: "1",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(load_policy_response(&state.db).await?))
}

pub async fn load_policy(db: &SqlitePool) -> Result<SecurityPolicy, sqlx::Error> {
    let row = sqlx::query(
        "SELECT admin_session_hours, admin_idle_minutes, admin_max_failed_attempts,
                admin_lockout_minutes, mailbox_session_hours, mailbox_idle_minutes,
                mailbox_max_failed_attempts, mailbox_lockout_minutes,
                min_admin_password_length, min_mailbox_password_length
         FROM security_policy WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(SecurityPolicy::default());
    };
    Ok(SecurityPolicy {
        admin_session_hours: row.try_get("admin_session_hours")?,
        admin_idle_minutes: row.try_get("admin_idle_minutes")?,
        admin_max_failed_attempts: row.try_get("admin_max_failed_attempts")?,
        admin_lockout_minutes: row.try_get("admin_lockout_minutes")?,
        mailbox_session_hours: row.try_get("mailbox_session_hours")?,
        mailbox_idle_minutes: row.try_get("mailbox_idle_minutes")?,
        mailbox_max_failed_attempts: row.try_get("mailbox_max_failed_attempts")?,
        mailbox_lockout_minutes: row.try_get("mailbox_lockout_minutes")?,
        min_admin_password_length: row.try_get("min_admin_password_length")?,
        min_mailbox_password_length: row.try_get("min_mailbox_password_length")?,
    })
}

async fn load_policy_response(db: &SqlitePool) -> Result<SecurityPolicyResponse, ApiError> {
    let row = sqlx::query(
        "SELECT admin_session_hours, admin_idle_minutes, admin_max_failed_attempts,
                admin_lockout_minutes, mailbox_session_hours, mailbox_idle_minutes,
                mailbox_max_failed_attempts, mailbox_lockout_minutes,
                min_admin_password_length, min_mailbox_password_length, updated_at
         FROM security_policy WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(row) = row else {
        return Ok(SecurityPolicyResponse {
            policy: SecurityPolicy::default(),
            updated_at: None,
        });
    };
    Ok(SecurityPolicyResponse {
        policy: SecurityPolicy {
            admin_session_hours: row.try_get("admin_session_hours")?,
            admin_idle_minutes: row.try_get("admin_idle_minutes")?,
            admin_max_failed_attempts: row.try_get("admin_max_failed_attempts")?,
            admin_lockout_minutes: row.try_get("admin_lockout_minutes")?,
            mailbox_session_hours: row.try_get("mailbox_session_hours")?,
            mailbox_idle_minutes: row.try_get("mailbox_idle_minutes")?,
            mailbox_max_failed_attempts: row.try_get("mailbox_max_failed_attempts")?,
            mailbox_lockout_minutes: row.try_get("mailbox_lockout_minutes")?,
            min_admin_password_length: row.try_get("min_admin_password_length")?,
            min_mailbox_password_length: row.try_get("min_mailbox_password_length")?,
        },
        updated_at: row.try_get("updated_at")?,
    })
}

fn validate_policy(policy: &SecurityPolicy) -> Result<(), ApiError> {
    let checks = [
        ("Admin session hours", policy.admin_session_hours, 1, 168),
        (
            "Admin idle timeout minutes",
            policy.admin_idle_minutes,
            5,
            1440,
        ),
        (
            "Admin max failed attempts",
            policy.admin_max_failed_attempts,
            1,
            20,
        ),
        (
            "Admin lockout minutes",
            policy.admin_lockout_minutes,
            1,
            1440,
        ),
        (
            "Mailbox session hours",
            policy.mailbox_session_hours,
            1,
            168,
        ),
        (
            "Mailbox idle timeout minutes",
            policy.mailbox_idle_minutes,
            5,
            1440,
        ),
        (
            "Mailbox max failed attempts",
            policy.mailbox_max_failed_attempts,
            1,
            20,
        ),
        (
            "Mailbox lockout minutes",
            policy.mailbox_lockout_minutes,
            1,
            1440,
        ),
        (
            "Minimum admin password length",
            policy.min_admin_password_length,
            8,
            128,
        ),
        (
            "Minimum mailbox password length",
            policy.min_mailbox_password_length,
            8,
            128,
        ),
    ];
    for (label, value, minimum, maximum) in checks {
        if !(minimum..=maximum).contains(&value) {
            return Err(ApiError::bad_request(format!(
                "{label} must be between {minimum} and {maximum}."
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_policy_ranges() {
        let mut policy = SecurityPolicy::default();
        assert!(validate_policy(&policy).is_ok());
        policy.admin_session_hours = 0;
        assert!(validate_policy(&policy).is_err());
        policy = SecurityPolicy::default();
        policy.mailbox_max_failed_attempts = 21;
        assert!(validate_policy(&policy).is_err());
        policy = SecurityPolicy::default();
        policy.min_admin_password_length = 7;
        assert!(validate_policy(&policy).is_err());
        policy = SecurityPolicy::default();
        policy.mailbox_idle_minutes = 1441;
        assert!(validate_policy(&policy).is_err());
    }
}
