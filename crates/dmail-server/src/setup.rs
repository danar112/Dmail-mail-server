use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{AppState, error::ApiError, password::hash_password};

const SETUP_TOKEN_HEADER: &str = "x-dmail-setup-token";
const MAX_PASSWORD_LENGTH: usize = 128;
const MAX_NAME_LENGTH: usize = 100;
const MAX_EMAIL_LENGTH: usize = 254;

#[derive(Debug, Serialize)]
pub(crate) struct SetupStatusResponse {
    setup_required: bool,
    setup_available: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SetupRequest {
    name: String,
    email: String,
    password: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct SetupResponse {
    admin: AdminResponse,
}

#[derive(Debug, Serialize)]
struct AdminResponse {
    id: i64,
    email: String,
    name: String,
    role: &'static str,
}

pub(crate) struct ValidatedAdmin {
    pub(crate) name: String,
    pub(crate) email: String,
    pub(crate) password: String,
}

impl ValidatedAdmin {
    pub(crate) fn parse(
        name: String,
        email: String,
        password: String,
        min_password_length: usize,
    ) -> Result<Self, ApiError> {
        let name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > MAX_NAME_LENGTH {
            return Err(ApiError::bad_request(format!(
                "Name must be between 1 and {MAX_NAME_LENGTH} characters."
            )));
        }

        let email = email.trim().to_ascii_lowercase();
        if !is_valid_email(&email) {
            return Err(ApiError::bad_request("Enter a valid email address."));
        }

        let password_length = password.chars().count();
        if password_length < min_password_length {
            return Err(ApiError::bad_request(format!(
                "Password must be at least {min_password_length} characters."
            )));
        }
        if password_length > MAX_PASSWORD_LENGTH {
            return Err(ApiError::bad_request(format!(
                "Password must be at most {MAX_PASSWORD_LENGTH} characters."
            )));
        }
        if password.chars().all(char::is_whitespace) {
            return Err(ApiError::bad_request("Password cannot be only whitespace."));
        }
        if password.eq_ignore_ascii_case(&email) {
            return Err(ApiError::bad_request(
                "Password must not be the same as the email address.",
            ));
        }

        Ok(Self {
            name,
            email,
            password,
        })
    }
}

pub(crate) async fn status(
    State(state): State<AppState>,
) -> Result<Json<SetupStatusResponse>, ApiError> {
    let completed = setup_completed(&state.db).await?;
    let token_configured = state.setup_token.is_some();

    Ok(Json(SetupStatusResponse {
        setup_required: !completed,
        setup_available: !completed && token_configured,
    }))
}

pub(crate) async fn complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetupRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<SetupResponse>), ApiError> {
    if setup_completed(&state.db).await? {
        return Err(ApiError::conflict(
            "setup_already_completed",
            "Dmail has already been set up.",
        ));
    }

    let Some(expected_token) = state.setup_token.as_deref() else {
        return Err(ApiError::service_unavailable(
            "setup_unavailable",
            "Setup is disabled because no setup token is configured.",
        ));
    };

    let provided_token = headers
        .get(SETUP_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();

    if !constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
        tracing::warn!("setup attempt rejected: missing or invalid setup token");
        return Err(ApiError::unauthorized(
            "invalid_setup_token",
            "The setup token is missing or invalid.",
        ));
    }

    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let policy = crate::security::load_policy(&state.db).await?;
    let min_password_length = usize::try_from(policy.min_admin_password_length).unwrap_or(12);
    let validated = ValidatedAdmin::parse(
        payload.name,
        payload.email,
        payload.password,
        min_password_length,
    )?;

    let password_hash = hash_password(validated.password).await.map_err(|error| {
        tracing::error!(%error, "password hashing failed during setup");
        ApiError::internal()
    })?;

    let mut transaction = state.db.begin().await?;

    // Claim setup atomically so concurrent requests cannot create two superadmins.
    let claimed = sqlx::query(
        "UPDATE instance_state
         SET setup_completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = 1 AND setup_completed_at IS NULL",
    )
    .execute(&mut *transaction)
    .await?;

    if claimed.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "setup_already_completed",
            "Dmail has already been set up.",
        ));
    }

    let inserted = sqlx::query(
        "INSERT INTO admins (email, name, password_hash, role)
         VALUES (?, ?, ?, 'superadmin')",
    )
    .bind(&validated.email)
    .bind(&validated.name)
    .bind(&password_hash)
    .execute(&mut *transaction)
    .await?;

    let admin_id = inserted.last_insert_rowid();

    sqlx::query(
        "INSERT INTO audit_logs (actor_type, action, target_type, target_id, result)
         VALUES ('setup', 'setup.completed', 'admin', ?, 'success')",
    )
    .bind(admin_id.to_string())
    .execute(&mut *transaction)
    .await?;

    transaction.commit().await?;

    tracing::info!(admin_id, "initial superadmin created and setup completed");

    Ok((
        StatusCode::CREATED,
        Json(SetupResponse {
            admin: AdminResponse {
                id: admin_id,
                email: validated.email,
                name: validated.name,
                role: "superadmin",
            },
        }),
    ))
}

async fn setup_completed(pool: &sqlx::SqlitePool) -> Result<bool, sqlx::Error> {
    let completed_at: Option<String> =
        sqlx::query_scalar("SELECT setup_completed_at FROM instance_state WHERE id = 1")
            .fetch_one(pool)
            .await?;

    Ok(completed_at.is_some())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

fn is_valid_email(email: &str) -> bool {
    if email.len() > MAX_EMAIL_LENGTH || email.chars().any(char::is_whitespace) {
        return false;
    }

    let mut parts = email.split('@');
    let Some(local) = parts.next() else {
        return false;
    };
    let Some(domain) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || local.is_empty() || local.len() > 64 {
        return false;
    }

    let local_valid = local.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '%' | '+' | '-')
    });
    if !local_valid || local.starts_with('.') || local.ends_with('.') {
        return false;
    }

    if domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_email_addresses() {
        assert!(is_valid_email("admin@example.com"));
        assert!(is_valid_email("first.last+tag@sub.example.co.id"));
    }

    #[test]
    fn rejects_invalid_email_addresses() {
        for email in [
            "",
            "admin",
            "admin@",
            "@example.com",
            "admin@example",
            "admin@@example.com",
            "admin@-example.com",
            "admin@example..com",
            "admin name@example.com",
        ] {
            assert!(!is_valid_email(email), "{email:?} should be rejected");
        }
    }

    #[test]
    fn constant_time_compare_matches_only_identical_values() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"", b"secret-token"));
    }
}
