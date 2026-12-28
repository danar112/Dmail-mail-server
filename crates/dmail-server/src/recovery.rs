//! Local break-glass administrator recovery helpers used by the `dmail` CLI.
//!
//! These functions operate only on Dmail's own SQLite database and never call
//! Stalwart. They are intended for a trusted operator with local access to the
//! Dmail container or data volume.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use sqlx::{Row, SqlitePool};

use crate::{crypto::random_bytes, password::hash_password};

const MAX_PASSWORD_LENGTH: usize = 128;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RecoverableAdmin {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub role: String,
    pub active: bool,
    pub totp_enabled: bool,
    pub locked: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PasswordResetOutcome {
    pub admin_id: i64,
    pub email: String,
    pub name: String,
    pub sessions_revoked: u64,
    pub generated_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TotpResetOutcome {
    pub admin_id: i64,
    pub email: String,
    pub name: String,
    pub sessions_revoked: u64,
    pub recovery_codes_removed: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UnlockOutcome {
    pub admin_id: i64,
    pub email: String,
    pub name: String,
}

struct AdminRow {
    id: i64,
    email: String,
    name: String,
}

pub async fn list_admins(db: &SqlitePool) -> Result<Vec<RecoverableAdmin>, String> {
    let rows = sqlx::query(
        "SELECT id, email, name, role, is_active, totp_enabled_at,
                CASE
                    WHEN locked_until IS NOT NULL
                         AND locked_until > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                    THEN 1 ELSE 0
                END AS locked
         FROM admins
         ORDER BY id ASC",
    )
    .fetch_all(db)
    .await
    .map_err(|error| format!("could not read administrator accounts: {error}"))?;
    rows.iter()
        .map(|row| {
            Ok(RecoverableAdmin {
                id: row
                    .try_get("id")
                    .map_err(|error| format!("invalid administrator row: {error}"))?,
                email: row
                    .try_get("email")
                    .map_err(|error| format!("invalid administrator row: {error}"))?,
                name: row
                    .try_get("name")
                    .map_err(|error| format!("invalid administrator row: {error}"))?,
                role: row
                    .try_get("role")
                    .map_err(|error| format!("invalid administrator row: {error}"))?,
                active: row
                    .try_get::<i64, _>("is_active")
                    .map_err(|error| format!("invalid administrator row: {error}"))?
                    != 0,
                totp_enabled: row
                    .try_get::<Option<String>, _>("totp_enabled_at")
                    .map_err(|error| format!("invalid administrator row: {error}"))?
                    .is_some(),
                locked: row
                    .try_get::<i64, _>("locked")
                    .map_err(|error| format!("invalid administrator row: {error}"))?
                    != 0,
            })
        })
        .collect()
}

pub async fn reset_admin_password(
    db: &SqlitePool,
    email: &str,
    password: Option<&str>,
) -> Result<PasswordResetOutcome, String> {
    let admin = find_admin(db, email).await?;
    let (password, generated_password) = match password {
        Some(password) => (password.to_owned(), None),
        None => {
            let generated = generate_temporary_password()?;
            (generated.clone(), Some(generated))
        }
    };
    let policy = crate::security::load_policy(db)
        .await
        .map_err(|error| format!("could not read security policy: {error}"))?;
    let min_password_length = usize::try_from(policy.min_admin_password_length).unwrap_or(12);
    validate_password(&password, &admin.email, min_password_length)?;
    let password_hash = hash_password(password)
        .await
        .map_err(|error| format!("could not hash the new password: {error}"))?;

    let mut transaction = db
        .begin()
        .await
        .map_err(|error| format!("could not start database transaction: {error}"))?;
    sqlx::query(
        "UPDATE admins
         SET password_hash = ?,
             is_active = 1,
             failed_login_attempts = 0,
             locked_until = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(&password_hash)
    .bind(admin.id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| format!("could not update administrator password: {error}"))?;
    let sessions_revoked = revoke_sessions(&mut transaction, admin.id).await?;
    insert_recovery_audit(
        &mut transaction,
        "admin.password_reset",
        admin.id,
        Some(&format!("{{\"sessions_revoked\":{sessions_revoked}}}")),
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(|error| format!("could not commit administrator password reset: {error}"))?;

    Ok(PasswordResetOutcome {
        admin_id: admin.id,
        email: admin.email,
        name: admin.name,
        sessions_revoked,
        generated_password,
    })
}

pub async fn disable_admin_totp(db: &SqlitePool, email: &str) -> Result<TotpResetOutcome, String> {
    let admin = find_admin(db, email).await?;
    let mut transaction = db
        .begin()
        .await
        .map_err(|error| format!("could not start database transaction: {error}"))?;
    sqlx::query(
        "UPDATE admins
         SET totp_secret = NULL,
             totp_enabled_at = NULL,
             totp_last_step = NULL,
             failed_login_attempts = 0,
             locked_until = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(admin.id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| format!("could not clear administrator TOTP: {error}"))?;
    let recovery_codes_removed = sqlx::query("DELETE FROM recovery_codes WHERE admin_id = ?")
        .bind(admin.id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| format!("could not remove administrator recovery codes: {error}"))?
        .rows_affected();
    let sessions_revoked = revoke_sessions(&mut transaction, admin.id).await?;
    insert_recovery_audit(
        &mut transaction,
        "admin.totp_reset",
        admin.id,
        Some(&format!(
            "{{\"sessions_revoked\":{sessions_revoked},\"recovery_codes_removed\":{recovery_codes_removed}}}"
        )),
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(|error| format!("could not commit administrator TOTP reset: {error}"))?;

    Ok(TotpResetOutcome {
        admin_id: admin.id,
        email: admin.email,
        name: admin.name,
        sessions_revoked,
        recovery_codes_removed,
    })
}

pub async fn unlock_admin(db: &SqlitePool, email: &str) -> Result<UnlockOutcome, String> {
    let admin = find_admin(db, email).await?;
    let mut transaction = db
        .begin()
        .await
        .map_err(|error| format!("could not start database transaction: {error}"))?;
    sqlx::query(
        "UPDATE admins
         SET failed_login_attempts = 0,
             locked_until = NULL,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ?",
    )
    .bind(admin.id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| format!("could not unlock administrator: {error}"))?;
    insert_recovery_audit(&mut transaction, "admin.unlocked", admin.id, None).await?;
    transaction
        .commit()
        .await
        .map_err(|error| format!("could not commit administrator unlock: {error}"))?;
    Ok(UnlockOutcome {
        admin_id: admin.id,
        email: admin.email,
        name: admin.name,
    })
}

async fn find_admin(db: &SqlitePool, email: &str) -> Result<AdminRow, String> {
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("Enter the administrator email address.".to_owned());
    }
    let row = sqlx::query("SELECT id, email, name FROM admins WHERE lower(email) = ?")
        .bind(&normalized)
        .fetch_optional(db)
        .await
        .map_err(|error| format!("could not look up administrator: {error}"))?
        .ok_or_else(|| format!("Administrator `{normalized}` was not found."))?;
    Ok(AdminRow {
        id: row
            .try_get("id")
            .map_err(|error| format!("invalid administrator row: {error}"))?,
        email: row
            .try_get("email")
            .map_err(|error| format!("invalid administrator row: {error}"))?,
        name: row
            .try_get("name")
            .map_err(|error| format!("invalid administrator row: {error}"))?,
    })
}

async fn revoke_sessions(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    admin_id: i64,
) -> Result<u64, String> {
    let result = sqlx::query(
        "UPDATE admin_sessions
         SET revoked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE admin_id = ? AND revoked_at IS NULL",
    )
    .bind(admin_id)
    .execute(&mut **transaction)
    .await
    .map_err(|error| format!("could not revoke administrator sessions: {error}"))?;
    Ok(result.rows_affected())
}

async fn insert_recovery_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    action: &str,
    admin_id: i64,
    metadata: Option<&str>,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO audit_logs
         (actor_type, action, target_type, target_id, result, metadata)
         VALUES ('break_glass', ?, 'admin', ?, 'success', ?)",
    )
    .bind(action)
    .bind(admin_id.to_string())
    .bind(metadata)
    .execute(&mut **transaction)
    .await
    .map_err(|error| format!("could not write recovery audit entry: {error}"))?;
    Ok(())
}

fn generate_temporary_password() -> Result<String, String> {
    let bytes =
        random_bytes::<18>().map_err(|error| format!("could not generate password: {error}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn validate_password(
    password: &str,
    email: &str,
    min_password_length: usize,
) -> Result<(), String> {
    let length = password.chars().count();
    if length < min_password_length {
        return Err(format!(
            "Password must be at least {min_password_length} characters."
        ));
    }
    if length > MAX_PASSWORD_LENGTH {
        return Err(format!(
            "Password must be at most {MAX_PASSWORD_LENGTH} characters."
        ));
    }
    if password.chars().all(char::is_whitespace) {
        return Err("Password cannot be only whitespace.".to_owned());
    }
    if password.eq_ignore_ascii_case(email) {
        return Err("Password must not be the same as the email address.".to_owned());
    }
    if password
        .chars()
        .any(|character| character == '\r' || character == '\n')
    {
        return Err("Password cannot contain line breaks.".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{connect_in_memory_database, password::verify_password};

    async fn seed_admin(db: &SqlitePool, email: &str, password: &str) -> i64 {
        let hash = hash_password(password.to_owned()).await.expect("hash");
        let result = sqlx::query(
            "INSERT INTO admins
             (email, name, password_hash, role, totp_secret, totp_enabled_at, totp_last_step,
              failed_login_attempts, locked_until)
             VALUES (?, 'Admin', ?, 'superadmin', 'encrypted-secret',
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 123, 7,
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+10 minutes'))",
        )
        .bind(email)
        .bind(hash)
        .execute(db)
        .await
        .expect("insert admin");
        let id = result.last_insert_rowid();
        sqlx::query(
            "INSERT INTO recovery_codes (admin_id, code_hash) VALUES (?, 'hash-1'), (?, 'hash-2')",
        )
        .bind(id)
        .bind(id)
        .execute(db)
        .await
        .expect("insert recovery codes");
        sqlx::query(
            "INSERT INTO admin_sessions (admin_id, token_hash, expires_at)
             VALUES (?, 'token-1', strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour')),
                    (?, 'token-2', strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour'))",
        )
        .bind(id)
        .bind(id)
        .execute(db)
        .await
        .expect("insert sessions");
        id
    }

    #[tokio::test]
    async fn resets_password_generates_temporary_password_and_revokes_sessions() {
        let db = connect_in_memory_database().await.expect("database");
        let id = seed_admin(&db, "admin@example.com", "old password 123").await;
        let outcome = reset_admin_password(&db, " ADMIN@example.com ", Some("new password 456"))
            .await
            .expect("reset");
        assert_eq!(outcome.admin_id, id);
        assert_eq!(outcome.sessions_revoked, 2);
        assert!(outcome.generated_password.is_none());
        let row = sqlx::query(
            "SELECT password_hash, failed_login_attempts, locked_until, is_active
             FROM admins WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&db)
        .await
        .expect("admin row");
        let hash: String = sqlx::Row::try_get(&row, "password_hash").unwrap();
        assert!(
            verify_password("new password 456".to_owned(), hash)
                .await
                .unwrap()
        );
        assert_eq!(
            sqlx::Row::try_get::<i64, _>(&row, "failed_login_attempts").unwrap(),
            0
        );
        assert!(
            sqlx::Row::try_get::<Option<String>, _>(&row, "locked_until")
                .unwrap()
                .is_none()
        );
        let active_sessions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ? AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(active_sessions, 0);

        let generated = reset_admin_password(&db, "admin@example.com", None)
            .await
            .expect("generated reset");
        let password = generated.generated_password.expect("temporary password");
        assert!(password.len() >= 12);
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM admins WHERE id = ?")
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(verify_password(password, hash).await.unwrap());

        let audit_actions: Vec<String> =
            sqlx::query_scalar("SELECT action FROM audit_logs ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(
            audit_actions,
            vec!["admin.password_reset", "admin.password_reset"]
        );
    }

    #[tokio::test]
    async fn rejects_bad_passwords_and_unknown_admins() {
        let db = connect_in_memory_database().await.expect("database");
        seed_admin(&db, "admin@example.com", "old password 123").await;
        assert!(
            reset_admin_password(&db, "admin@example.com", Some("short"))
                .await
                .is_err()
        );
        assert!(
            reset_admin_password(&db, "admin@example.com", Some("admin@example.com"))
                .await
                .is_err()
        );
        assert!(
            reset_admin_password(&db, "admin@example.com", Some("line\nbreak password"))
                .await
                .is_err()
        );
        assert!(
            reset_admin_password(&db, "missing@example.com", None)
                .await
                .is_err()
        );
        sqlx::query("UPDATE security_policy SET min_admin_password_length = 20 WHERE id = 1")
            .execute(&db)
            .await
            .unwrap();
        assert!(
            reset_admin_password(&db, "admin@example.com", Some("1234567890123456"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn disables_totp_and_deletes_recovery_codes_and_sessions() {
        let db = connect_in_memory_database().await.expect("database");
        let id = seed_admin(&db, "admin@example.com", "old password 123").await;
        let outcome = disable_admin_totp(&db, "admin@example.com")
            .await
            .expect("disable");
        assert_eq!(outcome.recovery_codes_removed, 2);
        assert_eq!(outcome.sessions_revoked, 2);
        let row = sqlx::query(
            "SELECT totp_secret, totp_enabled_at, totp_last_step, failed_login_attempts, locked_until
             FROM admins WHERE id = ?",
        )
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(
            sqlx::Row::try_get::<Option<String>, _>(&row, "totp_secret")
                .unwrap()
                .is_none()
        );
        assert!(
            sqlx::Row::try_get::<Option<String>, _>(&row, "totp_enabled_at")
                .unwrap()
                .is_none()
        );
        assert!(
            sqlx::Row::try_get::<Option<i64>, _>(&row, "totp_last_step")
                .unwrap()
                .is_none()
        );
        let recovery_codes: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE admin_id = ?")
                .bind(id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(recovery_codes, 0);
    }

    #[tokio::test]
    async fn unlocks_admin_and_lists_accounts() {
        let db = connect_in_memory_database().await.expect("database");
        let id = seed_admin(&db, "admin@example.com", "old password 123").await;
        let admins = list_admins(&db).await.expect("list");
        assert_eq!(admins.len(), 1);
        assert_eq!(admins[0].id, id);
        assert!(admins[0].totp_enabled);
        assert!(admins[0].locked);

        let outcome = unlock_admin(&db, "admin@example.com")
            .await
            .expect("unlock");
        assert_eq!(outcome.admin_id, id);
        let admins = list_admins(&db).await.expect("list");
        assert!(!admins[0].locked);
    }
}
