//! Per-mailbox label definitions mapped to Stalwart email keyword atoms.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{Row, SqlitePool};
use subtle::ConstantTimeEq;

use crate::{
    AppState,
    admin::map_stalwart_error,
    auth::{AuditEntry, insert_audit},
    crypto::random_bytes,
    error::ApiError,
    mail::VerifiedMailbox,
    stalwart::{StalwartError, UserJmap},
};

pub(crate) const LABEL_KEYWORD_PREFIX: &str = "dmail-label-";
const MAX_LABELS_PER_ACCOUNT: i64 = 30;
const MAX_LABEL_NAME_LENGTH: usize = 40;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LabelItem {
    id: i64,
    name: String,
    keyword: String,
    created_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct LabelListResponse {
    items: Vec<LabelItem>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateLabelRequest {
    name: String,
}

pub(crate) async fn list_labels(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<LabelListResponse>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, name, keyword, created_at
         FROM mailbox_labels
         WHERE account_id = ?
         ORDER BY id ASC",
    )
    .bind(&mailbox.account_id)
    .fetch_all(&state.db)
    .await?;
    let items = rows
        .iter()
        .map(label_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(LabelListResponse { items }))
}

pub(crate) async fn create_label(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<CreateLabelRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<LabelItem>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let name = normalize_label_name(&payload.name)?;
    let name_key = name.to_lowercase();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mailbox_labels WHERE account_id = ?")
        .bind(&mailbox.account_id)
        .fetch_one(&state.db)
        .await?;
    if count >= MAX_LABELS_PER_ACCOUNT {
        return Err(ApiError::conflict(
            "label_limit_reached",
            format!("A mailbox can have at most {MAX_LABELS_PER_ACCOUNT} labels."),
        ));
    }
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT id FROM mailbox_labels WHERE account_id = ? AND name_key = ?")
            .bind(&mailbox.account_id)
            .bind(&name_key)
            .fetch_optional(&state.db)
            .await?;
    if exists.is_some() {
        return Err(ApiError::conflict(
            "label_exists",
            "A label with that name already exists.",
        ));
    }

    let keyword = format!(
        "{LABEL_KEYWORD_PREFIX}{}",
        data_encoding::HEXLOWER.encode(&random_bytes::<8>().map_err(|error| {
            tracing::error!(%error, "label keyword generation failed");
            ApiError::internal()
        })?)
    );
    let result = sqlx::query(
        "INSERT INTO mailbox_labels (account_id, name, name_key, keyword) VALUES (?, ?, ?, ?)",
    )
    .bind(&mailbox.account_id)
    .bind(&name)
    .bind(&name_key)
    .bind(&keyword)
    .execute(&state.db)
    .await?;
    let label_id = result.last_insert_rowid();
    let row = sqlx::query("SELECT id, name, keyword, created_at FROM mailbox_labels WHERE id = ?")
        .bind(label_id)
        .fetch_one(&state.db)
        .await?;
    let item = label_from_row(&row)?;
    audit_label(
        &state,
        "mail.label_created",
        &mailbox.account_id,
        Some(&json!({ "label_id": label_id, "name": name }).to_string()),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(item)))
}

pub(crate) async fn delete_label(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(label_id): Path<i64>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let row = sqlx::query(
        "SELECT id, name, keyword, created_at
         FROM mailbox_labels
         WHERE id = ? AND account_id = ?",
    )
    .bind(label_id)
    .bind(&mailbox.account_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Err(label_not_found());
    };
    let label = label_from_row(&row)?;
    let filters_using_label: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mailbox_filters WHERE account_id = ? AND target_label_id = ?",
    )
    .bind(&mailbox.account_id)
    .bind(label_id)
    .fetch_one(&state.db)
    .await?;
    if filters_using_label > 0 {
        return Err(ApiError::conflict(
            "label_in_use",
            "This label is used by one or more mail filters. Update or delete those filters first.",
        ));
    }
    let deleted = sqlx::query("DELETE FROM mailbox_labels WHERE id = ? AND account_id = ?")
        .bind(label_id)
        .bind(&mailbox.account_id)
        .execute(&state.db)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(label_not_found());
    }
    if let Err(error) = remove_keyword_from_messages(&state, &mailbox, &label.keyword).await {
        tracing::warn!(
            error = ?error,
            label_id,
            "label deleted but its keyword could not be removed from all messages"
        );
    }
    audit_label(
        &state,
        "mail.label_deleted",
        &mailbox.account_id,
        Some(&json!({ "label_id": label_id, "name": label.name }).to_string()),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn find_label_keyword(
    db: &SqlitePool,
    account_id: &str,
    label_id: i64,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT keyword FROM mailbox_labels WHERE id = ? AND account_id = ?")
        .bind(label_id)
        .bind(account_id)
        .fetch_optional(db)
        .await
}

pub(crate) fn label_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "label_not_found", "Label not found.")
}

fn normalize_label_name(raw: &str) -> Result<String, ApiError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(ApiError::bad_request("Enter a label name."));
    }
    if value.chars().count() > MAX_LABEL_NAME_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Label name must be at most {MAX_LABEL_NAME_LENGTH} characters."
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Label name cannot contain line breaks or control characters.",
        ));
    }
    if value.starts_with('$') {
        return Err(ApiError::bad_request("Label name cannot start with $."));
    }
    Ok(value.to_owned())
}

fn label_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<LabelItem, sqlx::Error> {
    Ok(LabelItem {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        keyword: row.try_get("keyword")?,
        created_at: row.try_get("created_at")?,
    })
}

async fn remove_keyword_from_messages(
    state: &AppState,
    mailbox: &VerifiedMailbox,
    keyword: &str,
) -> Result<(), ApiError> {
    let jmap = user_jmap(state, mailbox)?;
    let result = jmap
        .call(
            "Email/query",
            json!({
                "accountId": mailbox.account_id,
                "filter": { "hasKeyword": keyword }
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let ids: Vec<String> = result
        .get("ids")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    for chunk in ids.chunks(100) {
        let mut update = Map::new();
        for id in chunk {
            let mut patch = Map::new();
            patch.insert(format!("keywords/{keyword}"), Value::Null);
            update.insert(id.clone(), Value::Object(patch));
        }
        let updated = jmap
            .call(
                "Email/set",
                json!({
                    "accountId": mailbox.account_id,
                    "update": Value::Object(update)
                }),
            )
            .await
            .map_err(map_user_jmap_error)?;
        if updated
            .get("notUpdated")
            .and_then(Value::as_object)
            .is_some_and(|errors| !errors.is_empty())
        {
            tracing::warn!(
                label_keyword = keyword,
                "Stalwart rejected some label keyword removals"
            );
            break;
        }
    }
    Ok(())
}

fn user_jmap(state: &AppState, mailbox: &VerifiedMailbox) -> Result<UserJmap, ApiError> {
    let encrypted = mailbox
        .app_password_encrypted
        .as_deref()
        .ok_or_else(mail_session_invalid)?;
    let bytes = state
        .master_key
        .decrypt_secret(encrypted)
        .map_err(|error| {
            tracing::error!(%error, "could not decrypt mailbox session credential");
            ApiError::internal()
        })?;
    let password = String::from_utf8(bytes).map_err(|_| {
        tracing::error!("mailbox session credential is not valid UTF-8");
        ApiError::internal()
    })?;
    let client = state.stalwart.as_ref().ok_or_else(|| {
        ApiError::service_unavailable(
            "stalwart_not_configured",
            "The Stalwart mail engine is not configured yet.",
        )
    })?;
    Ok(client.user_jmap(&mailbox.email, &password))
}

fn map_user_jmap_error(error: StalwartError) -> ApiError {
    match error {
        StalwartError::Unauthorized => mail_session_invalid(),
        other => map_stalwart_error(other),
    }
}

fn mail_session_invalid() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "mail_session_invalid",
        "Your mail session is no longer valid. Sign in again.",
    )
}

fn verify_csrf(headers: &HeaderMap) -> Result<(), ApiError> {
    let cookie = cookie_value(headers, "dmail_mail_csrf").unwrap_or_default();
    let header_value = headers
        .get("x-csrf-token")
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
    for value in headers.get_all(axum::http::header::COOKIE) {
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

async fn audit_label(
    state: &AppState,
    action: &str,
    account_id: &str,
    metadata: Option<&str>,
) -> Result<(), ApiError> {
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "mailbox",
            actor_id: None,
            action,
            target_type: "mailbox",
            target_id: account_id,
            result: "success",
            metadata,
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_label_names() {
        assert_eq!(normalize_label_name("  Work  ").unwrap(), "Work");
        assert!(normalize_label_name("").is_err());
        assert!(normalize_label_name("   ").is_err());
        assert!(normalize_label_name(&"x".repeat(41)).is_err());
        assert!(normalize_label_name("bad\nlabel").is_err());
        assert!(normalize_label_name("$junk").is_err());
    }
}
