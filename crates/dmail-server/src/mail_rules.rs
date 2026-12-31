//! Per-mailbox Sieve filters and vacation auto-reply backed by Stalwart JMAP.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use subtle::ConstantTimeEq;

use crate::{
    AppState,
    admin::map_stalwart_error,
    auth::{AuditEntry, insert_audit},
    error::ApiError,
    mail::VerifiedMailbox,
    stalwart::{StalwartError, UserJmap, normalize_domain_name, normalize_email_address},
};

const SIEVE_SCRIPT_NAME: &str = "dmail-filters";
const MAX_FILTERS_PER_ACCOUNT: i64 = 20;
const MAX_FILTER_NAME_LENGTH: usize = 80;
const MAX_CONDITION_LENGTH: usize = 200;
const MAX_VACATION_SUBJECT_LENGTH: usize = 200;
const MAX_VACATION_BODY_LENGTH: usize = 2000;
const MAX_SENDER_LIST_ENTRIES: i64 = 100;
const MAX_SENDER_ENTRY_LENGTH: usize = 253;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FilterItem {
    id: i64,
    name: String,
    enabled: bool,
    from_contains: Option<String>,
    to_contains: Option<String>,
    subject_contains: Option<String>,
    body_contains: Option<String>,
    action: String,
    target_mailbox: Option<String>,
    target_label_id: Option<i64>,
    #[serde(skip_serializing)]
    target_label_keyword: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct FilterListResponse {
    items: Vec<FilterItem>,
    script_name: &'static str,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateFilterRequest {
    name: Option<String>,
    enabled: Option<bool>,
    from_contains: Option<String>,
    to_contains: Option<String>,
    subject_contains: Option<String>,
    body_contains: Option<String>,
    action: String,
    target_mailbox: Option<String>,
    target_label_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateFilterRequest {
    name: Option<String>,
    enabled: Option<bool>,
    from_contains: Option<String>,
    to_contains: Option<String>,
    subject_contains: Option<String>,
    body_contains: Option<String>,
    action: Option<String>,
    target_mailbox: Option<String>,
    target_label_id: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct VacationSettings {
    enabled: bool,
    subject: Option<String>,
    text_body: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateVacationRequest {
    enabled: bool,
    subject: Option<String>,
    text_body: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SenderListEntry {
    id: i64,
    list: String,
    entry: String,
    created_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SenderListResponse {
    items: Vec<SenderListEntry>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateSenderListEntryRequest {
    list: String,
    entry: String,
}

#[derive(Debug, Clone, Default)]
struct SenderLists {
    allow: Vec<String>,
    deny: Vec<String>,
}

pub(crate) async fn list_filters(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<FilterListResponse>, ApiError> {
    let items = load_filters(&state.db, &mailbox.account_id).await?;
    Ok(Json(FilterListResponse {
        items,
        script_name: SIEVE_SCRIPT_NAME,
    }))
}

pub(crate) async fn create_filter(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<CreateFilterRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<FilterItem>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let jmap = user_jmap(&state, &mailbox)?;
    let folder_names = fetch_folder_names(&jmap, &mailbox.account_id).await?;

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM mailbox_filters WHERE account_id = ?")
            .bind(&mailbox.account_id)
            .fetch_one(&state.db)
            .await?;
    if count >= MAX_FILTERS_PER_ACCOUNT {
        return Err(ApiError::conflict(
            "filter_limit_reached",
            format!("A mailbox can have at most {MAX_FILTERS_PER_ACCOUNT} filters."),
        ));
    }

    let action = normalize_action(&payload.action)?;
    let action_name = action.as_deref().unwrap_or(&payload.action);
    let target_mailbox = normalize_target(
        action_name,
        payload.target_mailbox.as_deref(),
        &folder_names,
    )?;
    let target_label_id = resolve_label_target(
        &state.db,
        &mailbox.account_id,
        action_name,
        payload.target_label_id,
    )
    .await?;
    let from = normalize_condition(payload.from_contains.as_deref())?;
    let to = normalize_condition(payload.to_contains.as_deref())?;
    let subject = normalize_condition(payload.subject_contains.as_deref())?;
    let body = normalize_condition(payload.body_contains.as_deref())?;
    if from.is_none() && to.is_none() && subject.is_none() && body.is_none() {
        return Err(ApiError::bad_request(
            "Enter at least one filter condition.",
        ));
    }
    let name = normalize_filter_name(payload.name.as_deref(), count + 1)?;
    let enabled = payload.enabled.unwrap_or(true);
    let vacation = load_vacation(&state.db, &mailbox.account_id).await?;
    let sender_lists = load_sender_lists(&state.db, &mailbox.account_id).await?;

    let mut transaction = state.db.begin().await?;
    let result = sqlx::query(
        "INSERT INTO mailbox_filters
         (account_id, name, enabled, from_contains, to_contains, subject_contains, body_contains, action, target_mailbox, target_label_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&mailbox.account_id)
    .bind(&name)
    .bind(i64::from(enabled))
    .bind(&from)
    .bind(&to)
    .bind(&subject)
    .bind(&body)
    .bind(action.as_deref().unwrap_or(&payload.action))
    .bind(&target_mailbox)
    .bind(target_label_id)
    .execute(&mut *transaction)
    .await?;
    let filter_id = result.last_insert_rowid();
    let rules = load_filters_tx(&mut transaction, &mailbox.account_id).await?;
    sync_sieve_script_with_lists(&jmap, &mailbox.account_id, &rules, &vacation, &sender_lists)
        .await?;
    transaction.commit().await?;
    audit_mail_rule(
        &state,
        "mail.filter_created",
        &mailbox.account_id,
        Some(&json!({ "filter_id": filter_id, "name": name }).to_string()),
    )
    .await?;
    let item = rules
        .into_iter()
        .find(|item| item.id == filter_id)
        .ok_or_else(ApiError::internal)?;
    Ok((StatusCode::CREATED, Json(item)))
}

pub(crate) async fn update_filter(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(filter_id): Path<i64>,
    headers: HeaderMap,
    payload: Result<Json<UpdateFilterRequest>, JsonRejection>,
) -> Result<Json<FilterItem>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if payload.name.is_none()
        && payload.enabled.is_none()
        && payload.from_contains.is_none()
        && payload.to_contains.is_none()
        && payload.subject_contains.is_none()
        && payload.body_contains.is_none()
        && payload.action.is_none()
        && payload.target_mailbox.is_none()
        && payload.target_label_id.is_none()
    {
        return Err(ApiError::bad_request(
            "Choose at least one filter setting to update.",
        ));
    }
    let jmap = user_jmap(&state, &mailbox)?;
    let current = load_filter(&state.db, &mailbox.account_id, filter_id)
        .await?
        .ok_or_else(filter_not_found)?;

    let name = match payload.name {
        Some(name) => normalize_filter_name(Some(&name), filter_id)?,
        None => current.name,
    };
    let enabled = payload.enabled.unwrap_or(current.enabled);
    let from = match payload.from_contains {
        Some(value) => normalize_condition(Some(&value))?,
        None => current.from_contains,
    };
    let to = match payload.to_contains {
        Some(value) => normalize_condition(Some(&value))?,
        None => current.to_contains,
    };
    let subject = match payload.subject_contains {
        Some(value) => normalize_condition(Some(&value))?,
        None => current.subject_contains,
    };
    let body = match payload.body_contains {
        Some(value) => normalize_condition(Some(&value))?,
        None => current.body_contains,
    };
    if from.is_none() && to.is_none() && subject.is_none() && body.is_none() {
        return Err(ApiError::bad_request(
            "Enter at least one filter condition.",
        ));
    }
    let action = match payload.action {
        Some(action) => normalize_action(&action)?.ok_or_else(|| {
            ApiError::bad_request("Filter action must be move, mark_read, star, delete, or label.")
        })?,
        None => current.action,
    };
    let target_mailbox = match payload.target_mailbox {
        Some(_) => {
            let folder_names = fetch_folder_names(&jmap, &mailbox.account_id).await?;
            normalize_target(&action, payload.target_mailbox.as_deref(), &folder_names)?
        }
        None => {
            if action == "move" {
                let folder_names = fetch_folder_names(&jmap, &mailbox.account_id).await?;
                normalize_target(&action, current.target_mailbox.as_deref(), &folder_names)?
            } else {
                None
            }
        }
    };
    let target_label_id = if action == "label" {
        let label_id = payload.target_label_id.or(current.target_label_id);
        resolve_label_target(&state.db, &mailbox.account_id, "label", label_id).await?
    } else {
        None
    };

    let vacation = load_vacation(&state.db, &mailbox.account_id).await?;
    let sender_lists = load_sender_lists(&state.db, &mailbox.account_id).await?;
    let mut transaction = state.db.begin().await?;
    let result = sqlx::query(
        "UPDATE mailbox_filters
         SET name = ?, enabled = ?, from_contains = ?, to_contains = ?,
             subject_contains = ?, body_contains = ?, action = ?, target_mailbox = ?,
             target_label_id = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
         WHERE id = ? AND account_id = ?",
    )
    .bind(&name)
    .bind(i64::from(enabled))
    .bind(&from)
    .bind(&to)
    .bind(&subject)
    .bind(&body)
    .bind(&action)
    .bind(&target_mailbox)
    .bind(target_label_id)
    .bind(filter_id)
    .bind(&mailbox.account_id)
    .execute(&mut *transaction)
    .await?;
    if result.rows_affected() != 1 {
        return Err(filter_not_found());
    }
    let rules = load_filters_tx(&mut transaction, &mailbox.account_id).await?;
    sync_sieve_script_with_lists(&jmap, &mailbox.account_id, &rules, &vacation, &sender_lists)
        .await?;
    transaction.commit().await?;
    audit_mail_rule(
        &state,
        "mail.filter_updated",
        &mailbox.account_id,
        Some(&json!({ "filter_id": filter_id, "enabled": enabled }).to_string()),
    )
    .await?;
    rules
        .into_iter()
        .find(|item| item.id == filter_id)
        .map(Json)
        .ok_or_else(ApiError::internal)
}

pub(crate) async fn delete_filter(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(filter_id): Path<i64>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let current = load_filter(&state.db, &mailbox.account_id, filter_id)
        .await?
        .ok_or_else(filter_not_found)?;
    let jmap = user_jmap(&state, &mailbox)?;
    let vacation = load_vacation(&state.db, &mailbox.account_id).await?;
    let sender_lists = load_sender_lists(&state.db, &mailbox.account_id).await?;
    let mut transaction = state.db.begin().await?;
    let result = sqlx::query("DELETE FROM mailbox_filters WHERE id = ? AND account_id = ?")
        .bind(filter_id)
        .bind(&mailbox.account_id)
        .execute(&mut *transaction)
        .await?;
    if result.rows_affected() != 1 {
        return Err(filter_not_found());
    }
    let rules = load_filters_tx(&mut transaction, &mailbox.account_id).await?;
    sync_sieve_script_with_lists(&jmap, &mailbox.account_id, &rules, &vacation, &sender_lists)
        .await?;
    transaction.commit().await?;
    audit_mail_rule(
        &state,
        "mail.filter_deleted",
        &mailbox.account_id,
        Some(&json!({ "filter_id": filter_id, "name": current.name }).to_string()),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn list_sender_lists(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<SenderListResponse>, ApiError> {
    let items = load_sender_list_entries(&state.db, &mailbox.account_id).await?;
    Ok(Json(SenderListResponse { items }))
}

pub(crate) async fn create_sender_list_entry(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<CreateSenderListEntryRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<SenderListEntry>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let list = match payload.list.trim().to_lowercase().as_str() {
        "allow" => "allow",
        "deny" => "deny",
        _ => {
            return Err(ApiError::bad_request(
                "Sender list must be either allow or deny.",
            ));
        }
    };
    let entry = normalize_sender_entry(&payload.entry)?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mailbox_sender_lists WHERE account_id = ? AND list = ?",
    )
    .bind(&mailbox.account_id)
    .bind(list)
    .fetch_one(&state.db)
    .await?;
    if count >= MAX_SENDER_LIST_ENTRIES {
        return Err(ApiError::conflict(
            "sender_list_limit_reached",
            format!("A sender list can have at most {MAX_SENDER_LIST_ENTRIES} entries."),
        ));
    }
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM mailbox_sender_lists WHERE account_id = ? AND list = ? AND entry = ?",
    )
    .bind(&mailbox.account_id)
    .bind(list)
    .bind(&entry)
    .fetch_optional(&state.db)
    .await?;
    if existing.is_some() {
        return Err(ApiError::conflict(
            "sender_list_entry_exists",
            "That sender entry is already in the list.",
        ));
    }
    let jmap = user_jmap(&state, &mailbox)?;
    let vacation = load_vacation(&state.db, &mailbox.account_id).await?;
    let mut transaction = state.db.begin().await?;
    let result =
        sqlx::query("INSERT INTO mailbox_sender_lists (account_id, list, entry) VALUES (?, ?, ?)")
            .bind(&mailbox.account_id)
            .bind(list)
            .bind(&entry)
            .execute(&mut *transaction)
            .await?;
    let entry_id = result.last_insert_rowid();
    let rules = load_filters_tx(&mut transaction, &mailbox.account_id).await?;
    let sender_lists = load_sender_lists_tx(&mut transaction, &mailbox.account_id).await?;
    sync_sieve_script_with_lists(&jmap, &mailbox.account_id, &rules, &vacation, &sender_lists)
        .await?;
    transaction.commit().await?;
    audit_mail_rule(
        &state,
        "mail.sender_list_added",
        &mailbox.account_id,
        Some(&json!({ "id": entry_id, "list": list, "entry": entry }).to_string()),
    )
    .await?;
    let item = load_sender_list_entry(&state.db, &mailbox.account_id, entry_id)
        .await?
        .ok_or_else(ApiError::internal)?;
    Ok((StatusCode::CREATED, Json(item)))
}

pub(crate) async fn delete_sender_list_entry(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(entry_id): Path<i64>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let current = load_sender_list_entry(&state.db, &mailbox.account_id, entry_id)
        .await?
        .ok_or_else(sender_list_entry_not_found)?;
    let jmap = user_jmap(&state, &mailbox)?;
    let vacation = load_vacation(&state.db, &mailbox.account_id).await?;
    let mut transaction = state.db.begin().await?;
    let result = sqlx::query("DELETE FROM mailbox_sender_lists WHERE id = ? AND account_id = ?")
        .bind(entry_id)
        .bind(&mailbox.account_id)
        .execute(&mut *transaction)
        .await?;
    if result.rows_affected() != 1 {
        return Err(sender_list_entry_not_found());
    }
    let rules = load_filters_tx(&mut transaction, &mailbox.account_id).await?;
    let sender_lists = load_sender_lists_tx(&mut transaction, &mailbox.account_id).await?;
    sync_sieve_script_with_lists(&jmap, &mailbox.account_id, &rules, &vacation, &sender_lists)
        .await?;
    transaction.commit().await?;
    audit_mail_rule(
        &state,
        "mail.sender_list_removed",
        &mailbox.account_id,
        Some(&json!({ "id": entry_id, "list": current.list, "entry": current.entry }).to_string()),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn get_vacation(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<VacationSettings>, ApiError> {
    Ok(Json(load_vacation(&state.db, &mailbox.account_id).await?))
}

pub(crate) async fn update_vacation(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<UpdateVacationRequest>, JsonRejection>,
) -> Result<Json<VacationSettings>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let subject = payload
        .subject
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(subject) = &subject {
        if subject.chars().count() > MAX_VACATION_SUBJECT_LENGTH {
            return Err(ApiError::bad_request(format!(
                "Vacation subject must be at most {MAX_VACATION_SUBJECT_LENGTH} characters."
            )));
        }
        if subject.chars().any(|character| character.is_control()) {
            return Err(ApiError::bad_request(
                "Vacation subject cannot contain line breaks or control characters.",
            ));
        }
    }
    let text_body = payload
        .text_body
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(body) = &text_body {
        if body.chars().count() > MAX_VACATION_BODY_LENGTH {
            return Err(ApiError::bad_request(format!(
                "Vacation message must be at most {MAX_VACATION_BODY_LENGTH} characters."
            )));
        }
        if body.chars().any(|character| {
            character.is_control() && character != '\n' && character != '\r' && character != '\t'
        }) {
            return Err(ApiError::bad_request(
                "Vacation message contains unsupported control characters.",
            ));
        }
    }
    if payload.enabled && text_body.is_none() {
        return Err(ApiError::bad_request(
            "Write an auto-reply message before enabling vacation replies.",
        ));
    }
    let vacation = VacationSettings {
        enabled: payload.enabled,
        subject,
        text_body,
    };
    let jmap = user_jmap(&state, &mailbox)?;
    let rules = load_filters(&state.db, &mailbox.account_id).await?;
    let sender_lists = load_sender_lists(&state.db, &mailbox.account_id).await?;
    let mut transaction = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO mailbox_vacation (account_id, enabled, subject, text_body)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(account_id) DO UPDATE SET
             enabled = excluded.enabled,
             subject = excluded.subject,
             text_body = excluded.text_body,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
    )
    .bind(&mailbox.account_id)
    .bind(i64::from(vacation.enabled))
    .bind(&vacation.subject)
    .bind(&vacation.text_body)
    .execute(&mut *transaction)
    .await?;
    sync_sieve_script_with_lists(&jmap, &mailbox.account_id, &rules, &vacation, &sender_lists)
        .await?;
    transaction.commit().await?;
    audit_mail_rule(
        &state,
        "mail.vacation_updated",
        &mailbox.account_id,
        Some(&json!({ "enabled": vacation.enabled }).to_string()),
    )
    .await?;
    Ok(Json(vacation))
}

async fn load_filters(db: &SqlitePool, account_id: &str) -> Result<Vec<FilterItem>, ApiError> {
    let rows = sqlx::query(
        "SELECT f.id, f.name, f.enabled, f.from_contains, f.to_contains,
                f.subject_contains, f.body_contains, f.action, f.target_mailbox,
                f.target_label_id, l.keyword AS target_label_keyword
         FROM mailbox_filters f
         LEFT JOIN mailbox_labels l
           ON l.id = f.target_label_id AND l.account_id = f.account_id
         WHERE f.account_id = ? ORDER BY f.id ASC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    let items = rows
        .iter()
        .map(filter_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(items)
}

async fn load_filter(
    db: &SqlitePool,
    account_id: &str,
    filter_id: i64,
) -> Result<Option<FilterItem>, ApiError> {
    let row = sqlx::query(
        "SELECT f.id, f.name, f.enabled, f.from_contains, f.to_contains,
                f.subject_contains, f.body_contains, f.action, f.target_mailbox,
                f.target_label_id, l.keyword AS target_label_keyword
         FROM mailbox_filters f
         LEFT JOIN mailbox_labels l
           ON l.id = f.target_label_id AND l.account_id = f.account_id
         WHERE f.id = ? AND f.account_id = ?",
    )
    .bind(filter_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok(row.as_ref().map(filter_from_row).transpose()?)
}

async fn load_filters_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: &str,
) -> Result<Vec<FilterItem>, ApiError> {
    let rows = sqlx::query(
        "SELECT f.id, f.name, f.enabled, f.from_contains, f.to_contains,
                f.subject_contains, f.body_contains, f.action, f.target_mailbox,
                f.target_label_id, l.keyword AS target_label_keyword
         FROM mailbox_filters f
         LEFT JOIN mailbox_labels l
           ON l.id = f.target_label_id AND l.account_id = f.account_id
         WHERE f.account_id = ? ORDER BY f.id ASC",
    )
    .bind(account_id)
    .fetch_all(&mut **transaction)
    .await?;
    let items = rows
        .iter()
        .map(filter_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(items)
}

fn filter_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<FilterItem, sqlx::Error> {
    Ok(FilterItem {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        enabled: row.try_get::<i64, _>("enabled")? != 0,
        from_contains: row.try_get("from_contains")?,
        to_contains: row.try_get("to_contains")?,
        subject_contains: row.try_get("subject_contains")?,
        body_contains: row.try_get("body_contains")?,
        action: row.try_get("action")?,
        target_mailbox: row.try_get("target_mailbox")?,
        target_label_id: row.try_get("target_label_id")?,
        target_label_keyword: row.try_get("target_label_keyword")?,
    })
}

async fn fetch_folder_names(jmap: &UserJmap, account_id: &str) -> Result<Vec<String>, ApiError> {
    let result = jmap
        .call(
            "Mailbox/get",
            json!({ "accountId": account_id, "ids": Value::Null }),
        )
        .await
        .map_err(map_rule_jmap_error)?;
    Ok(result
        .get("list")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|folder| {
                    folder
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default())
}

async fn load_vacation(db: &SqlitePool, account_id: &str) -> Result<VacationSettings, ApiError> {
    let row = sqlx::query(
        "SELECT enabled, subject, text_body FROM mailbox_vacation WHERE account_id = ?",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok(match row {
        Some(row) => VacationSettings {
            enabled: row.try_get::<i64, _>("enabled")? != 0,
            subject: row.try_get("subject")?,
            text_body: row.try_get("text_body")?,
        },
        None => VacationSettings {
            enabled: false,
            subject: None,
            text_body: None,
        },
    })
}

async fn load_sender_list_entries(
    db: &SqlitePool,
    account_id: &str,
) -> Result<Vec<SenderListEntry>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, list, entry, created_at
         FROM mailbox_sender_lists
         WHERE account_id = ?
         ORDER BY list ASC, id ASC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    rows.iter().map(sender_list_from_row).collect()
}

async fn load_sender_list_entry(
    db: &SqlitePool,
    account_id: &str,
    entry_id: i64,
) -> Result<Option<SenderListEntry>, ApiError> {
    let row = sqlx::query(
        "SELECT id, list, entry, created_at
         FROM mailbox_sender_lists
         WHERE id = ? AND account_id = ?",
    )
    .bind(entry_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    row.as_ref().map(sender_list_from_row).transpose()
}

fn sender_list_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<SenderListEntry, ApiError> {
    Ok(SenderListEntry {
        id: row.try_get("id")?,
        list: row.try_get("list")?,
        entry: row.try_get("entry")?,
        created_at: row.try_get("created_at")?,
    })
}

async fn load_sender_lists(db: &SqlitePool, account_id: &str) -> Result<SenderLists, ApiError> {
    let rows = sqlx::query(
        "SELECT list, entry FROM mailbox_sender_lists
         WHERE account_id = ? ORDER BY list ASC, id ASC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    sender_lists_from_rows(&rows)
}

async fn load_sender_lists_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: &str,
) -> Result<SenderLists, ApiError> {
    let rows = sqlx::query(
        "SELECT list, entry FROM mailbox_sender_lists
         WHERE account_id = ? ORDER BY list ASC, id ASC",
    )
    .bind(account_id)
    .fetch_all(&mut **transaction)
    .await?;
    sender_lists_from_rows(&rows)
}

fn sender_lists_from_rows(rows: &[sqlx::sqlite::SqliteRow]) -> Result<SenderLists, ApiError> {
    let mut lists = SenderLists::default();
    for row in rows {
        let list: String = row.try_get("list")?;
        let entry: String = row.try_get("entry")?;
        if list == "allow" {
            lists.allow.push(entry);
        } else if list == "deny" {
            lists.deny.push(entry);
        }
    }
    Ok(lists)
}

fn normalize_sender_entry(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("Enter an email address or domain."));
    }
    if trimmed.chars().count() > MAX_SENDER_ENTRY_LENGTH || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Sender entry is too long or contains invalid characters.",
        ));
    }
    if trimmed.contains('@') {
        normalize_email_address(trimmed).map_err(|message| {
            ApiError::bad_request(format!("Enter a valid sender email address: {message}"))
        })
    } else {
        normalize_domain_name(trimmed).map_err(|message| {
            ApiError::bad_request(format!("Enter a valid sender domain: {message}"))
        })
    }
}

async fn sync_sieve_script_with_lists(
    jmap: &UserJmap,
    account_id: &str,
    rules: &[FilterItem],
    vacation: &VacationSettings,
    sender_lists: &SenderLists,
) -> Result<(), ApiError> {
    let junk_folder = if sender_lists.deny.is_empty() {
        String::new()
    } else {
        fetch_junk_folder_name(jmap, account_id).await?
    };
    sync_sieve_script(
        jmap,
        account_id,
        rules,
        vacation,
        sender_lists,
        &junk_folder,
    )
    .await
}

async fn fetch_junk_folder_name(jmap: &UserJmap, account_id: &str) -> Result<String, ApiError> {
    let result = jmap
        .call(
            "Mailbox/get",
            json!({ "accountId": account_id, "ids": Value::Null }),
        )
        .await
        .map_err(map_rule_jmap_error)?;
    let folders = result
        .get("list")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(folders
        .iter()
        .find(|folder| folder.get("role").and_then(Value::as_str) == Some("junk"))
        .and_then(|folder| folder.get("name").and_then(Value::as_str))
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("Junk")
        .to_owned())
}

async fn sync_sieve_script(
    jmap: &UserJmap,
    account_id: &str,
    rules: &[FilterItem],
    vacation: &VacationSettings,
    sender_lists: &SenderLists,
    junk_folder: &str,
) -> Result<(), ApiError> {
    let script = build_sieve_script(rules, vacation, sender_lists, junk_folder);
    let blob_id = jmap
        .upload_blob(account_id, script.into_bytes(), "application/sieve")
        .await
        .map_err(map_rule_jmap_error)?;
    let existing = jmap
        .call(
            "SieveScript/get",
            json!({ "accountId": account_id, "ids": Value::Null }),
        )
        .await
        .map_err(map_rule_jmap_error)?;
    let existing_id = existing
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter().find_map(|item| {
                (item.get("name").and_then(Value::as_str) == Some(SIEVE_SCRIPT_NAME))
                    .then(|| item.get("id").and_then(Value::as_str).map(str::to_owned))
                    .flatten()
            })
        });
    let arguments = match existing_id {
        Some(id) => json!({
            "accountId": account_id,
            "update": { id.clone(): { "blobId": blob_id } },
            "onSuccessActivateScript": id
        }),
        None => json!({
            "accountId": account_id,
            "create": {
                "s1": {
                    "name": SIEVE_SCRIPT_NAME,
                    "blobId": blob_id
                }
            },
            "onSuccessActivateScript": "#s1"
        }),
    };
    let result = jmap
        .call("SieveScript/set", arguments)
        .await
        .map_err(map_rule_jmap_error)?;
    if let Some(error) = result
        .get("notCreated")
        .and_then(|value| value.get("s1"))
        .or_else(|| {
            result
                .get("notUpdated")
                .and_then(|value| value.as_object())
                .and_then(|updated| updated.values().next())
        })
    {
        return Err(rule_jmap_rejected(error));
    }
    Ok(())
}

fn build_sieve_script(
    rules: &[FilterItem],
    vacation: &VacationSettings,
    sender_lists: &SenderLists,
    junk_folder: &str,
) -> String {
    let vacation_active = vacation.enabled
        && vacation
            .text_body
            .as_deref()
            .is_some_and(|body| !body.trim().is_empty());
    let mut script = String::from("# Managed by Dmail. Changes made here may be overwritten.\n");
    if vacation_active {
        script.push_str("require [\"fileinto\", \"imap4flags\", \"body\", \"vacation\"];\n\n");
        script.push_str("# Vacation auto-reply\nif allof (\n    not header :contains \"Precedence\" [\"bulk\", \"list\", \"junk\"],\n    not header :contains \"Auto-Submitted\" [\"auto-replied\", \"auto-generated\"]\n) {\n");
        let subject = vacation
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|subject| !subject.is_empty())
            .map(|subject| format!(" :subject \"{}\"", sieve_escape(subject)))
            .unwrap_or_default();
        script.push_str(&format!(
            "    vacation :days 7{subject} \"{}\";\n",
            sieve_escape(vacation.text_body.as_deref().unwrap_or_default())
        ));
        script.push_str("}\n\n");
    } else {
        script.push_str("require [\"fileinto\", \"imap4flags\", \"body\"];\n\n");
    }
    if !sender_lists.deny.is_empty() {
        script.push_str("# Sender denylist\nif ");
        script.push_str(&sender_list_condition(&sender_lists.deny));
        script.push_str(" {\n    addflag \"$junk\";\n");
        script.push_str(&format!(
            "    fileinto \"{}\";\n    stop;\n}}\n\n",
            sieve_escape(junk_folder)
        ));
    }
    if !sender_lists.allow.is_empty() {
        script.push_str("# Sender allowlist\nif ");
        script.push_str(&sender_list_condition(&sender_lists.allow));
        script.push_str(" {\n    addflag \"$notjunk\";\n    keep;\n    stop;\n}\n\n");
    }
    let enabled: Vec<&FilterItem> = rules.iter().filter(|rule| rule.enabled).collect();
    if enabled.is_empty() {
        script.push_str("keep;\n");
        return script;
    }
    for (index, rule) in enabled.iter().enumerate() {
        script.push_str(&format!(
            "# Filter {}: {}\n",
            index + 1,
            rule.name.replace(['\r', '\n'], " ")
        ));
        let mut tests = Vec::new();
        if let Some(value) = &rule.from_contains {
            tests.push(format!(
                "header :contains \"From\" \"{}\"",
                sieve_escape(value)
            ));
        }
        if let Some(value) = &rule.to_contains {
            tests.push(format!(
                "header :contains \"To\" \"{}\"",
                sieve_escape(value)
            ));
        }
        if let Some(value) = &rule.subject_contains {
            tests.push(format!(
                "header :contains \"Subject\" \"{}\"",
                sieve_escape(value)
            ));
        }
        if let Some(value) = &rule.body_contains {
            tests.push(format!("body :contains \"{}\"", sieve_escape(value)));
        }
        let condition = if tests.len() == 1 {
            tests[0].clone()
        } else {
            format!("allof ({})", tests.join(", "))
        };
        script.push_str(&format!("if {condition} {{\n"));
        let mut applied = true;
        match rule.action.as_str() {
            "move" => {
                let target = rule.target_mailbox.as_deref().unwrap_or("INBOX");
                script.push_str(&format!("    fileinto \"{}\";\n", sieve_escape(target)));
            }
            "mark_read" => script.push_str("    addflag \"\\\\Seen\";\n"),
            "star" => script.push_str("    addflag \"\\\\Flagged\";\n"),
            "delete" => script.push_str("    discard;\n"),
            "label" => {
                if let Some(keyword) = rule.target_label_keyword.as_deref() {
                    script.push_str(&format!("    addflag \"{}\";\n", sieve_escape(keyword)));
                } else {
                    applied = false;
                }
            }
            _ => {
                applied = false;
            }
        }
        if applied {
            script.push_str("    stop;\n");
        }
        script.push_str("}\n\n");
    }
    script
}

fn sender_list_condition(entries: &[String]) -> String {
    let tests: Vec<String> = entries
        .iter()
        .map(|entry| {
            if entry.contains('@') {
                format!("address :is \"From\" \"{}\"", sieve_escape(entry))
            } else {
                format!("address :domain :is \"From\" \"{}\"", sieve_escape(entry))
            }
        })
        .collect();
    if tests.len() == 1 {
        tests[0].clone()
    } else {
        format!("anyof ({})", tests.join(", "))
    }
}

fn sieve_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn normalize_action(raw: &str) -> Result<Option<String>, ApiError> {
    match raw.trim() {
        "move" | "mark_read" | "star" | "delete" | "label" => Ok(Some(raw.trim().to_owned())),
        _ => Err(ApiError::bad_request(
            "Filter action must be move, mark_read, star, delete, or label.",
        )),
    }
}

async fn resolve_label_target(
    db: &SqlitePool,
    account_id: &str,
    action: &str,
    raw_label_id: Option<i64>,
) -> Result<Option<i64>, ApiError> {
    if action != "label" {
        return Ok(None);
    }
    let label_id = raw_label_id
        .ok_or_else(|| ApiError::bad_request("Choose a label for the label action."))?;
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT id FROM mailbox_labels WHERE id = ? AND account_id = ?")
            .bind(label_id)
            .bind(account_id)
            .fetch_optional(db)
            .await?;
    if exists.is_none() {
        return Err(ApiError::bad_request("Label not found in this mailbox."));
    }
    Ok(Some(label_id))
}

fn normalize_target(
    action: &str,
    raw: Option<&str>,
    folder_names: &[String],
) -> Result<Option<String>, ApiError> {
    if action != "move" {
        return Ok(None);
    }
    let target = raw.unwrap_or_default().trim();
    if target.is_empty() {
        return Err(ApiError::bad_request(
            "Choose a destination folder for the move action.",
        ));
    }
    if target.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "Destination folder name contains control characters.",
        ));
    }
    if !folder_names.iter().any(|name| name == target) {
        return Err(ApiError::bad_request(
            "Destination folder not found in this mailbox.",
        ));
    }
    Ok(Some(target.to_owned()))
}

fn normalize_condition(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > MAX_CONDITION_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Filter condition must be at most {MAX_CONDITION_LENGTH} characters."
        )));
    }
    if value.chars().any(|character| character.is_control()) {
        return Err(ApiError::bad_request(
            "Filter condition cannot contain line breaks or control characters.",
        ));
    }
    Ok(Some(value.to_owned()))
}

fn normalize_filter_name(raw: Option<&str>, fallback_index: i64) -> Result<String, ApiError> {
    let value = raw.unwrap_or_default().trim();
    if value.is_empty() {
        return Ok(format!("Filter {fallback_index}"));
    }
    if value.chars().count() > MAX_FILTER_NAME_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Filter name must be at most {MAX_FILTER_NAME_LENGTH} characters."
        )));
    }
    if value.chars().any(|character| character.is_control()) {
        return Err(ApiError::bad_request(
            "Filter name cannot contain line breaks or control characters.",
        ));
    }
    Ok(value.to_owned())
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

fn map_rule_jmap_error(error: StalwartError) -> ApiError {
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

fn sender_list_entry_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "sender_list_entry_not_found",
        "Sender list entry not found.",
    )
}

fn filter_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "filter_not_found",
        "Filter not found.",
    )
}

fn rule_jmap_rejected(error: &Value) -> ApiError {
    let description = error
        .get("description")
        .and_then(Value::as_str)
        .map(|value| value.chars().take(300).collect::<String>());
    let message = match description {
        Some(description) if !description.is_empty() => {
            format!("Stalwart rejected the mail rule request: {description}")
        }
        _ => "Stalwart rejected the mail rule request.".to_owned(),
    };
    ApiError::conflict("mail_rule_rejected", message)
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

async fn audit_mail_rule(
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

    fn rule(overrides: impl FnOnce(&mut FilterItem)) -> FilterItem {
        let mut rule = FilterItem {
            id: 1,
            name: "Boss".to_owned(),
            enabled: true,
            from_contains: Some("boss@example.com".to_owned()),
            to_contains: None,
            subject_contains: Some("Urgent".to_owned()),
            body_contains: None,
            action: "move".to_owned(),
            target_mailbox: Some("Junk Mail".to_owned()),
            target_label_id: None,
            target_label_keyword: None,
        };
        overrides(&mut rule);
        rule
    }

    #[test]
    fn builds_sieve_script_with_conditions_actions_and_escaping() {
        let no_vacation = VacationSettings {
            enabled: false,
            subject: None,
            text_body: None,
        };
        let script = build_sieve_script(
            &[
                rule(|item| {
                    item.from_contains = Some("boss\"quoted\\@example.com".to_owned());
                    item.subject_contains = None;
                }),
                rule(|item| {
                    item.id = 2;
                    item.name = "Mark".to_owned();
                    item.from_contains = None;
                    item.body_contains = Some("keyword".to_owned());
                    item.action = "mark_read".to_owned();
                    item.target_mailbox = None;
                }),
                rule(|item| {
                    item.id = 3;
                    item.enabled = false;
                    item.action = "delete".to_owned();
                }),
                rule(|item| {
                    item.id = 4;
                    item.name = "Label".to_owned();
                    item.from_contains = None;
                    item.subject_contains = Some("Invoice".to_owned());
                    item.action = "label".to_owned();
                    item.target_mailbox = None;
                    item.target_label_id = Some(7);
                    item.target_label_keyword = Some("dmail-label-0123456789abcdef".to_owned());
                }),
            ],
            &no_vacation,
            &SenderLists::default(),
            "Junk Mail",
        );
        assert!(script.contains("require [\"fileinto\", \"imap4flags\", \"body\"];"));
        assert!(script.contains("header :contains \"From\" \"boss\\\"quoted\\\\@example.com\""));
        assert!(script.contains("fileinto \"Junk Mail\";"));
        assert!(script.contains("body :contains \"keyword\""));
        assert!(script.contains("addflag \"\\\\Seen\";"));
        assert!(script.contains("addflag \"dmail-label-0123456789abcdef\";"));
        assert!(!script.contains("discard;"));
        assert!(script.contains("stop;"));

        let empty = build_sieve_script(
            &[rule(|item| item.enabled = false)],
            &no_vacation,
            &SenderLists::default(),
            "Junk Mail",
        );
        assert!(empty.contains("keep;"));
        assert!(!empty.contains("if "));

        let vacation = VacationSettings {
            enabled: true,
            subject: Some("Away \"now\"".to_owned()),
            text_body: Some("I will reply soon.".to_owned()),
        };
        let with_vacation =
            build_sieve_script(&[], &vacation, &SenderLists::default(), "Junk Mail");
        assert!(with_vacation.contains("\"vacation\""));
        assert!(
            with_vacation
                .contains("vacation :days 7 :subject \"Away \\\"now\\\"\" \"I will reply soon.\";")
        );
        assert!(with_vacation.contains("not header :contains \"Precedence\""));
        assert!(with_vacation.contains("keep;"));
    }

    #[test]
    fn builds_sender_allow_deny_lists_and_validates_entries() {
        let no_vacation = VacationSettings {
            enabled: false,
            subject: None,
            text_body: None,
        };
        let lists = SenderLists {
            allow: vec!["boss@example.com".to_owned(), "partner.example".to_owned()],
            deny: vec!["spam.example".to_owned()],
        };
        let script = build_sieve_script(&[], &no_vacation, &lists, "Junk Mail");
        assert!(script.contains("# Sender denylist"));
        assert!(script.contains("address :domain :is \"From\" \"spam.example\""));
        assert!(script.contains("addflag \"$junk\";"));
        assert!(script.contains("fileinto \"Junk Mail\";"));
        assert!(script.contains("# Sender allowlist"));
        assert!(script.contains("address :is \"From\" \"boss@example.com\""));
        assert!(script.contains("address :domain :is \"From\" \"partner.example\""));
        assert!(script.contains("addflag \"$notjunk\";"));
        assert!(script.contains("keep;"));
        // The denylist block is emitted before the allowlist block.
        assert!(script.find("# Sender denylist") < script.find("# Sender allowlist"));

        assert_eq!(
            normalize_sender_entry(" Boss@Example.COM ").unwrap(),
            "boss@example.com"
        );
        assert_eq!(
            normalize_sender_entry("Example.COM").unwrap(),
            "example.com"
        );
        assert!(normalize_sender_entry("").is_err());
        assert!(normalize_sender_entry("bad domain").is_err());
        assert!(normalize_sender_entry("not-an-email@").is_err());
        assert!(normalize_sender_entry(&"a".repeat(260)).is_err());
    }

    #[test]
    fn validates_actions_targets_conditions_and_names() {
        assert_eq!(normalize_action("move").unwrap().as_deref(), Some("move"));
        assert_eq!(normalize_action("label").unwrap().as_deref(), Some("label"));
        assert!(normalize_action("forward").is_err());
        assert!(normalize_target("move", None, &["Inbox".to_owned()]).is_err());
        assert!(normalize_target("move", Some("Missing"), &["Inbox".to_owned()]).is_err());
        assert_eq!(
            normalize_target("move", Some(" Inbox "), &["Inbox".to_owned()]).unwrap(),
            Some("Inbox".to_owned())
        );
        assert_eq!(
            normalize_target("delete", Some("Inbox"), &[]).unwrap(),
            None
        );
        assert_eq!(normalize_condition(Some("  ")).unwrap(), None);
        assert!(normalize_condition(Some(&"x".repeat(201))).is_err());
        assert!(normalize_condition(Some("bad\nvalue")).is_err());
        assert_eq!(normalize_filter_name(None, 3).unwrap(), "Filter 3");
        assert!(normalize_filter_name(Some(&"x".repeat(81)), 1).is_err());
    }
}
