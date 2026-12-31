//! Webmail BFF endpoints backed by Stalwart JMAP using the mailbox's session app password.

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::Row;
use subtle::ConstantTimeEq;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    AppState,
    admin::map_stalwart_error,
    antiabuse::AntiAbuseLimits,
    crypto::random_bytes,
    doctor::format_rfc3339,
    error::ApiError,
    mail::VerifiedMailbox,
    mail_labels::{LABEL_KEYWORD_PREFIX, find_label_keyword, label_not_found},
    stalwart::{StalwartError, UserJmap, normalize_email_address},
};

const DEFAULT_PAGE_SIZE: usize = 25;
const MAX_PAGE_SIZE: usize = 100;
const MAX_SEARCH_LENGTH: usize = 200;
const MAX_SUBJECT_LENGTH: usize = 500;
const MAX_BODY_LENGTH: usize = 250_000;
const MAX_HTML_BODY_LENGTH: usize = 500_000;
const MAX_BULK_MESSAGES: usize = 100;
const MAX_THREAD_MESSAGES: usize = 100;
const MAX_RECIPIENTS_HARD: usize = 1000;
const MAX_EMAIL_ADDRESS_LENGTH: usize = 254;
const DEFAULT_RECIPIENT_SUGGESTIONS: usize = 10;
const MAX_RECIPIENT_SUGGESTIONS: usize = 20;
const MAX_RECIPIENT_QUERY_LENGTH: usize = 100;

#[derive(Debug, Deserialize)]
pub(crate) struct AttachmentUpload {
    name: String,
    content_type: Option<String>,
    #[serde(default)]
    data_base64: Option<String>,
    blob_id: Option<String>,
}

struct PreparedAttachment {
    name: String,
    content_type: String,
    bytes: Vec<u8>,
}

struct PreparedMessage {
    subject: String,
    to: Vec<Value>,
    cc: Vec<Value>,
    bcc: Vec<Value>,
    text_body: String,
    html_body: Option<String>,
    attachments: Vec<PreparedAttachment>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MessageQuery {
    mailbox_id: Option<String>,
    label_id: Option<i64>,
    search: Option<String>,
    quick_filter: Option<String>,
    group_threads: Option<bool>,
    limit: Option<usize>,
    position: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateMessageRequest {
    read: Option<bool>,
    flagged: Option<bool>,
    mailbox_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct BulkMessageRequest {
    ids: Vec<String>,
    action: String,
    mailbox_id: Option<String>,
    label_id: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct BulkMessageResponse {
    updated: usize,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SendMessageRequest {
    #[serde(default)]
    to: String,
    #[serde(default)]
    cc: String,
    #[serde(default)]
    bcc: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text_body: String,
    #[serde(default)]
    html_body: Option<String>,
    #[serde(default)]
    draft_id: Option<String>,
    #[serde(default)]
    attachments: Vec<AttachmentUpload>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SaveDraftRequest {
    draft_id: Option<String>,
    #[serde(default)]
    to: String,
    #[serde(default)]
    cc: String,
    #[serde(default)]
    bcc: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text_body: String,
    #[serde(default)]
    html_body: Option<String>,
    #[serde(default)]
    attachments: Vec<AttachmentUpload>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SaveDraftResponse {
    id: String,
    saved_at: String,
    attachments: Vec<AttachmentItem>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RecipientSuggestionQuery {
    q: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecipientSuggestion {
    email: String,
    name: Option<String>,
    last_used_at: String,
    use_count: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecipientSuggestionListResponse {
    items: Vec<RecipientSuggestion>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AttachmentQuery {
    name: Option<String>,
    content_type: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SendMessageResponse {
    message: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct FolderItem {
    id: String,
    name: String,
    role: Option<String>,
    total_emails: u64,
    unread_emails: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct FolderListResponse {
    items: Vec<FolderItem>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct EmailAddress {
    email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AttachmentItem {
    blob_id: String,
    name: String,
    content_type: String,
    size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MessageSummary {
    id: String,
    thread_id: Option<String>,
    subject: String,
    from: Vec<EmailAddress>,
    to: Vec<EmailAddress>,
    preview: String,
    received_at: Option<String>,
    sent_at: Option<String>,
    size: u64,
    unread: bool,
    flagged: bool,
    is_draft: bool,
    has_attachment: bool,
    mailbox_ids: Vec<String>,
    label_keywords: Vec<String>,
    thread_count: u64,
    thread_unread: u64,
    thread_message_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct MessageListResponse {
    items: Vec<MessageSummary>,
    total: u64,
    position: usize,
    limit: usize,
}

#[derive(Debug, Serialize)]
pub(crate) struct MessageDetail {
    #[serde(flatten)]
    summary: MessageSummary,
    cc: Vec<EmailAddress>,
    bcc: Vec<EmailAddress>,
    reply_to: Vec<EmailAddress>,
    text_body: Option<String>,
    html_body: Option<String>,
    attachments: Vec<AttachmentItem>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ThreadResponse {
    id: String,
    items: Vec<MessageSummary>,
}

pub(crate) async fn list_folders(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Json<FolderListResponse>, ApiError> {
    let jmap = user_jmap(&state, &mailbox)?;
    let items = fetch_folders(&jmap, &mailbox.account_id).await?;
    Ok(Json(FolderListResponse { items }))
}

pub(crate) async fn list_messages(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    query: Result<Query<MessageQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<MessageListResponse>, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_PAGE_SIZE);
    let position = query.position.unwrap_or(0);
    let search = query
        .search
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(search) = &search
        && search.chars().count() > MAX_SEARCH_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Search must be at most {MAX_SEARCH_LENGTH} characters."
        )));
    }
    let quick_filter = query
        .quick_filter
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(filter) = &quick_filter
        && !matches!(
            filter.as_str(),
            "all" | "unread" | "flagged" | "attachments"
        )
    {
        return Err(ApiError::bad_request(
            "Quick filter must be all, unread, flagged, or attachments.",
        ));
    }

    let label_keyword = match query.label_id {
        Some(label_id) => Some(
            find_label_keyword(&state.db, &mailbox.account_id, label_id)
                .await?
                .ok_or_else(label_not_found)?,
        ),
        None => None,
    };
    let jmap = user_jmap(&state, &mailbox)?;
    let folders = fetch_folders(&jmap, &mailbox.account_id).await?;
    let requested_mailbox = query
        .mailbox_id
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let mailbox_id = match requested_mailbox {
        Some(id) => {
            if !folders.iter().any(|folder| folder.id == id) {
                return Err(ApiError::bad_request("Mailbox folder not found."));
            }
            Some(id)
        }
        None if label_keyword.is_some() => None,
        None => folders
            .iter()
            .find(|folder| folder.role.as_deref() == Some("inbox"))
            .map(|folder| folder.id.clone()),
    };

    let mut conditions = Vec::new();
    if let Some(mailbox_id) = &mailbox_id {
        conditions.push(json!({ "inMailbox": mailbox_id }));
    }
    if let Some(keyword) = &label_keyword {
        conditions.push(json!({ "hasKeyword": keyword }));
    }
    if let Some(search) = &search {
        conditions.push(json!({ "text": search }));
    }
    match quick_filter.as_deref() {
        Some("unread") => conditions.push(json!({ "notKeyword": "$seen" })),
        Some("flagged") => conditions.push(json!({ "hasKeyword": "$flagged" })),
        Some("attachments") => conditions.push(json!({ "hasAttachment": true })),
        _ => {}
    }
    let filter = match conditions.len() {
        0 => None,
        1 => conditions.pop(),
        _ => Some(json!({ "operator": "AND", "conditions": conditions })),
    };
    let group_threads = query.group_threads.unwrap_or(false);
    let mut arguments = Map::new();
    arguments.insert("accountId".to_owned(), json!(mailbox.account_id));
    arguments.insert(
        "sort".to_owned(),
        json!([{ "property": "receivedAt", "isAscending": false }]),
    );
    arguments.insert("limit".to_owned(), json!(limit));
    arguments.insert("position".to_owned(), json!(position));
    arguments.insert("calculateTotal".to_owned(), json!(true));
    if group_threads {
        arguments.insert("collapseThreads".to_owned(), json!(true));
    }
    if let Some(filter) = filter {
        arguments.insert("filter".to_owned(), filter);
    }
    let result = jmap
        .call("Email/query", Value::Object(arguments))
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
    let total = result
        .get("total")
        .and_then(Value::as_u64)
        .unwrap_or(ids.len() as u64);
    if ids.is_empty() {
        return Ok(Json(MessageListResponse {
            items: Vec::new(),
            total,
            position,
            limit,
        }));
    }

    let mut summaries = fetch_summaries(&jmap, &mailbox.account_id, &ids).await?;
    if group_threads {
        enrich_thread_summaries(&jmap, &mailbox.account_id, &mut summaries).await?;
    }
    let by_id: std::collections::HashMap<String, MessageSummary> = summaries
        .into_iter()
        .map(|item| (item.id.clone(), item))
        .collect();
    let items = ids
        .into_iter()
        .filter_map(|id| by_id.get(&id).cloned())
        .collect();
    Ok(Json(MessageListResponse {
        items,
        total,
        position,
        limit,
    }))
}

pub(crate) async fn get_message(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(message_id): Path<String>,
) -> Result<Json<MessageDetail>, ApiError> {
    if message_id.trim().is_empty() || message_id.len() > 255 {
        return Err(message_not_found());
    }
    let jmap = user_jmap(&state, &mailbox)?;
    let result = jmap
        .call(
            "Email/get",
            json!({
                "accountId": mailbox.account_id,
                "ids": [message_id],
                "properties": [
                    "id", "blobId", "threadId", "mailboxIds", "keywords", "size",
                    "receivedAt", "sentAt", "from", "to", "cc", "bcc", "replyTo",
                    "subject", "preview", "hasAttachment", "attachments",
                    "textBody", "htmlBody", "bodyValues"
                ],
                "fetchTextBodyValues": true,
                "fetchHTMLBodyValues": true,
                "maxBodyValueBytes": 1_048_576
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let value = result
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .cloned()
        .ok_or_else(message_not_found)?;
    let summary = parse_summary(&value);
    let body_values = value.get("bodyValues").and_then(Value::as_object);
    let text_body = body_part_value(&value, "textBody", "text/plain", body_values);
    let html_body = body_part_value(&value, "htmlBody", "text/html", body_values);
    let html_body = if summary.is_draft {
        html_body
            .map(|html| ammonia::clean(&html))
            .filter(|html| !html.trim().is_empty())
    } else {
        html_body
    };
    let attachments = parse_attachment_items(&value);
    Ok(Json(MessageDetail {
        summary,
        cc: parse_addresses(value.get("cc")),
        bcc: parse_addresses(value.get("bcc")),
        reply_to: parse_addresses(value.get("replyTo")),
        text_body,
        html_body,
        attachments,
    }))
}

pub(crate) async fn get_thread(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(thread_id): Path<String>,
) -> Result<Json<ThreadResponse>, ApiError> {
    if thread_id.trim().is_empty()
        || thread_id.len() > 255
        || thread_id.chars().any(char::is_control)
    {
        return Err(thread_not_found());
    }
    let thread_id = thread_id.trim().to_owned();
    let jmap = user_jmap(&state, &mailbox)?;
    let result = jmap
        .call(
            "Thread/get",
            json!({
                "accountId": mailbox.account_id,
                "ids": [thread_id]
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if result
        .get("notFound")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|id| id.as_str() == Some(thread_id.as_str()))
        })
    {
        return Err(thread_not_found());
    }
    let thread = result
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .ok_or_else(thread_not_found)?;
    let mut ids: Vec<String> = thread
        .get("emailIds")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(|value| value.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if ids.len() > MAX_THREAD_MESSAGES {
        ids = ids.split_off(ids.len() - MAX_THREAD_MESSAGES);
    }
    if ids.is_empty() {
        return Ok(Json(ThreadResponse {
            id: thread_id,
            items: Vec::new(),
        }));
    }
    let mut items = fetch_summaries(&jmap, &mailbox.account_id, &ids).await?;
    items.sort_by(|left, right| message_sort_key(left).cmp(message_sort_key(right)));
    Ok(Json(ThreadResponse {
        id: thread_id,
        items,
    }))
}

fn message_sort_key(summary: &MessageSummary) -> &str {
    summary
        .received_at
        .as_deref()
        .or(summary.sent_at.as_deref())
        .unwrap_or("")
}

pub(crate) async fn send_message(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<SendMessageRequest>, JsonRejection>,
) -> Result<Json<SendMessageResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let draft_id = optional_draft_id(payload.draft_id.as_deref())?;
    let limits = crate::antiabuse::load_limits(&state.db).await?;
    let mut prepared = prepare_message(
        &payload.subject,
        &payload.to,
        &payload.cc,
        &payload.bcc,
        &payload.text_body,
        payload.html_body.as_deref(),
        Vec::new(),
        true,
        true,
        limits,
    )?;
    let jmap = user_jmap(&state, &mailbox)?;
    prepared.attachments =
        prepare_attachments(&payload.attachments, &jmap, &mailbox.account_id, limits).await?;
    let PreparedMessage {
        subject,
        to,
        cc,
        bcc,
        text_body,
        html_body,
        attachments,
    } = prepared;

    let folders = fetch_folders(&jmap, &mailbox.account_id).await?;
    let drafts =
        folder_by_role(&folders, "drafts").ok_or_else(|| mail_configuration_error("Drafts"))?;
    let sent = folder_by_role(&folders, "sent").ok_or_else(|| mail_configuration_error("Sent"))?;
    let identity = fetch_identity(&jmap, &mailbox.account_id, &mailbox.email).await?;

    let (email_id, envelope) = if attachments.is_empty() && html_body.is_none() {
        let mut email = Map::new();
        email.insert("mailboxIds".to_owned(), json!({ drafts.id.clone(): true }));
        email.insert(
            "keywords".to_owned(),
            json!({ "$draft": true, "$seen": true }),
        );
        let mut from = Map::new();
        from.insert("email".to_owned(), json!(identity.email));
        if let Some(name) = identity.name.clone().filter(|name| !name.is_empty()) {
            from.insert("name".to_owned(), json!(name));
        }
        email.insert("from".to_owned(), json!([Value::Object(from)]));
        if !to.is_empty() {
            email.insert("to".to_owned(), Value::Array(to.clone()));
        }
        if !cc.is_empty() {
            email.insert("cc".to_owned(), Value::Array(cc.clone()));
        }
        if !bcc.is_empty() {
            email.insert("bcc".to_owned(), Value::Array(bcc.clone()));
        }
        email.insert("subject".to_owned(), json!(subject));
        email.insert(
            "textBody".to_owned(),
            json!([{ "partId": "1", "type": "text/plain" }]),
        );
        email.insert(
            "bodyValues".to_owned(),
            json!({ "1": { "value": text_body } }),
        );

        let created = jmap
            .call(
                "Email/set",
                json!({
                    "accountId": mailbox.account_id,
                    "create": { "m1": Value::Object(email) }
                }),
            )
            .await
            .map_err(map_user_jmap_error)?;
        if let Some(error) = created.get("notCreated").and_then(|value| value.get("m1")) {
            return Err(jmap_rejected_error(error));
        }
        let email_id = created
            .get("created")
            .and_then(|value| value.get("m1"))
            .and_then(|value| value.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "send_failed",
                    "Stalwart did not create the outgoing message.",
                )
            })?;
        (email_id, None)
    } else {
        let raw = build_mime_message(&MimeMessage {
            identity: &identity,
            to: &to,
            cc: &cc,
            bcc: &bcc,
            subject: &subject,
            text_body: &text_body,
            html_body: html_body.as_deref(),
            attachments: &attachments,
            include_bcc: false,
        })?;
        enforce_message_size(raw.len(), limits)?;
        let blob_id = jmap
            .upload_blob(&mailbox.account_id, raw.into_bytes(), "message/rfc822")
            .await
            .map_err(map_user_jmap_error)?;
        let imported = jmap
            .call(
                "Email/import",
                json!({
                    "accountId": mailbox.account_id,
                    "emails": {
                        "m1": {
                            "blobId": blob_id,
                            "mailboxIds": { drafts.id.clone(): true },
                            "keywords": { "$draft": true, "$seen": true }
                        }
                    }
                }),
            )
            .await
            .map_err(map_user_jmap_error)?;
        if let Some(error) = imported.get("notCreated").and_then(|value| value.get("m1")) {
            return Err(jmap_rejected_error(error));
        }
        let email_id = imported
            .get("created")
            .and_then(|value| value.get("m1"))
            .and_then(|value| value.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "send_failed",
                    "Stalwart did not import the outgoing message.",
                )
            })?;
        let rcpt_to = to
            .iter()
            .chain(cc.iter())
            .chain(bcc.iter())
            .filter_map(|value| value.get("email").and_then(Value::as_str))
            .map(|email| json!({ "email": email }))
            .collect::<Vec<_>>();
        let envelope = json!({
            "mailFrom": { "email": identity.email },
            "rcptTo": rcpt_to
        });
        (email_id, Some(envelope))
    };

    let submission = match envelope {
        Some(envelope) => json!({
            "emailId": email_id,
            "identityId": identity.id,
            "envelope": envelope
        }),
        None => json!({
            "emailId": email_id,
            "identityId": identity.id
        }),
    };
    let submitted = jmap
        .call(
            "EmailSubmission/set",
            json!({
                "accountId": mailbox.account_id,
                "create": { "s1": submission }
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(error) = submitted
        .get("notCreated")
        .and_then(|value| value.get("s1"))
    {
        let _ = jmap
            .call(
                "Email/set",
                json!({ "accountId": mailbox.account_id, "destroy": [email_id] }),
            )
            .await;
        return Err(jmap_rejected_error(error));
    }

    let moved = jmap
        .call(
            "Email/set",
            json!({
                "accountId": mailbox.account_id,
                "update": {
                    email_id: {
                        "mailboxIds": { sent.id.clone(): true },
                        "keywords/$draft": null
                    }
                }
            }),
        )
        .await;
    if let Err(error) = moved {
        tracing::warn!(%error, "message sent but could not move it to Sent");
    }
    if let Some(draft_id) = draft_id
        && let Err(error) = destroy_draft(&jmap, &mailbox.account_id, &draft_id).await
    {
        tracing::warn!(error = ?error, "message sent but the previous draft could not be removed");
    }
    if let Err(error) = record_recipient_history(
        &state.db,
        &mailbox.account_id,
        &mailbox.email,
        &to,
        &cc,
        &bcc,
    )
    .await
    {
        tracing::warn!(%error, "message sent but recipient history could not be updated");
    }

    Ok(Json(SendMessageResponse {
        message: "Message sent.".to_owned(),
    }))
}

pub(crate) async fn list_recipient_suggestions(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    query: Result<Query<RecipientSuggestionQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<RecipientSuggestionListResponse>, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_RECIPIENT_SUGGESTIONS)
        .clamp(1, MAX_RECIPIENT_SUGGESTIONS);
    let search = query
        .q
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(search) = &search
        && search.chars().count() > MAX_RECIPIENT_QUERY_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Recipient search must be at most {MAX_RECIPIENT_QUERY_LENGTH} characters."
        )));
    }
    let rows = if let Some(search) = search {
        let pattern = format!("%{}%", escape_like_pattern(&search.to_lowercase()));
        sqlx::query(
            "SELECT email, name, last_used_at, use_count
             FROM mailbox_recipient_history
             WHERE account_id = ?
               AND (lower(email) LIKE ? ESCAPE '\\'
                    OR lower(COALESCE(name, '')) LIKE ? ESCAPE '\\')
             ORDER BY last_used_at DESC, use_count DESC, email
             LIMIT ?",
        )
        .bind(&mailbox.account_id)
        .bind(&pattern)
        .bind(&pattern)
        .bind(limit as i64)
        .fetch_all(&state.db)
        .await?
    } else {
        sqlx::query(
            "SELECT email, name, last_used_at, use_count
             FROM mailbox_recipient_history
             WHERE account_id = ?
             ORDER BY last_used_at DESC, use_count DESC, email
             LIMIT ?",
        )
        .bind(&mailbox.account_id)
        .bind(limit as i64)
        .fetch_all(&state.db)
        .await?
    };
    let items = rows
        .into_iter()
        .map(|row| {
            Ok(RecipientSuggestion {
                email: row.try_get("email")?,
                name: row.try_get("name")?,
                last_used_at: row.try_get("last_used_at")?,
                use_count: row.try_get("use_count")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(Json(RecipientSuggestionListResponse { items }))
}

fn escape_like_pattern(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

async fn record_recipient_history(
    db: &sqlx::SqlitePool,
    account_id: &str,
    own_email: &str,
    to: &[Value],
    cc: &[Value],
    bcc: &[Value],
) -> Result<(), sqlx::Error> {
    let own_email = own_email.to_ascii_lowercase();
    let used_at = format_rfc3339(SystemTime::now());
    let mut seen = HashSet::new();
    for recipient in to.iter().chain(cc.iter()).chain(bcc.iter()) {
        let Some(email) = recipient.get("email").and_then(Value::as_str) else {
            continue;
        };
        let email = email.trim().to_ascii_lowercase();
        if email.is_empty()
            || email.len() > MAX_EMAIL_ADDRESS_LENGTH
            || email == own_email
            || !seen.insert(email.clone())
        {
            continue;
        }
        let name = recipient
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(200).collect::<String>());
        sqlx::query(
            "INSERT INTO mailbox_recipient_history (account_id, email, name, last_used_at, use_count)
             VALUES (?, ?, ?, ?, 1)
             ON CONFLICT(account_id, email) DO UPDATE SET
                 name = COALESCE(excluded.name, mailbox_recipient_history.name),
                 last_used_at = excluded.last_used_at,
                 use_count = mailbox_recipient_history.use_count + 1",
        )
        .bind(account_id)
        .bind(&email)
        .bind(&name)
        .bind(&used_at)
        .execute(db)
        .await?;
    }
    Ok(())
}

pub(crate) async fn save_draft(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<SaveDraftRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<SaveDraftResponse>), ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let draft_id = optional_draft_id(payload.draft_id.as_deref())?;
    let limits = crate::antiabuse::load_limits(&state.db).await?;
    let mut prepared = prepare_message(
        &payload.subject,
        &payload.to,
        &payload.cc,
        &payload.bcc,
        &payload.text_body,
        payload.html_body.as_deref(),
        Vec::new(),
        false,
        false,
        limits,
    )?;
    let has_content = !prepared.to.is_empty()
        || !prepared.cc.is_empty()
        || !prepared.bcc.is_empty()
        || !prepared.subject.is_empty()
        || !prepared.text_body.trim().is_empty()
        || prepared.html_body.is_some();
    let jmap = user_jmap(&state, &mailbox)?;
    prepared.attachments =
        prepare_attachments(&payload.attachments, &jmap, &mailbox.account_id, limits).await?;
    if !has_content && prepared.attachments.is_empty() {
        return Err(ApiError::bad_request(
            "Add a recipient, subject, message, or attachment before saving a draft.",
        ));
    }
    let PreparedMessage {
        subject,
        to,
        cc,
        bcc,
        text_body,
        html_body,
        attachments,
    } = prepared;

    let folders = fetch_folders(&jmap, &mailbox.account_id).await?;
    let drafts =
        folder_by_role(&folders, "drafts").ok_or_else(|| mail_configuration_error("Drafts"))?;
    let identity = fetch_identity(&jmap, &mailbox.account_id, &mailbox.email).await?;
    if let Some(existing_id) = &draft_id {
        ensure_draft_in_folder(&jmap, &mailbox.account_id, &drafts.id, existing_id).await?;
    }

    let raw = build_mime_message(&MimeMessage {
        identity: &identity,
        to: &to,
        cc: &cc,
        bcc: &bcc,
        subject: &subject,
        text_body: &text_body,
        html_body: html_body.as_deref(),
        attachments: &attachments,
        include_bcc: true,
    })?;
    enforce_message_size(raw.len(), limits)?;
    let blob_id = jmap
        .upload_blob(&mailbox.account_id, raw.into_bytes(), "message/rfc822")
        .await
        .map_err(map_user_jmap_error)?;
    let imported = jmap
        .call(
            "Email/import",
            json!({
                "accountId": mailbox.account_id,
                "emails": {
                    "d1": {
                        "blobId": blob_id,
                        "mailboxIds": { drafts.id.clone(): true },
                        "keywords": { "$draft": true, "$seen": true }
                    }
                }
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(error) = imported.get("notCreated").and_then(|value| value.get("d1")) {
        return Err(jmap_rejected_error(error));
    }
    let new_id = imported
        .get("created")
        .and_then(|value| value.get("d1"))
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "draft_save_failed",
                "Stalwart did not save the draft.",
            )
        })?;
    if let Some(old_id) = draft_id
        && let Err(error) = destroy_draft(&jmap, &mailbox.account_id, &old_id).await
    {
        tracing::warn!(error = ?error, "new draft saved but the previous revision could not be removed");
    }
    let saved_attachments = fetch_draft_attachments(&jmap, &mailbox.account_id, &new_id).await;
    Ok((
        StatusCode::CREATED,
        Json(SaveDraftResponse {
            id: new_id,
            saved_at: crate::doctor::format_rfc3339(SystemTime::now()),
            attachments: saved_attachments,
        }),
    ))
}

pub(crate) async fn delete_draft(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(draft_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    if draft_id.trim().is_empty() || draft_id.len() > 255 || draft_id.chars().any(char::is_control)
    {
        return Err(draft_not_found());
    }
    let jmap = user_jmap(&state, &mailbox)?;
    destroy_draft(&jmap, &mailbox.account_id, draft_id.trim()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn prepare_attachments(
    uploads: &[AttachmentUpload],
    jmap: &UserJmap,
    account_id: &str,
    limits: AntiAbuseLimits,
) -> Result<Vec<PreparedAttachment>, ApiError> {
    if uploads.len() > limits.max_attachments {
        return Err(ApiError::bad_request(format!(
            "A message can have at most {} attachments.",
            limits.max_attachments
        )));
    }
    let max_attachment_mb = limits.max_attachment_size_bytes / (1024 * 1024);
    let mut attachments = Vec::with_capacity(uploads.len());
    let mut total = 0usize;
    for upload in uploads {
        let name = sanitize_attachment_name(&upload.name);
        let content_type = sanitize_content_type(upload.content_type.as_deref());
        let inline_data = upload
            .data_base64
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let blob_id = upload
            .blob_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let bytes = match (inline_data, blob_id) {
            (Some(_), Some(_)) => {
                return Err(ApiError::bad_request(format!(
                    "Attachment `{name}` must provide either inline data or a blob reference, not both."
                )));
            }
            (None, None) => {
                return Err(ApiError::bad_request(format!(
                    "Attachment `{name}` has no data."
                )));
            }
            (Some(data), None) => STANDARD.decode(data.as_bytes()).map_err(|_| {
                ApiError::bad_request(format!("Attachment `{name}` is not valid base64 data."))
            })?,
            (None, Some(blob_id)) => {
                if blob_id.len() > 255 || blob_id.chars().any(char::is_control) {
                    return Err(ApiError::bad_request(format!(
                        "Attachment `{name}` has an invalid blob reference."
                    )));
                }
                match jmap
                    .download_blob(account_id, blob_id, &name, &content_type)
                    .await
                {
                    Ok((_returned_type, bytes)) => bytes,
                    Err(StalwartError::Http(404)) => {
                        return Err(ApiError::bad_request(format!(
                            "Attachment `{name}` is no longer available. Attach it again."
                        )));
                    }
                    Err(error) => return Err(map_user_jmap_error(error)),
                }
            }
        };
        if bytes.len() as u64 > limits.max_attachment_size_bytes {
            return Err(ApiError::bad_request(format!(
                "Attachment `{name}` is larger than {max_attachment_mb} MB."
            )));
        }
        total = total.saturating_add(bytes.len());
        if total as u64 > limits.max_attachment_size_bytes {
            return Err(ApiError::bad_request(format!(
                "Attachments total more than {max_attachment_mb} MB."
            )));
        }
        attachments.push(PreparedAttachment {
            name,
            content_type,
            bytes,
        });
    }
    Ok(attachments)
}

fn optional_draft_id(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 255 || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request("Invalid draft reference."));
    }
    Ok(Some(trimmed.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn prepare_message(
    subject_raw: &str,
    to_raw: &str,
    cc_raw: &str,
    bcc_raw: &str,
    text_body_raw: &str,
    html_body_raw: Option<&str>,
    attachments: Vec<PreparedAttachment>,
    require_recipients: bool,
    require_body: bool,
    limits: AntiAbuseLimits,
) -> Result<PreparedMessage, ApiError> {
    let subject: String = subject_raw
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_SUBJECT_LENGTH)
        .collect();
    let subject = subject.trim().to_owned();
    if subject_raw
        .chars()
        .filter(|character| !character.is_control())
        .count()
        > MAX_SUBJECT_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Subject must be at most {MAX_SUBJECT_LENGTH} characters."
        )));
    }
    if text_body_raw.chars().count() > MAX_BODY_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Message body must be at most {MAX_BODY_LENGTH} characters."
        )));
    }
    let html_body = sanitize_html_body(html_body_raw)?;
    let text_body = if text_body_raw.trim().is_empty() {
        html_body.as_deref().map(html_to_text).unwrap_or_default()
    } else {
        text_body_raw.to_owned()
    };
    if text_body.chars().count() > MAX_BODY_LENGTH {
        return Err(ApiError::bad_request(format!(
            "Message body must be at most {MAX_BODY_LENGTH} characters."
        )));
    }
    if require_body && text_body.trim().is_empty() && html_body.is_none() {
        return Err(ApiError::bad_request("Write a message body."));
    }
    let to = parse_recipient_field("To", to_raw)?;
    let cc = parse_recipient_field("Cc", cc_raw)?;
    let bcc = parse_recipient_field("Bcc", bcc_raw)?;
    let total = to.len() + cc.len() + bcc.len();
    if require_recipients && total == 0 {
        return Err(ApiError::bad_request("Add at least one recipient."));
    }
    if total > limits.max_recipients {
        return Err(ApiError::bad_request(format!(
            "A message can have at most {} recipients.",
            limits.max_recipients
        )));
    }
    Ok(PreparedMessage {
        subject,
        to,
        cc,
        bcc,
        text_body,
        html_body,
        attachments,
    })
}

fn sanitize_html_body(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_HTML_BODY_LENGTH {
        return Err(ApiError::bad_request(format!(
            "HTML message body must be at most {MAX_HTML_BODY_LENGTH} characters."
        )));
    }
    let cleaned = ammonia::clean(trimmed);
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return Ok(None);
    }
    Ok(Some(cleaned.to_owned()))
}

fn html_to_text(html: &str) -> String {
    let mut output = String::new();
    let mut tag = String::new();
    let mut in_tag = false;
    let mut chars = html.chars().peekable();
    while let Some(character) = chars.next() {
        if in_tag {
            if character == '>' {
                in_tag = false;
                let lower = tag.to_ascii_lowercase();
                if lower.starts_with("br")
                    || lower.starts_with("/p")
                    || lower.starts_with("/div")
                    || lower.starts_with("/li")
                    || lower.starts_with("/tr")
                {
                    output.push('\n');
                }
                tag.clear();
            } else {
                tag.push(character);
            }
        } else if character == '<' {
            in_tag = true;
        } else if character == '&' {
            let mut entity = String::from("&");
            while let Some(&next) = chars.peek() {
                if next == ';' {
                    chars.next();
                    entity.push(';');
                    break;
                }
                if entity.len() >= 10 {
                    break;
                }
                entity.push(next);
                chars.next();
            }
            match entity.as_str() {
                "&nbsp;" => output.push(' '),
                "&amp;" => output.push('&'),
                "&lt;" => output.push('<'),
                "&gt;" => output.push('>'),
                "&quot;" => output.push('"'),
                "&#39;" | "&apos;" => output.push('\''),
                _ => output.push_str(&entity),
            }
        } else {
            output.push(character);
        }
    }
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned()
}

async fn ensure_draft_in_folder(
    jmap: &UserJmap,
    account_id: &str,
    drafts_mailbox_id: &str,
    draft_id: &str,
) -> Result<(), ApiError> {
    let current = jmap
        .call(
            "Email/get",
            json!({
                "accountId": account_id,
                "ids": [draft_id],
                "properties": ["id", "mailboxIds"]
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let message = current
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .ok_or_else(draft_not_found)?;
    let in_drafts = message
        .get("mailboxIds")
        .and_then(Value::as_object)
        .is_some_and(|mailboxes| {
            mailboxes
                .get(drafts_mailbox_id)
                .and_then(Value::as_bool)
                .unwrap_or(false)
        });
    if !in_drafts {
        return Err(draft_not_found());
    }
    Ok(())
}

async fn destroy_draft(jmap: &UserJmap, account_id: &str, draft_id: &str) -> Result<(), ApiError> {
    let folders = fetch_folders(jmap, account_id).await?;
    let drafts =
        folder_by_role(&folders, "drafts").ok_or_else(|| mail_configuration_error("Drafts"))?;
    ensure_draft_in_folder(jmap, account_id, &drafts.id, draft_id).await?;
    let destroyed = jmap
        .call(
            "Email/set",
            json!({ "accountId": account_id, "destroy": [draft_id] }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(error) = destroyed
        .get("notDestroyed")
        .and_then(|value| value.get(draft_id))
    {
        return Err(jmap_rejected_error(error));
    }
    let confirmed = destroyed
        .get("destroyed")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(draft_id)));
    if !confirmed {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "draft_delete_failed",
            "Stalwart did not confirm the draft deletion.",
        ));
    }
    Ok(())
}

async fn fetch_draft_attachments(
    jmap: &UserJmap,
    account_id: &str,
    draft_id: &str,
) -> Vec<AttachmentItem> {
    match jmap
        .call(
            "Email/get",
            json!({
                "accountId": account_id,
                "ids": [draft_id],
                "properties": ["attachments"]
            }),
        )
        .await
    {
        Ok(value) => value
            .get("list")
            .and_then(Value::as_array)
            .and_then(|list| list.first())
            .map(parse_attachment_items)
            .unwrap_or_default(),
        Err(error) => {
            tracing::warn!(%error, "could not read attachments for the saved draft");
            Vec::new()
        }
    }
}

fn parse_attachment_items(value: &Value) -> Vec<AttachmentItem> {
    value
        .get("attachments")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let blob_id = item.get("blobId")?.as_str()?.to_owned();
                    Some(AttachmentItem {
                        blob_id,
                        name: item
                            .get("name")
                            .and_then(Value::as_str)
                            .filter(|name| !name.is_empty())
                            .unwrap_or("attachment")
                            .to_owned(),
                        content_type: item
                            .get("type")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .unwrap_or("application/octet-stream")
                            .to_owned(),
                        size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn sanitize_content_type(raw: Option<&str>) -> String {
    let candidate = raw
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    let valid = !candidate.is_empty()
        && candidate.len() <= 120
        && candidate.split_once('/').is_some_and(|(kind, subtype)| {
            !kind.is_empty()
                && !subtype.is_empty()
                && kind.bytes().chain(subtype.bytes()).all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(
                            byte,
                            b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                        )
                })
        });
    if valid {
        candidate.to_ascii_lowercase()
    } else {
        "application/octet-stream".to_owned()
    }
}

struct MimeMessage<'a> {
    identity: &'a Identity,
    to: &'a [Value],
    cc: &'a [Value],
    bcc: &'a [Value],
    subject: &'a str,
    text_body: &'a str,
    html_body: Option<&'a str>,
    attachments: &'a [PreparedAttachment],
    include_bcc: bool,
}

fn build_mime_message(message: &MimeMessage<'_>) -> Result<String, ApiError> {
    let boundary_bytes = random_bytes::<12>().map_err(|_| ApiError::internal())?;
    let boundary = format!("dmail-{}", URL_SAFE_NO_PAD.encode(boundary_bytes));
    let alternative_bytes = random_bytes::<12>().map_err(|_| ApiError::internal())?;
    let alternative_boundary = format!("dmail-alt-{}", URL_SAFE_NO_PAD.encode(alternative_bytes));
    let mut raw = String::new();
    raw.push_str(&format!(
        "From: {}\r\n",
        format_mime_address(message.identity.name.as_deref(), &message.identity.email)
    ));
    if !message.to.is_empty() {
        raw.push_str(&format!("To: {}\r\n", format_mime_addresses(message.to)?));
    }
    if !message.cc.is_empty() {
        raw.push_str(&format!("Cc: {}\r\n", format_mime_addresses(message.cc)?));
    }
    if message.include_bcc && !message.bcc.is_empty() {
        raw.push_str(&format!("Bcc: {}\r\n", format_mime_addresses(message.bcc)?));
    }
    raw.push_str(&format!(
        "Subject: {}\r\n",
        encode_mime_header(message.subject)
    ));
    raw.push_str(&format!("Date: {}\r\n", format_rfc2822_now()));
    let domain = message
        .identity
        .email
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .unwrap_or("localhost");
    raw.push_str(&format!(
        "Message-ID: <{}@{}>\r\n",
        URL_SAFE_NO_PAD.encode(random_bytes::<12>().map_err(|_| ApiError::internal())?),
        domain
    ));
    raw.push_str("MIME-Version: 1.0\r\n");

    let has_attachments = !message.attachments.is_empty();
    if has_attachments {
        raw.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        ));
        if let Some(html_body) = message.html_body {
            raw.push_str(&format!(
                "--{boundary}\r\nContent-Type: multipart/alternative; boundary=\"{alternative_boundary}\"\r\n\r\n"
            ));
            append_alternative_parts(
                &mut raw,
                &alternative_boundary,
                message.text_body,
                html_body,
            );
        } else {
            raw.push_str(&format!(
                "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                wrap_base64(message.text_body.as_bytes())
            ));
        }
        for attachment in message.attachments {
            let ascii_name: String = attachment
                .name
                .chars()
                .map(|character| {
                    if character.is_ascii_graphic() && character != '"' && character != '\\' {
                        character
                    } else {
                        '_'
                    }
                })
                .collect();
            raw.push_str(&format!(
                "--{boundary}\r\nContent-Type: {}; name=\"{ascii_name}\"\r\nContent-Disposition: attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                attachment.content_type,
                urlencoding::encode(&attachment.name),
                wrap_base64(&attachment.bytes)
            ));
        }
        raw.push_str(&format!("--{boundary}--\r\n"));
    } else if let Some(html_body) = message.html_body {
        raw.push_str(&format!(
            "Content-Type: multipart/alternative; boundary=\"{alternative_boundary}\"\r\n\r\n"
        ));
        append_alternative_parts(
            &mut raw,
            &alternative_boundary,
            message.text_body,
            html_body,
        );
    } else {
        raw.push_str(
            "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        );
        raw.push_str(&wrap_base64(message.text_body.as_bytes()));
        raw.push_str("\r\n");
    }
    Ok(raw)
}

fn append_alternative_parts(raw: &mut String, boundary: &str, text_body: &str, html_body: &str) {
    raw.push_str(&format!(
        "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        wrap_base64(text_body.as_bytes())
    ));
    raw.push_str(&format!(
        "--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        wrap_base64(html_body.as_bytes())
    ));
    raw.push_str(&format!("--{boundary}--\r\n"));
}

fn format_mime_addresses(addresses: &[Value]) -> Result<String, ApiError> {
    let formatted = addresses
        .iter()
        .map(|address| {
            let email = address
                .get("email")
                .and_then(Value::as_str)
                .ok_or_else(ApiError::internal)?;
            let name = address.get("name").and_then(Value::as_str);
            Ok(format_mime_address(name, email))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(formatted.join(", "))
}

fn format_mime_address(name: Option<&str>, email: &str) -> String {
    match name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name)
            if name
                .chars()
                .all(|character| character.is_ascii_graphic() || character == ' ') =>
        {
            format!(
                "\"{}\" <{email}>",
                name.replace('\\', "\\\\").replace('"', "\\\"")
            )
        }
        Some(name) => format!("{} <{email}>", encode_mime_header(name)),
        None => format!("<{email}>"),
    }
}

fn encode_mime_header(value: &str) -> String {
    if value
        .chars()
        .all(|character| character.is_ascii() && !character.is_control())
    {
        value.to_owned()
    } else {
        format!("=?UTF-8?B?{}?=", STANDARD.encode(value.as_bytes()))
    }
}

fn wrap_base64(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    encoded
        .as_bytes()
        .chunks(76)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn format_rfc2822_now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    let (year, month, day) = civil_from_days(days);
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month.saturating_sub(1) as usize).min(11)];
    format!(
        "{weekday}, {day:02} {month_name} {year:04} {:02}:{:02}:{:02} +0000",
        seconds_of_day / 3_600,
        (seconds_of_day % 3_600) / 60,
        seconds_of_day % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month as u32, day as u32)
}

pub(crate) async fn update_message(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(message_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateMessageRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    if payload.read.is_none() && payload.flagged.is_none() && payload.mailbox_id.is_none() {
        return Err(ApiError::bad_request(
            "Choose at least one message setting to update.",
        ));
    }
    let jmap = user_jmap(&state, &mailbox)?;
    let mut patch = Map::new();
    if let Some(read) = payload.read {
        patch.insert(
            "keywords/$seen".to_owned(),
            if read { json!(true) } else { Value::Null },
        );
    }
    if let Some(flagged) = payload.flagged {
        patch.insert(
            "keywords/$flagged".to_owned(),
            if flagged { json!(true) } else { Value::Null },
        );
    }
    if let Some(mailbox_id) = payload.mailbox_id {
        let mailbox_id = mailbox_id.trim().to_owned();
        let folders = fetch_folders(&jmap, &mailbox.account_id).await?;
        if !folders.iter().any(|folder| folder.id == mailbox_id) {
            return Err(ApiError::bad_request("Mailbox folder not found."));
        }
        patch.insert("mailboxIds".to_owned(), json!({ mailbox_id: true }));
    }
    let mut update = Map::new();
    update.insert(message_id.clone(), Value::Object(patch));
    let result = jmap
        .call(
            "Email/set",
            json!({ "accountId": mailbox.account_id, "update": Value::Object(update) }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(error) = result
        .get("notUpdated")
        .and_then(|value| value.get(&message_id))
    {
        return Err(jmap_rejected_error(error));
    }
    if result
        .get("updated")
        .and_then(|value| value.get(&message_id))
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "update_failed",
            "Stalwart did not confirm the message update.",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn bulk_update_messages(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    headers: HeaderMap,
    payload: Result<Json<BulkMessageRequest>, JsonRejection>,
) -> Result<Json<BulkMessageResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let action = payload.action.trim().to_owned();
    if !matches!(
        action.as_str(),
        "mark_read"
            | "mark_unread"
            | "star"
            | "unstar"
            | "move"
            | "archive"
            | "spam"
            | "not_spam"
            | "add_label"
            | "remove_label"
            | "delete"
    ) {
        return Err(ApiError::bad_request(
            "Bulk action must be mark_read, mark_unread, star, unstar, move, archive, spam, not_spam, add_label, remove_label, or delete.",
        ));
    }
    let ids = normalize_bulk_ids(&payload.ids)?;
    let jmap = user_jmap(&state, &mailbox)?;
    let folders = fetch_folders(&jmap, &mailbox.account_id).await?;
    let mailboxes = fetch_message_mailboxes(&jmap, &mailbox.account_id, &ids).await?;

    let updated = match action.as_str() {
        "mark_read" => {
            apply_message_patch(
                &jmap,
                &mailbox.account_id,
                &ids,
                keyword_patch("$seen", true),
            )
            .await?
        }
        "mark_unread" => {
            apply_message_patch(
                &jmap,
                &mailbox.account_id,
                &ids,
                keyword_patch("$seen", false),
            )
            .await?
        }
        "star" => {
            apply_message_patch(
                &jmap,
                &mailbox.account_id,
                &ids,
                keyword_patch("$flagged", true),
            )
            .await?
        }
        "unstar" => {
            apply_message_patch(
                &jmap,
                &mailbox.account_id,
                &ids,
                keyword_patch("$flagged", false),
            )
            .await?
        }
        "move" => {
            let target = payload.mailbox_id.as_deref().unwrap_or("").trim();
            if target.is_empty() {
                return Err(ApiError::bad_request("Choose a destination folder."));
            }
            if !folders.iter().any(|folder| folder.id == target) {
                return Err(ApiError::bad_request("Mailbox folder not found."));
            }
            let mut patch = Map::new();
            patch.insert("mailboxIds".to_owned(), json!({ target: true }));
            apply_message_patch(&jmap, &mailbox.account_id, &ids, patch).await?
        }
        "archive" => {
            let target = ensure_archive_folder(&jmap, &mailbox.account_id, &folders).await?;
            let mut patch = Map::new();
            patch.insert("mailboxIds".to_owned(), json!({ target: true }));
            apply_message_patch(&jmap, &mailbox.account_id, &ids, patch).await?
        }
        "spam" => {
            let junk =
                folder_by_role(&folders, "junk").ok_or_else(|| mail_configuration_error("Junk"))?;
            let mut patch = Map::new();
            patch.insert("mailboxIds".to_owned(), json!({ junk.id.clone(): true }));
            patch.insert("keywords/$junk".to_owned(), json!(true));
            patch.insert("keywords/$notjunk".to_owned(), Value::Null);
            apply_message_patch(&jmap, &mailbox.account_id, &ids, patch).await?
        }
        "not_spam" => {
            let inbox = folder_by_role(&folders, "inbox")
                .ok_or_else(|| mail_configuration_error("Inbox"))?;
            let mut patch = Map::new();
            patch.insert("mailboxIds".to_owned(), json!({ inbox.id.clone(): true }));
            patch.insert("keywords/$junk".to_owned(), Value::Null);
            patch.insert("keywords/$notjunk".to_owned(), json!(true));
            apply_message_patch(&jmap, &mailbox.account_id, &ids, patch).await?
        }
        "add_label" | "remove_label" => {
            let label_id = payload
                .label_id
                .ok_or_else(|| ApiError::bad_request("Choose a label."))?;
            let keyword = find_label_keyword(&state.db, &mailbox.account_id, label_id)
                .await?
                .ok_or_else(label_not_found)?;
            apply_message_patch(
                &jmap,
                &mailbox.account_id,
                &ids,
                keyword_patch(&keyword, action == "add_label"),
            )
            .await?
        }
        "delete" => {
            bulk_delete_messages(&jmap, &mailbox.account_id, &folders, &mailboxes, &ids).await?
        }
        _ => unreachable!("bulk action was validated above"),
    };
    Ok(Json(BulkMessageResponse { updated }))
}

fn keyword_patch(keyword: &str, enabled: bool) -> Map<String, Value> {
    let mut patch = Map::new();
    patch.insert(
        format!("keywords/{keyword}"),
        if enabled { json!(true) } else { Value::Null },
    );
    patch
}

fn normalize_bulk_ids(raw: &[String]) -> Result<Vec<String>, ApiError> {
    if raw.is_empty() {
        return Err(ApiError::bad_request("Select at least one message."));
    }
    if raw.len() > MAX_BULK_MESSAGES {
        return Err(ApiError::bad_request(format!(
            "At most {MAX_BULK_MESSAGES} messages can be changed at once."
        )));
    }
    let mut seen = HashSet::new();
    let mut ids = Vec::with_capacity(raw.len());
    for raw_id in raw {
        let id = raw_id.trim();
        if id.is_empty() || id.len() > 255 || id.chars().any(char::is_control) {
            return Err(ApiError::bad_request(
                "Bulk request contains an invalid message id.",
            ));
        }
        if seen.insert(id.to_owned()) {
            ids.push(id.to_owned());
        }
    }
    Ok(ids)
}

async fn fetch_message_mailboxes(
    jmap: &UserJmap,
    account_id: &str,
    ids: &[String],
) -> Result<HashMap<String, Vec<String>>, ApiError> {
    let result = jmap
        .call(
            "Email/get",
            json!({
                "accountId": account_id,
                "ids": ids,
                "properties": ["id", "mailboxIds"]
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let mut found = HashMap::new();
    if let Some(list) = result.get("list").and_then(Value::as_array) {
        for value in list {
            let Some(id) = value.get("id").and_then(Value::as_str) else {
                continue;
            };
            let mailboxes = value
                .get("mailboxIds")
                .and_then(Value::as_object)
                .map(|map| {
                    map.iter()
                        .filter(|(_, present)| present.as_bool().unwrap_or(false))
                        .map(|(mailbox_id, _)| mailbox_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            found.insert(id.to_owned(), mailboxes);
        }
    }
    if ids.iter().any(|id| !found.contains_key(id)) {
        return Err(message_not_found());
    }
    Ok(found)
}

async fn apply_message_patch(
    jmap: &UserJmap,
    account_id: &str,
    ids: &[String],
    patch: Map<String, Value>,
) -> Result<usize, ApiError> {
    let mut update = Map::new();
    for id in ids {
        update.insert(id.clone(), Value::Object(patch.clone()));
    }
    let result = jmap
        .call(
            "Email/set",
            json!({
                "accountId": account_id,
                "update": Value::Object(update)
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(error) = result
        .get("notUpdated")
        .and_then(Value::as_object)
        .and_then(|errors| errors.values().next())
    {
        return Err(jmap_rejected_error(error));
    }
    let confirmed = result
        .get("updated")
        .and_then(Value::as_object)
        .map_or(0, Map::len);
    if confirmed != ids.len() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bulk_update_failed",
            "Stalwart did not confirm all message updates.",
        ));
    }
    Ok(ids.len())
}

async fn bulk_delete_messages(
    jmap: &UserJmap,
    account_id: &str,
    folders: &[FolderItem],
    mailboxes: &HashMap<String, Vec<String>>,
    ids: &[String],
) -> Result<usize, ApiError> {
    let trash =
        folder_by_role(folders, "trash").ok_or_else(|| mail_configuration_error("Trash"))?;
    let mut update = Map::new();
    let mut destroy = Vec::new();
    for id in ids {
        let in_trash = mailboxes
            .get(id)
            .is_some_and(|folder_ids| folder_ids.iter().any(|folder_id| folder_id == &trash.id));
        if in_trash {
            destroy.push(json!(id));
        } else {
            update.insert(
                id.clone(),
                json!({ "mailboxIds": { trash.id.clone(): true } }),
            );
        }
    }
    if !update.is_empty() {
        let result = jmap
            .call(
                "Email/set",
                json!({
                    "accountId": account_id,
                    "update": Value::Object(update)
                }),
            )
            .await
            .map_err(map_user_jmap_error)?;
        if let Some(error) = result
            .get("notUpdated")
            .and_then(Value::as_object)
            .and_then(|errors| errors.values().next())
        {
            return Err(jmap_rejected_error(error));
        }
        let confirmed = result
            .get("updated")
            .and_then(Value::as_object)
            .map_or(0, Map::len);
        if confirmed != ids.len() - destroy.len() {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "bulk_update_failed",
                "Stalwart did not confirm all messages moved to Trash.",
            ));
        }
    }
    if !destroy.is_empty() {
        let result = jmap
            .call(
                "Email/set",
                json!({
                    "accountId": account_id,
                    "destroy": destroy
                }),
            )
            .await
            .map_err(map_user_jmap_error)?;
        if let Some(error) = result
            .get("notDestroyed")
            .and_then(Value::as_object)
            .and_then(|errors| errors.values().next())
        {
            return Err(jmap_rejected_error(error));
        }
        let destroyed = result
            .get("destroyed")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        if destroyed != destroy.len() {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "bulk_update_failed",
                "Stalwart did not confirm all permanent deletions.",
            ));
        }
    }
    Ok(ids.len())
}

async fn ensure_archive_folder(
    jmap: &UserJmap,
    account_id: &str,
    folders: &[FolderItem],
) -> Result<String, ApiError> {
    if let Some(folder) = folder_by_role(folders, "archive") {
        return Ok(folder.id.clone());
    }
    if let Some(folder) = folders
        .iter()
        .find(|folder| folder.name.eq_ignore_ascii_case("Archive"))
    {
        return Ok(folder.id.clone());
    }
    let result = jmap
        .call(
            "Mailbox/set",
            json!({
                "accountId": account_id,
                "create": {
                    "f1": {
                        "name": "Archive",
                        "parentId": null,
                        "role": "archive"
                    }
                }
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(error) = result.get("notCreated").and_then(|value| value.get("f1")) {
        return Err(jmap_rejected_error(error));
    }
    result
        .get("created")
        .and_then(|value| value.get("f1"))
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "archive_folder_failed",
                "Stalwart did not create the Archive folder.",
            )
        })
}

pub(crate) async fn delete_message(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(message_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    if message_id.trim().is_empty() || message_id.len() > 255 {
        return Err(message_not_found());
    }
    let jmap = user_jmap(&state, &mailbox)?;
    let folders = fetch_folders(&jmap, &mailbox.account_id).await?;
    let trash =
        folder_by_role(&folders, "trash").ok_or_else(|| mail_configuration_error("Trash"))?;
    let current = jmap
        .call(
            "Email/get",
            json!({
                "accountId": mailbox.account_id,
                "ids": [message_id],
                "properties": ["id", "mailboxIds"]
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let message = current
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
        .ok_or_else(message_not_found)?;
    let in_trash = message
        .get("mailboxIds")
        .and_then(Value::as_object)
        .is_some_and(|mailboxes| {
            mailboxes
                .get(&trash.id)
                .and_then(Value::as_bool)
                .unwrap_or(false)
        });

    let result = if in_trash {
        jmap.call(
            "Email/set",
            json!({ "accountId": mailbox.account_id, "destroy": [message_id] }),
        )
    } else {
        jmap.call(
            "Email/set",
            json!({
                "accountId": mailbox.account_id,
                "update": { message_id.clone(): { "mailboxIds": { trash.id.clone(): true } } }
            }),
        )
    }
    .await
    .map_err(map_user_jmap_error)?;
    if let Some(error) = result
        .get("notDestroyed")
        .and_then(|value| value.get(&message_id))
        .or_else(|| {
            result
                .get("notUpdated")
                .and_then(|value| value.get(&message_id))
        })
    {
        return Err(jmap_rejected_error(error));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn mail_events(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
) -> Result<Response, ApiError> {
    let jmap = user_jmap(&state, &mailbox)?;
    let account_id = mailbox.account_id.clone();
    let initial_state = fetch_email_state(&jmap, &account_id)
        .await
        .map_err(map_user_jmap_error)?;
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(8);
    tokio::spawn(async move {
        let mut since_state = initial_state;
        loop {
            tokio::select! {
                _ = sender.closed() => break,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    match fetch_email_changes(&jmap, &account_id, &since_state).await {
                        Ok((new_state, changed)) => {
                            since_state = new_state;
                            if changed {
                                let event = Event::default().event("mail_changed").data("{}");
                                if sender.send(Ok(event)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(StalwartError::Unauthorized) => break,
                        Err(error) => {
                            tracing::warn!(%error, "mailbox event change check failed");
                        }
                    }
                }
            }
        }
    });
    let stream = ReceiverStream::new(receiver);
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response())
}

async fn fetch_email_state(jmap: &UserJmap, account_id: &str) -> Result<String, StalwartError> {
    let result = jmap
        .call(
            "Email/get",
            json!({ "accountId": account_id, "ids": [], "properties": ["id"] }),
        )
        .await?;
    result
        .get("state")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            StalwartError::InvalidResponse("Email/get did not return a state".to_owned())
        })
}

async fn fetch_email_changes(
    jmap: &UserJmap,
    account_id: &str,
    since_state: &str,
) -> Result<(String, bool), StalwartError> {
    let result = jmap
        .call(
            "Email/changes",
            json!({
                "accountId": account_id,
                "sinceState": since_state,
                "maxChanges": 50
            }),
        )
        .await?;
    let new_state = result
        .get("newState")
        .and_then(Value::as_str)
        .unwrap_or(since_state)
        .to_owned();
    let changed = ["created", "updated", "destroyed"].iter().any(|key| {
        result
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    });
    Ok((new_state, changed))
}

pub(crate) async fn download_attachment(
    State(state): State<AppState>,
    mailbox: VerifiedMailbox,
    Path(blob_id): Path<String>,
    query: Result<Query<AttachmentQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    if blob_id.trim().is_empty() || blob_id.len() > 255 {
        return Err(ApiError::bad_request("Invalid attachment."));
    }
    let name = sanitize_attachment_name(query.name.as_deref().unwrap_or("attachment"));
    let content_type = query
        .content_type
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= 120 && !value.contains(['\r', '\n']))
        .unwrap_or("application/octet-stream");
    let jmap = user_jmap(&state, &mailbox)?;
    let (returned_type, bytes) = jmap
        .download_blob(&mailbox.account_id, &blob_id, &name, content_type)
        .await
        .map_err(map_user_jmap_error)?;
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&returned_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}\"",
        name.replace('"', "")
    )) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok((headers, Body::from(bytes)).into_response())
}

async fn fetch_folders(jmap: &UserJmap, account_id: &str) -> Result<Vec<FolderItem>, ApiError> {
    let result = jmap
        .call(
            "Mailbox/get",
            json!({ "accountId": account_id, "ids": Value::Null }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let items = result
        .get("list")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|value| {
                    Some(FolderItem {
                        id: value.get("id")?.as_str()?.to_owned(),
                        name: value.get("name")?.as_str()?.to_owned(),
                        role: value.get("role").and_then(Value::as_str).map(str::to_owned),
                        total_emails: value
                            .get("totalEmails")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        unread_emails: value
                            .get("unreadEmails")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(items)
}

async fn fetch_summaries(
    jmap: &UserJmap,
    account_id: &str,
    ids: &[String],
) -> Result<Vec<MessageSummary>, ApiError> {
    let result = jmap
        .call(
            "Email/get",
            json!({
                "accountId": account_id,
                "ids": ids,
                "properties": [
                    "id", "threadId", "mailboxIds", "keywords", "size",
                    "receivedAt", "sentAt", "from", "to", "subject",
                    "preview", "hasAttachment"
                ]
            }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    Ok(result
        .get("list")
        .and_then(Value::as_array)
        .map(|list| list.iter().map(parse_summary).collect())
        .unwrap_or_default())
}

async fn fetch_identity(
    jmap: &UserJmap,
    account_id: &str,
    fallback_email: &str,
) -> Result<Identity, ApiError> {
    let result = jmap
        .call(
            "Identity/get",
            json!({ "accountId": account_id, "ids": Value::Null }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    if let Some(identity) = result
        .get("list")
        .and_then(Value::as_array)
        .and_then(|list| list.first())
    {
        let id = identity
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "send_failed",
                    "Stalwart returned an invalid sending identity.",
                )
            })?;
        let email = identity
            .get("email")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(fallback_email)
            .to_owned();
        let name = identity
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned);
        return Ok(Identity { id, email, name });
    }
    let _ = fallback_email;
    Err(ApiError::conflict(
        "mailbox_identity_missing",
        "Stalwart did not return a sending identity for this mailbox.",
    ))
}

struct Identity {
    id: String,
    email: String,
    name: Option<String>,
}

fn folder_by_role<'a>(folders: &'a [FolderItem], role: &str) -> Option<&'a FolderItem> {
    folders
        .iter()
        .find(|folder| folder.role.as_deref() == Some(role))
}

fn parse_summary(value: &Value) -> MessageSummary {
    let keywords = value.get("keywords").and_then(Value::as_object);
    let unread = !keywords
        .and_then(|keywords| keywords.get("$seen"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let flagged = keywords
        .and_then(|keywords| keywords.get("$flagged"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_draft = keywords
        .and_then(|keywords| keywords.get("$draft"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut label_keywords: Vec<String> = keywords
        .map(|keywords| {
            keywords
                .iter()
                .filter(|(key, value)| {
                    key.starts_with(LABEL_KEYWORD_PREFIX) && value.as_bool().unwrap_or(false)
                })
                .map(|(key, _)| key.clone())
                .collect()
        })
        .unwrap_or_default();
    label_keywords.sort();
    let mut mailbox_ids: Vec<String> = value
        .get("mailboxIds")
        .and_then(Value::as_object)
        .map(|mailboxes| {
            mailboxes
                .iter()
                .filter(|(_, present)| present.as_bool().unwrap_or(false))
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default();
    mailbox_ids.sort();
    MessageSummary {
        id: value
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        thread_id: value
            .get("threadId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        subject: value
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("(no subject)")
            .to_owned(),
        from: parse_addresses(value.get("from")),
        to: parse_addresses(value.get("to")),
        preview: value
            .get("preview")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect(),
        received_at: value
            .get("receivedAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        sent_at: value
            .get("sentAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        size: value.get("size").and_then(Value::as_u64).unwrap_or(0),
        unread,
        flagged,
        is_draft,
        has_attachment: value
            .get("hasAttachment")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        mailbox_ids,
        label_keywords,
        thread_count: 1,
        thread_unread: u64::from(unread),
        thread_message_ids: Vec::new(),
    }
}

async fn enrich_thread_summaries(
    jmap: &UserJmap,
    account_id: &str,
    summaries: &mut [MessageSummary],
) -> Result<(), ApiError> {
    const MAX_THREAD_LIST_MESSAGES: usize = 100;
    for summary in summaries.iter_mut() {
        summary.thread_count = 1;
        summary.thread_unread = u64::from(summary.unread);
        summary.thread_message_ids = vec![summary.id.clone()];
    }
    let mut thread_ids = Vec::new();
    let mut seen_threads = HashSet::new();
    for summary in summaries.iter() {
        if let Some(thread_id) = &summary.thread_id
            && seen_threads.insert(thread_id.clone())
        {
            thread_ids.push(thread_id.clone());
        }
    }
    if thread_ids.is_empty() {
        return Ok(());
    }
    let result = jmap
        .call(
            "Thread/get",
            json!({ "accountId": account_id, "ids": thread_ids }),
        )
        .await
        .map_err(map_user_jmap_error)?;
    let mut thread_map: HashMap<String, Vec<String>> = HashMap::new();
    for thread in result
        .get("list")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(thread_id) = thread.get("id").and_then(Value::as_str) else {
            continue;
        };
        let email_ids = thread
            .get("emailIds")
            .and_then(Value::as_array)
            .map(|ids| {
                ids.iter()
                    .filter_map(|value| value.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !email_ids.is_empty() {
            thread_map.insert(thread_id.to_owned(), email_ids);
        }
    }
    let mut fetch_ids = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut per_thread: HashMap<String, Vec<String>> = HashMap::new();
    for (thread_id, email_ids) in &thread_map {
        let start = email_ids.len().saturating_sub(MAX_THREAD_LIST_MESSAGES);
        let subset = email_ids[start..].to_vec();
        for id in &subset {
            if seen_ids.insert(id.clone()) {
                fetch_ids.push(id.clone());
            }
        }
        per_thread.insert(thread_id.clone(), subset);
    }
    let mut unread_by_id: HashMap<String, bool> = HashMap::new();
    for chunk in fetch_ids.chunks(100) {
        let get = jmap
            .call(
                "Email/get",
                json!({
                    "accountId": account_id,
                    "ids": chunk,
                    "properties": ["id", "keywords"]
                }),
            )
            .await
            .map_err(map_user_jmap_error)?;
        for email in get
            .get("list")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(id) = email.get("id").and_then(Value::as_str) else {
                continue;
            };
            let seen = email
                .get("keywords")
                .and_then(Value::as_object)
                .and_then(|keywords| keywords.get("$seen"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            unread_by_id.insert(id.to_owned(), !seen);
        }
    }
    for summary in summaries.iter_mut() {
        let Some(thread_id) = &summary.thread_id else {
            continue;
        };
        let Some(all_ids) = thread_map.get(thread_id) else {
            continue;
        };
        let mut subset = per_thread
            .get(thread_id)
            .cloned()
            .unwrap_or_else(|| vec![summary.id.clone()]);
        if !subset.iter().any(|id| id == &summary.id) {
            subset.push(summary.id.clone());
        }
        summary.thread_count = u64::try_from(all_ids.len()).unwrap_or(u64::MAX).max(1);
        summary.thread_unread = subset
            .iter()
            .filter(|id| unread_by_id.get(*id).copied().unwrap_or(false))
            .count() as u64;
        if unread_by_id.is_empty() && summary.unread {
            summary.thread_unread = 1;
        }
        summary.thread_message_ids = subset;
    }
    Ok(())
}

fn parse_addresses(value: Option<&Value>) -> Vec<EmailAddress> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let email = item.get("email")?.as_str()?.trim().to_owned();
                    if email.is_empty() {
                        return None;
                    }
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned);
                    Some(EmailAddress { email, name })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn body_part_value(
    value: &Value,
    body_field: &str,
    wanted_type: &str,
    body_values: Option<&serde_json::Map<String, Value>>,
) -> Option<String> {
    let parts = value.get(body_field)?.as_array()?;
    let body_values = body_values?;
    let part = parts.iter().find(|part| {
        part.get("type")
            .and_then(Value::as_str)
            .is_some_and(|content_type| content_type.to_ascii_lowercase().starts_with(wanted_type))
            || (wanted_type == "text/plain" && part.get("type").is_none())
    })?;
    let part_id = part.get("partId")?.as_str()?;
    let body_value = body_values.get(part_id)?;
    body_value
        .get("value")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn parse_recipient_field(label: &str, raw: &str) -> Result<Vec<Value>, ApiError> {
    let mut recipients = Vec::new();
    let mut seen = HashSet::new();
    for entry in raw.split([',', ';', '\n']) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (name, address) = if let Some((name, rest)) = entry.split_once('<') {
            let Some(email) = rest.strip_suffix('>') else {
                return Err(ApiError::bad_request(format!(
                    "{label} recipient `{entry}` is missing a closing >."
                )));
            };
            let name = name.trim().trim_matches('"').trim();
            if name.chars().any(char::is_control) {
                return Err(ApiError::bad_request(format!(
                    "{label} recipient display name contains control characters."
                )));
            }
            (
                if name.is_empty() {
                    None
                } else {
                    Some(name.to_owned())
                },
                email.trim(),
            )
        } else {
            (None, entry)
        };
        if address.len() > MAX_EMAIL_ADDRESS_LENGTH {
            return Err(ApiError::bad_request(format!(
                "{label} recipient address is too long."
            )));
        }
        let normalized = normalize_email_address(address).map_err(|message| {
            ApiError::bad_request(format!("{label} recipient `{entry}` is invalid: {message}"))
        })?;
        if !seen.insert(normalized.clone()) {
            continue;
        }
        if recipients.len() >= MAX_RECIPIENTS_HARD {
            return Err(ApiError::bad_request("Too many recipients in the message."));
        }
        let mut address_value = Map::new();
        address_value.insert("email".to_owned(), json!(normalized));
        if let Some(name) = name {
            address_value.insert("name".to_owned(), json!(name));
        }
        recipients.push(Value::Object(address_value));
    }
    Ok(recipients)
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

fn message_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "message_not_found",
        "Message not found.",
    )
}

fn draft_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "draft_not_found", "Draft not found.")
}

fn thread_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "thread_not_found",
        "Conversation not found.",
    )
}

fn mail_configuration_error(role: &str) -> ApiError {
    ApiError::conflict(
        "mailbox_folder_missing",
        format!("This mailbox has no {role} folder configured in Stalwart."),
    )
}

fn enforce_message_size(size: usize, limits: AntiAbuseLimits) -> Result<(), ApiError> {
    if size as u64 > limits.max_message_size_bytes {
        let max_mb = limits.max_message_size_bytes / (1024 * 1024);
        return Err(ApiError::bad_request(format!(
            "Message size exceeds the {max_mb} MB limit."
        )));
    }
    Ok(())
}

fn jmap_rejected_error(error: &Value) -> ApiError {
    let kind = error
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("rejected");
    let description = error
        .get("description")
        .and_then(Value::as_str)
        .map(|value| value.chars().take(300).collect::<String>());
    if kind == "notFound" {
        return message_not_found();
    }
    if let Some(description) = description.as_deref() {
        let lowercase = description.to_ascii_lowercase();
        if lowercase.contains("rate limit") || lowercase.contains("4.4.5") {
            return ApiError::too_many_requests(
                "send_rate_limited",
                format!("Sending rate limit reached: {description}"),
            );
        }
        if lowercase.contains("too many recipients") || lowercase.contains("4.5.3") {
            return ApiError::bad_request(format!("Too many recipients: {description}"));
        }
        if lowercase.contains("too big")
            || lowercase.contains("5.3.4")
            || lowercase.contains("mail system full")
            || lowercase.contains("4.3.1")
        {
            return ApiError::bad_request(format!("Message limit reached: {description}"));
        }
    }
    let message = match description {
        Some(description) if !description.is_empty() => {
            format!("Stalwart rejected the message request: {description}")
        }
        _ => "Stalwart rejected the message request.".to_owned(),
    };
    ApiError::conflict("mail_request_rejected", message)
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

fn sanitize_attachment_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control() && !matches!(character, '/' | '\\' | '"'))
        .take(180)
        .collect();
    let trimmed = cleaned.trim().trim_matches('.').trim();
    if trimmed.is_empty() {
        "attachment".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_recipient_fields_with_names_and_deduplication() {
        let recipients = parse_recipient_field(
            "To",
            " Alice <Alice@Example.COM>, bob@example.net; alice@example.com\n",
        )
        .unwrap();
        assert_eq!(recipients.len(), 2);
        assert_eq!(recipients[0]["email"], "alice@example.com");
        assert_eq!(recipients[0]["name"], "Alice");
        assert_eq!(recipients[1]["email"], "bob@example.net");
        assert!(parse_recipient_field("To", "not-an-email").is_err());
        assert!(parse_recipient_field("To", "Alice <alice@example.com").is_err());
        assert!(parse_recipient_field("Cc", "bad\nname <a@b.com>").is_err());
        assert!(parse_recipient_field("Bcc", "").unwrap().is_empty());
    }

    #[test]
    fn parses_addresses_and_sanitizes_attachment_names() {
        let addresses = parse_addresses(Some(&json!([
            { "name": " Alice ", "email": "alice@example.com" },
            { "name": "", "email": "bob@example.net" },
            { "email": "" }
        ])));
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].name.as_deref(), Some("Alice"));
        assert_eq!(addresses[1].name, None);
        assert_eq!(
            sanitize_attachment_name("../evil\\name\r\n.pdf"),
            "evilname.pdf"
        );
        assert_eq!(sanitize_attachment_name(".."), "attachment");
    }

    #[test]
    fn sanitizes_content_types_and_builds_mime_with_attachments() {
        assert_eq!(
            sanitize_content_type(Some("Text/Plain; charset=utf-8")),
            "text/plain"
        );
        assert_eq!(
            sanitize_content_type(Some("not a type")),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type(Some("text/plain\r\nX-Evil: yes")),
            "application/octet-stream"
        );
        let identity = Identity {
            id: "id1".to_owned(),
            email: "alice@example.com".to_owned(),
            name: Some("Alice".to_owned()),
        };
        let mime = build_mime_message(&MimeMessage {
            identity: &identity,
            to: &[json!({ "name": "Bob", "email": "bob@example.net" })],
            cc: &[],
            bcc: &[json!({ "email": "secret@example.net" })],
            subject: "Héllo",
            text_body: "Body text",
            html_body: Some("<p>Body <strong>HTML</strong></p>"),
            attachments: &[PreparedAttachment {
                name: "hello world.txt".to_owned(),
                content_type: "text/plain".to_owned(),
                bytes: b"attachment body".to_vec(),
            }],
            include_bcc: false,
        })
        .unwrap();
        assert!(mime.contains("From: \"Alice\" <alice@example.com>\r\n"));
        assert!(mime.contains("To: \"Bob\" <bob@example.net>\r\n"));
        assert!(mime.contains("Subject: =?UTF-8?B?"));
        assert!(mime.contains("Content-Type: multipart/mixed; boundary=\"dmail-"));
        assert!(mime.contains("Content-Type: multipart/alternative; boundary=\"dmail-alt-"));
        assert!(mime.contains(&STANDARD.encode("Body text")));
        assert!(mime.contains(&STANDARD.encode("<p>Body <strong>HTML</strong></p>")));
        assert!(mime.contains("Content-Disposition: attachment; filename=\"hello_world.txt\""));
        assert!(mime.contains("filename*=UTF-8''hello%20world.txt"));
        assert!(mime.contains(&STANDARD.encode(b"attachment body")));
        assert!(!mime.contains("Bcc:"));
        assert!(!mime.contains("Héllo"));

        let draft = build_mime_message(&MimeMessage {
            identity: &identity,
            to: &[json!({ "email": "bob@example.net" })],
            cc: &[],
            bcc: &[json!({ "email": "secret@example.net" })],
            subject: "Draft",
            text_body: "Draft body",
            html_body: None,
            attachments: &[],
            include_bcc: true,
        })
        .unwrap();
        assert!(draft.contains("Bcc: <secret@example.net>\r\n"));
        assert!(draft.contains("Content-Type: text/plain; charset=utf-8\r\n"));
    }

    #[test]
    fn sanitizes_html_bodies_and_extracts_plain_text() {
        let cleaned = sanitize_html_body(Some(
            r#"<p onclick="evil()">Hello <strong>bold</strong><script>alert(1)</script> <a href="javascript:alert(1)">bad</a> <a href="https://example.com">ok</a></p>"#,
        ))
        .unwrap()
        .unwrap();
        assert!(!cleaned.contains("script"));
        assert!(!cleaned.contains("onclick"));
        assert!(!cleaned.contains("javascript:"));
        assert!(cleaned.contains("<strong>bold</strong>"));
        assert!(cleaned.contains("rel=\"noopener noreferrer\""));
        assert_eq!(sanitize_html_body(Some("   ")).unwrap(), None);
        assert_eq!(
            html_to_text("<p>Hello &amp; welcome</p><p>Second<br>line</p>"),
            "Hello & welcome\nSecond\nline"
        );

        let message = prepare_message(
            " Subject ",
            "Alice <ALICE@Example.com>",
            "",
            "",
            "",
            Some("<p>Only <b>HTML</b></p>"),
            Vec::new(),
            true,
            true,
            AntiAbuseLimits::default(),
        )
        .unwrap();
        assert_eq!(message.subject, "Subject");
        assert_eq!(message.text_body, "Only HTML");
        assert_eq!(
            message.html_body.as_deref(),
            Some("<p>Only <b>HTML</b></p>")
        );

        assert!(
            prepare_message(
                "",
                "alice@example.com",
                "",
                "",
                " ",
                Some("<script>alert(1)</script>"),
                Vec::new(),
                true,
                true,
                AntiAbuseLimits::default(),
            )
            .is_err()
        );
        assert!(
            prepare_message(
                "",
                "",
                "",
                "",
                "Body",
                None,
                Vec::new(),
                false,
                false,
                AntiAbuseLimits::default(),
            )
            .is_ok()
        );
        assert!(
            prepare_message(
                "",
                "",
                "",
                "",
                "Body",
                None,
                Vec::new(),
                true,
                true,
                AntiAbuseLimits::default(),
            )
            .is_err()
        );
        assert!(
            prepare_message(
                "",
                "a@example.com, b@example.net",
                "",
                "",
                "Body",
                None,
                Vec::new(),
                true,
                true,
                AntiAbuseLimits {
                    max_recipients: 1,
                    ..AntiAbuseLimits::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn normalizes_bulk_ids_and_builds_keyword_patches() {
        let ids =
            normalize_bulk_ids(&[" m1 ".to_owned(), "m2".to_owned(), "m1".to_owned()]).unwrap();
        assert_eq!(ids, vec!["m1", "m2"]);
        assert!(normalize_bulk_ids(&[]).is_err());
        assert!(normalize_bulk_ids(&vec!["m1".to_owned(); 101]).is_err());
        assert!(normalize_bulk_ids(&["bad\nid".to_owned()]).is_err());
        assert!(normalize_bulk_ids(&["x".repeat(256)]).is_err());
        assert_eq!(
            keyword_patch("$junk", true).get("keywords/$junk"),
            Some(&json!(true))
        );
        assert_eq!(
            keyword_patch("$junk", false).get("keywords/$junk"),
            Some(&Value::Null)
        );
    }

    #[test]
    fn parses_message_summary_flags_and_body_parts() {
        let value = json!({
            "id": "m1",
            "threadId": "t1",
            "subject": "Hello",
            "from": [{ "email": "alice@example.com" }],
            "to": [{ "name": "Bob", "email": "bob@example.net" }],
            "preview": "Preview text",
            "receivedAt": "2026-12-27T00:00:00Z",
            "size": 100,
            "keywords": {
                "$flagged": true,
                "$draft": true,
                "dmail-label-abc123": true,
                "customlabel": true
            },
            "mailboxIds": { "b": true, "a": true },
            "hasAttachment": true,
            "htmlBody": [{ "partId": "1", "type": "text/html" }],
            "textBody": [{ "partId": "2", "type": "text/plain" }],
            "bodyValues": {
                "1": { "value": "<p>Hi</p>" },
                "2": { "value": "Hi" }
            }
        });
        let summary = parse_summary(&value);
        assert_eq!(summary.subject, "Hello");
        assert!(summary.unread);
        assert!(summary.flagged);
        assert!(summary.is_draft);
        assert_eq!(summary.label_keywords, vec!["dmail-label-abc123"]);
        assert_eq!(summary.mailbox_ids, vec!["a", "b"]);
        assert_eq!(summary.from[0].email, "alice@example.com");
        let values = value.get("bodyValues").and_then(Value::as_object);
        assert_eq!(
            body_part_value(&value, "textBody", "text/plain", values).as_deref(),
            Some("Hi")
        );
        assert_eq!(
            body_part_value(&value, "htmlBody", "text/html", values).as_deref(),
            Some("<p>Hi</p>")
        );
    }
}
