//! Outbound queue inspection and actions through Stalwart's JMAP API.

use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;

use crate::{
    AppState,
    admin::{map_stalwart_error, require_stalwart},
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    error::ApiError,
    stalwart::{QueuedMessage, QueuedMessagePage},
};

const DEFAULT_QUEUE_LIMIT: usize = 25;
const MAX_QUEUE_LIMIT: usize = 100;
const MAX_QUEUE_SEARCH_LENGTH: usize = 100;

#[derive(Debug, Deserialize)]
pub(crate) struct QueueQuery {
    limit: Option<usize>,
    offset: Option<usize>,
    search: Option<String>,
}

pub(crate) async fn list_queue(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
    query: Result<Query<QueueQuery>, QueryRejection>,
) -> Result<Json<QueuedMessagePage>, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_QUEUE_LIMIT)
        .clamp(1, MAX_QUEUE_LIMIT);
    let offset = query.offset.unwrap_or(0);
    let search = query
        .search
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(search) = &search
        && search.chars().count() > MAX_QUEUE_SEARCH_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Queue search must be at most {MAX_QUEUE_SEARCH_LENGTH} characters."
        )));
    }

    let client = require_stalwart(&state)?;
    let page = client
        .list_queued_messages(search.as_deref(), limit, offset)
        .await
        .map_err(map_stalwart_error)?;
    Ok(Json(page))
}

pub(crate) async fn retry_queued_message(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(message_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<QueuedMessage>, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    let message = client
        .retry_queued_message(&message_id)
        .await
        .map_err(map_stalwart_error)?;

    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "queue.message_retried",
            target_type: "queue",
            target_id: &message_id,
            result: "success",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        message_id = %message_id,
        "queued message rescheduled for delivery"
    );

    Ok(Json(message))
}

pub(crate) async fn delete_queued_message(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    Path(message_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    verify_csrf(&headers)?;
    let client = require_stalwart(&state)?;
    client
        .delete_queued_message(&message_id)
        .await
        .map_err(map_stalwart_error)?;

    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "queue.message_deleted",
            target_type: "queue",
            target_id: &message_id,
            result: "success",
            metadata: None,
        },
    )
    .await?;
    transaction.commit().await?;

    tracing::info!(
        actor = admin.admin_id,
        message_id = %message_id,
        "queued message deleted"
    );

    Ok(StatusCode::NO_CONTENT)
}
