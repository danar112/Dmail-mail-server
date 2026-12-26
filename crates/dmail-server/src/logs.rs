//! Recent Stalwart server and delivery log search.

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
};
use serde::{Deserialize, Serialize};

use crate::{
    AppState,
    admin::{map_stalwart_error, require_stalwart},
    auth::VerifiedAdmin,
    error::ApiError,
    stalwart::{LogEntry, StalwartError},
};

const DEFAULT_LOG_LIMIT: usize = 50;
const MAX_LOG_LIMIT: usize = 100;
const MAX_LOG_SEARCH_LENGTH: usize = 100;
const LOG_LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

#[derive(Debug, Deserialize)]
pub(crate) struct LogQuery {
    limit: Option<usize>,
    search: Option<String>,
    level: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct LogListResponse {
    items: Vec<LogEntry>,
    limit: usize,
}

pub(crate) async fn list_logs(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
    query: Result<Query<LogQuery>, QueryRejection>,
) -> Result<Json<LogListResponse>, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad_request("Query parameters are invalid."))?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LOG_LIMIT)
        .clamp(1, MAX_LOG_LIMIT);
    let search = query
        .search
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(search) = &search
        && search.chars().count() > MAX_LOG_SEARCH_LENGTH
    {
        return Err(ApiError::bad_request(format!(
            "Log search must be at most {MAX_LOG_SEARCH_LENGTH} characters."
        )));
    }
    let level = query
        .level
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    if let Some(level) = &level
        && !LOG_LEVELS.contains(&level.as_str())
    {
        return Err(ApiError::bad_request(
            "Log level must be one of: error, warn, info, debug, trace.",
        ));
    }

    let client = require_stalwart(&state)?;
    let items = client
        .list_logs(search.as_deref(), level.as_deref(), limit)
        .await
        .map_err(map_log_error)?;
    Ok(Json(LogListResponse { items, limit }))
}

fn map_log_error(error: StalwartError) -> ApiError {
    if let StalwartError::Rejected { kind, .. } = &error
        && matches!(kind.as_str(), "serverUnavailable" | "notFound")
    {
        return ApiError::service_unavailable(
            "logs_unavailable",
            "Stalwart log viewing is not available. Ensure a Log tracer is enabled with a readable log directory, or run scripts/setup.sh on the Docker Compose stack.",
        );
    }
    map_stalwart_error(error)
}
