//! HTTP application for Dmail Mail Server.

use axum::{Json, Router, routing::get};
use serde::Serialize;
use tower_http::trace::TraceLayer;

/// Short service name used in health and metadata responses.
pub const SERVICE_NAME: &str = "dmail";

/// Running Dmail server version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Git commit supplied at build time, or `"dev"` for local builds.
pub const BUILD_COMMIT: &str = match option_env!("DMAIL_BUILD_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct MetaResponse {
    name: &'static str,
    description: &'static str,
    version: &'static str,
    commit: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        service: SERVICE_NAME,
        version: VERSION,
    })
}

async fn meta() -> Json<MetaResponse> {
    Json(MetaResponse {
        name: "Dmail",
        description: "Dmail Mail Server",
        version: VERSION,
        commit: BUILD_COMMIT,
    })
}

/// Build the Dmail HTTP router.
pub fn app() -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/api/v1/meta", get(meta))
        .layer(TraceLayer::new_for_http())
}
