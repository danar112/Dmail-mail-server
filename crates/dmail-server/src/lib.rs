//! HTTP application for Dmail Mail Server.

use std::path::{Path, PathBuf};

use axum::{Json, Router, http::StatusCode, routing::get};
use serde::Serialize;
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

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

#[derive(Debug, Serialize)]
struct ErrorResponse {
    code: &'static str,
    message: &'static str,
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

async fn api_not_found() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            code: "not_found",
            message: "API route not found",
        }),
    )
}

/// Build the Dmail HTTP router without serving the web client.
pub fn app() -> Router {
    router(None)
}

/// Build the Dmail HTTP router and serve the built SvelteKit client from `web_dir`.
///
/// `/` serves `index.html`. Unknown non-API routes fall back to `200.html` so the
/// client-side router can handle them.
pub fn app_with_web_dir(web_dir: impl AsRef<Path>) -> Router {
    router(Some(web_dir.as_ref().to_path_buf()))
}

fn router(web_dir: Option<PathBuf>) -> Router {
    let api = Router::new()
        .route("/v1/meta", get(meta))
        .fallback(api_not_found);

    let mut router = Router::new()
        .route("/healthz", get(health))
        .nest("/api", api);

    if let Some(web_dir) = web_dir {
        let index_file = web_dir.join("index.html");
        let fallback_file = web_dir.join("200.html");
        let fallback = if fallback_file.is_file() {
            fallback_file
        } else {
            index_file
        };
        router = router.fallback_service(ServeDir::new(web_dir).fallback(ServeFile::new(fallback)));
    }

    router.layer(TraceLayer::new_for_http())
}
