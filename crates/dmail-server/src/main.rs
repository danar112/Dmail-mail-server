use std::{net::SocketAddr, path::PathBuf};

use dmail_server::{
    AppState, MasterKey, SERVICE_NAME, VERSION, app, connect_database, stalwart::StalwartClient,
};
use tokio::{net::TcpListener, signal};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_DATABASE_PATH: &str = "data/dmail.db";
const MIN_SETUP_TOKEN_LENGTH: usize = 16;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing(dmail_server::logging::LogFormat::from_env()?)?;

    let bind_addr =
        std::env::var("DMAIL_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned());
    let addr: SocketAddr = bind_addr
        .parse()
        .map_err(|error| format!("invalid DMAIL_BIND_ADDR `{bind_addr}`: {error}"))?;

    let database_path = std::env::var("DMAIL_DATABASE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_DATABASE_PATH));
    let setup_token = read_setup_token()?;
    let master_key = read_master_key()?;
    let cookie_secure = read_cookie_secure()?;
    let stalwart = read_stalwart_client()?;
    if stalwart.is_some() {
        tracing::info!("Stalwart management integration configured");
    }
    let pool = connect_database(&database_path).await?;
    let state = AppState::new(pool.clone(), setup_token, master_key, cookie_secure)
        .with_stalwart(stalwart)
        .with_doctor_settings(dmail_server::doctor::DoctorSettings::from_env())
        .with_update_settings(dmail_server::UpdateSettings::from_env());
    dmail_server::spawn_backup_scheduler(state.clone());
    dmail_server::spawn_audit_retention_scheduler(state.clone());
    dmail_server::spawn_notification_monitor(state.clone());
    dmail_server::spawn_update_scheduler(state.clone());

    let web_dir = std::env::var_os("DMAIL_WEB_DIR").map(PathBuf::from);
    if let Some(dir) = &web_dir {
        tracing::info!(path = %dir.display(), "serving web client from directory");
    }
    let router = app(state, web_dir);

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(
        service = SERVICE_NAME,
        version = VERSION,
        %addr,
        database = %database_path.display(),
        "listening"
    );

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    pool.close().await;
    Ok(())
}

fn read_setup_token() -> Result<Option<String>, Box<dyn std::error::Error>> {
    match std::env::var("DMAIL_SETUP_TOKEN") {
        Ok(value) => {
            let token = value.trim().to_owned();
            if token.chars().count() < MIN_SETUP_TOKEN_LENGTH {
                return Err(format!(
                    "DMAIL_SETUP_TOKEN must be at least {MIN_SETUP_TOKEN_LENGTH} characters"
                )
                .into());
            }
            Ok(Some(token))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_master_key() -> Result<MasterKey, Box<dyn std::error::Error>> {
    let value = std::env::var("DMAIL_MASTER_KEY").map_err(|_| {
        "DMAIL_MASTER_KEY is required (64 hex characters; generate one with `openssl rand -hex 32`)"
    })?;
    MasterKey::from_hex(&value).map_err(|error| format!("invalid DMAIL_MASTER_KEY: {error}").into())
}

fn read_stalwart_client() -> Result<Option<StalwartClient>, Box<dyn std::error::Error>> {
    let url = std::env::var("DMAIL_STALWART_URL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let token = std::env::var("DMAIL_STALWART_TOKEN")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());

    match (url, token) {
        // An empty token disables the integration. This keeps first boot simple:
        // the token is added after Stalwart has been bootstrapped.
        (_, None) => Ok(None),
        (Some(url), Some(token)) => StalwartClient::new(&url, &token)
            .map(Some)
            .map_err(|error| format!("invalid Stalwart configuration: {error}").into()),
        (None, Some(_)) => {
            Err("DMAIL_STALWART_URL is required when DMAIL_STALWART_TOKEN is set".into())
        }
    }
}

fn read_cookie_secure() -> Result<bool, Box<dyn std::error::Error>> {
    match std::env::var("DMAIL_COOKIE_SECURE") {
        Err(std::env::VarError::NotPresent) => Ok(true),
        Ok(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Ok(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err("DMAIL_COOKIE_SECURE must be `true` or `false`".into()),
    }
}

fn init_tracing(
    format: dmail_server::logging::LogFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("dmail_server=info,tower_http=info"));
    let capture = dmail_server::diagnostics::init_log_capture();
    let registry = tracing_subscriber::registry()
        .with(filter)
        .with(dmail_server::diagnostics::capture_layer(capture));
    match format {
        dmail_server::logging::LogFormat::Json => registry
            .with(dmail_server::logging::json_format_layer())
            .try_init()?,
        dmail_server::logging::LogFormat::Text => {
            registry.with(tracing_subscriber::fmt::layer()).try_init()?
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received");
}
