use std::net::SocketAddr;

use dmail_server::{SERVICE_NAME, VERSION, app, app_with_web_dir};
use tokio::{net::TcpListener, signal};
use tracing_subscriber::EnvFilter;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    let bind_addr =
        std::env::var("DMAIL_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned());
    let addr: SocketAddr = bind_addr
        .parse()
        .map_err(|error| format!("invalid DMAIL_BIND_ADDR `{bind_addr}`: {error}"))?;

    let listener = TcpListener::bind(addr).await?;
    let web_dir = std::env::var_os("DMAIL_WEB_DIR").map(std::path::PathBuf::from);
    let router = match web_dir {
        Some(dir) => {
            tracing::info!(path = %dir.display(), "serving web client from directory");
            app_with_web_dir(dir)
        }
        None => app(),
    };

    tracing::info!(service = SERVICE_NAME, version = VERSION, %addr, "listening");

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("dmail_server=info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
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
