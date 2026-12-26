//! Dmail command-line tool. Currently provides `dmail doctor`.

use std::{path::PathBuf, process::ExitCode};

use dmail_server::{
    MasterKey, connect_database,
    doctor::{DoctorContext, DoctorSettings, render_doctor_text, run_doctor},
    stalwart::StalwartClient,
};

const USAGE: &str = "\
Dmail command-line tool

Usage:
  dmail doctor [--json]

Commands:
  doctor    Run non-destructive health checks and print a report.
            --json  Print the report as JSON.

Environment:
  DMAIL_DATABASE_PATH       SQLite database path (default: data/dmail.db)
  DMAIL_STALWART_URL        Stalwart management API base URL
  DMAIL_STALWART_TOKEN      Stalwart management API token
  DMAIL_MAIL_HOSTNAME       Public mail hostname (default: mail.<domain>)
  DMAIL_DOCTOR_DNS_SERVER   DNS resolver override (IP or IP:port)
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("doctor") => run_doctor_command(&args[1..]).await,
        None | Some("-h") | Some("--help") | Some("help") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("Unknown command `{other}`.\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

async fn run_doctor_command(args: &[String]) -> ExitCode {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument `{other}`.\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }

    let database_path = std::env::var("DMAIL_DATABASE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data/dmail.db"));
    let pool = match connect_database(&database_path).await {
        Ok(pool) => pool,
        Err(error) => {
            eprintln!(
                "Could not open database {}: {error}",
                database_path.display()
            );
            return ExitCode::from(2);
        }
    };

    let stalwart = match read_stalwart_client() {
        Ok(client) => client,
        Err(message) => {
            eprintln!("{message}");
            let _ = pool.close().await;
            return ExitCode::from(2);
        }
    };
    let settings = DoctorSettings::from_env();
    let master_key = std::env::var("DMAIL_MASTER_KEY")
        .ok()
        .and_then(|value| MasterKey::from_hex(&value).ok());
    let context = DoctorContext {
        db: Some(&pool),
        stalwart: stalwart.as_ref(),
        settings: &settings,
        master_key: master_key.as_ref(),
    };
    let report = run_doctor(context).await;

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("Could not serialize report: {error}");
                let _ = pool.close().await;
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", render_doctor_text(&report));
    }

    pool.close().await;
    if report.summary.error > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn read_stalwart_client() -> Result<Option<StalwartClient>, String> {
    let read = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    match (read("DMAIL_STALWART_URL"), read("DMAIL_STALWART_TOKEN")) {
        (_, None) => Ok(None),
        (Some(url), Some(token)) => StalwartClient::new(&url, &token)
            .map(Some)
            .map_err(|error| format!("Invalid Stalwart configuration: {error}")),
        (None, Some(_)) => {
            Err("DMAIL_STALWART_URL is required when DMAIL_STALWART_TOKEN is set.".to_owned())
        }
    }
}
