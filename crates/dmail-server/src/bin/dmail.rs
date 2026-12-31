//! Dmail command-line tool: doctor, break-glass admin recovery, backup
//! restore, and update status/check/apply helpers.

use std::{io::BufRead, path::PathBuf, process::ExitCode};

use dmail_server::{
    MasterKey, UpdateSettings, connect_database, decrypt_stalwart_backup_directory,
    doctor::{DoctorContext, DoctorSettings, render_doctor_text, run_doctor},
    parse_backup_key,
    recovery::{
        RecoverableAdmin, disable_admin_totp, list_admins, reset_admin_password, unlock_admin,
    },
    restore_sqlite_snapshot_with_key, snapshot_sqlite_database,
    stalwart::StalwartClient,
    updates::{UpdateCheckOutcome, cli_apply, cli_check, cli_status, render_status_text},
    verify_backup_path,
};

const USAGE: &str = "\
Dmail command-line tool

Usage:
  dmail doctor [--json]
  dmail admin list [--json]
  dmail admin reset-password --email EMAIL [--password-stdin]
  dmail admin disable-2fa --email EMAIL
  dmail admin unlock --email EMAIL
  dmail backup restore-sqlite --from PATH [--database PATH] [--force] [--key-file PATH]
  dmail backup verify --from PATH [--key-file PATH] [--json]
  dmail backup decrypt-stalwart --from DIR --output DIR [--key-file PATH]
  dmail backup snapshot-sqlite --output PATH [--database PATH]
  dmail update status [--json]
  dmail update check [--json]
  dmail update apply [--json]

Commands:
  doctor    Run non-destructive health checks and print a report.
            --json  Print the report as JSON.
  admin     Local break-glass recovery for Dmail administrator accounts.
            Uses only the Dmail SQLite database; no Stalwart API is called.
            list             List administrator accounts.
            reset-password   Reset a password, activate the account, clear lockout,
                             and revoke active sessions. Generates a temporary password
                             unless --password-stdin is provided.
            disable-2fa      Clear TOTP, delete recovery codes, clear lockout, and
                             revoke active sessions. The admin must enroll TOTP again.
            unlock           Clear a login lockout without changing password or 2FA.
  backup    Backup recovery helpers. Stop Dmail before restoring.
            restore-sqlite   Validate a Dmail SQLite snapshot (decrypting a DMENC1 file
                             when a backup encryption key is supplied), then replace the
                             target database. Refuses to overwrite an existing database
                             unless --force is supplied. --database defaults to
                             DMAIL_DATABASE_PATH, or data/dmail.db.
            verify           Validate a Dmail SQLite snapshot file or Stalwart backup
                             directory (including encrypted DMENC1 artifacts) without
                             touching live data. --json prints a machine-readable result.
            decrypt-stalwart Decrypt a Stalwart backup directory whose files were encrypted
                             by Dmail into an empty --output directory.
            snapshot-sqlite  Create a consistent VACUUM INTO snapshot of the Dmail
                             database at --output (must not already exist; mode 0600).
  update    Stable release update checks and updater requests.
            status           Show update policy, cached release, updater status, and history.
            check            Check the official GitHub repository for a newer stable release.
            apply            Ask the host-side dmail-updater to install the verified release.
                             --json prints the result as JSON; without dmail-updater installed,
                             use the manual update instructions in the dashboard/status output.

Environment:
  DMAIL_DATABASE_PATH       SQLite database path (default: data/dmail.db)
  DMAIL_BACKUP_DIR          Shared backup directory (default: data/backups in local runs)
  DMAIL_BACKUP_ENCRYPTION_KEY  64-hex backup encryption key (alternative to --key-file)
  DMAIL_STALWART_URL        Stalwart management API base URL
  DMAIL_STALWART_TOKEN      Stalwart management API token
  DMAIL_MAIL_HOSTNAME       Public mail hostname (default: mail.<domain>)
  DMAIL_DOCTOR_DNS_SERVER   DNS resolver override (IP or IP:port)
  DMAIL_UPDATER_SOCKET      Host-side updater Unix socket (default: /run/dmail-updater/updater.sock)
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("doctor") => run_doctor_command(&args[1..]).await,
        Some("admin") => run_admin_command(&args[1..]).await,
        Some("backup") => run_backup_command(&args[1..]).await,
        Some("update") => run_update_command(&args[1..]).await,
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

struct AdminArguments {
    email: Option<String>,
    password_stdin: bool,
    json: bool,
}

fn parse_admin_arguments(
    args: &[String],
    allow_email: bool,
    allow_password_stdin: bool,
    allow_json: bool,
) -> Result<AdminArguments, String> {
    let mut parsed = AdminArguments {
        email: None,
        password_stdin: false,
        json: false,
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--email" if allow_email => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "--email requires a value.".to_owned())?;
                if parsed.email.is_some() {
                    return Err("--email can only be provided once.".to_owned());
                }
                parsed.email = Some(value.clone());
            }
            "--password-stdin" if allow_password_stdin => parsed.password_stdin = true,
            "--json" if allow_json => parsed.json = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("Unknown argument `{other}`.")),
        }
        index += 1;
    }
    if allow_email
        && parsed
            .email
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
    {
        return Err("--email is required.".to_owned());
    }
    Ok(parsed)
}

fn read_password_from_stdin() -> Result<String, String> {
    let mut line = String::new();
    let read = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| format!("Could not read password from stdin: {error}"))?;
    if read == 0 {
        return Err("No password was provided on stdin.".to_owned());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("The password read from stdin is empty.".to_owned());
    }
    Ok(line)
}

async fn run_admin_command(args: &[String]) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        eprintln!("Missing admin subcommand.\n\n{USAGE}");
        return ExitCode::from(2);
    };
    if matches!(subcommand, "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let config = match subcommand {
        "list" => parse_admin_arguments(&args[1..], false, false, true),
        "reset-password" => parse_admin_arguments(&args[1..], true, true, false),
        "disable-2fa" => parse_admin_arguments(&args[1..], true, false, false),
        "unlock" => parse_admin_arguments(&args[1..], true, false, false),
        other => {
            eprintln!("Unknown admin subcommand `{other}`.\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let config = match config {
        Ok(config) => config,
        Err(message) if message.is_empty() => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("{message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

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

    let exit = match subcommand {
        "list" => match list_admins(&pool).await {
            Ok(admins) => {
                if config.json {
                    match serde_json::to_string_pretty(&admins) {
                        Ok(text) => println!("{text}"),
                        Err(error) => {
                            eprintln!("Could not serialize administrator list: {error}");
                            let _ = pool.close().await;
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    print_admin_table(&admins);
                }
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        },
        "reset-password" => {
            let password = if config.password_stdin {
                match read_password_from_stdin() {
                    Ok(password) => Some(password),
                    Err(message) => {
                        eprintln!("{message}");
                        let _ = pool.close().await;
                        return ExitCode::from(2);
                    }
                }
            } else {
                None
            };
            match reset_admin_password(
                &pool,
                config.email.as_deref().unwrap_or_default(),
                password.as_deref(),
            )
            .await
            {
                Ok(outcome) => {
                    println!(
                        "Password reset for {} ({}); cleared login lockout and revoked {} active admin session(s).",
                        outcome.email, outcome.name, outcome.sessions_revoked
                    );
                    if let Some(password) = outcome.generated_password {
                        println!();
                        println!("Temporary password (shown once; change it after signing in):");
                        println!("{password}");
                    }
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::from(1)
                }
            }
        }
        "disable-2fa" => {
            match disable_admin_totp(&pool, config.email.as_deref().unwrap_or_default()).await {
                Ok(outcome) => {
                    println!(
                        "Two-factor authentication disabled for {} ({}); removed {} recovery code(s), cleared login lockout, and revoked {} active admin session(s).",
                        outcome.email,
                        outcome.name,
                        outcome.recovery_codes_removed,
                        outcome.sessions_revoked
                    );
                    println!("The next sign-in will require TOTP enrollment again.");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::from(1)
                }
            }
        }
        "unlock" => match unlock_admin(&pool, config.email.as_deref().unwrap_or_default()).await {
            Ok(outcome) => {
                println!(
                    "Administrator {} ({}) unlocked; login lockout cleared.",
                    outcome.email, outcome.name
                );
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        },
        _ => unreachable!("admin subcommands are validated above"),
    };
    pool.close().await;
    exit
}

fn print_admin_table(admins: &[RecoverableAdmin]) {
    println!("ID\tEMAIL\tNAME\tROLE\tACTIVE\t2FA\tLOCKED");
    for admin in admins {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            admin.id,
            admin.email,
            admin.name,
            admin.role,
            if admin.active { "yes" } else { "no" },
            if admin.totp_enabled {
                "enabled"
            } else {
                "disabled"
            },
            if admin.locked { "yes" } else { "no" }
        );
    }
}

fn load_backup_key(path: Option<&std::path::Path>) -> Result<Option<[u8; 32]>, String> {
    let raw = match path {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|error| format!("Could not read key file {}: {error}", path.display()))?,
        ),
        None => std::env::var("DMAIL_BACKUP_ENCRYPTION_KEY").ok(),
    };
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    parse_backup_key(&raw).map(Some)
}

async fn run_backup_command(args: &[String]) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        eprintln!("Missing backup subcommand.\n\n{USAGE}");
        return ExitCode::from(2);
    };
    if matches!(subcommand, "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !matches!(
        subcommand,
        "restore-sqlite" | "snapshot-sqlite" | "decrypt-stalwart" | "verify"
    ) {
        eprintln!("Unknown backup subcommand `{subcommand}`.\n\n{USAGE}");
        return ExitCode::from(2);
    }

    let mut from: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut database: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut force = false;
    let mut json = false;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--from" if matches!(subcommand, "restore-sqlite" | "decrypt-stalwart" | "verify") => {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("--from requires a path.\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                if from.is_some() {
                    eprintln!("--from can only be provided once.");
                    return ExitCode::from(2);
                }
                from = Some(PathBuf::from(value));
            }
            "--output" if matches!(subcommand, "snapshot-sqlite" | "decrypt-stalwart") => {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("--output requires a path.\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                if output.is_some() {
                    eprintln!("--output can only be provided once.");
                    return ExitCode::from(2);
                }
                output = Some(PathBuf::from(value));
            }
            "--database" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("--database requires a path.\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                if database.is_some() {
                    eprintln!("--database can only be provided once.");
                    return ExitCode::from(2);
                }
                database = Some(PathBuf::from(value));
            }
            "--key-file"
                if matches!(subcommand, "restore-sqlite" | "decrypt-stalwart" | "verify") =>
            {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("--key-file requires a path.\n\n{USAGE}");
                    return ExitCode::from(2);
                };
                if key_file.is_some() {
                    eprintln!("--key-file can only be provided once.");
                    return ExitCode::from(2);
                }
                key_file = Some(PathBuf::from(value));
            }
            "--force" if subcommand == "restore-sqlite" => force = true,
            "--json" if subcommand == "verify" => json = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument `{other}`.\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }
    let database = database.unwrap_or_else(|| {
        std::env::var("DMAIL_DATABASE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("data/dmail.db"))
    });

    if subcommand == "snapshot-sqlite" {
        let Some(output) = output else {
            eprintln!("--output is required.\n\n{USAGE}");
            return ExitCode::from(2);
        };
        return match snapshot_sqlite_database(&database, &output).await {
            Ok(bytes) => {
                println!(
                    "Created Dmail SQLite snapshot {} from {} ({bytes} bytes).",
                    output.display(),
                    database.display()
                );
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        };
    }

    let Some(from) = from else {
        eprintln!("--from is required.\n\n{USAGE}");
        return ExitCode::from(2);
    };
    if subcommand == "verify" {
        let key = match load_backup_key(key_file.as_deref()) {
            Ok(key) => key,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match verify_backup_path(&from, key.as_ref()).await {
            Ok(result) => {
                if json {
                    match serde_json::to_string_pretty(&result) {
                        Ok(text) => println!("{text}"),
                        Err(error) => {
                            eprintln!("Could not serialize backup verification: {error}");
                            return ExitCode::from(1);
                        }
                    }
                } else {
                    println!(
                        "Verified {} backup {} ({} files, {} bytes, {}). {}",
                        result.kind,
                        result.source,
                        result.files,
                        result.bytes,
                        if result.encrypted {
                            "encrypted"
                        } else {
                            "unencrypted"
                        },
                        result.detail
                    );
                }
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        };
    }

    if subcommand == "decrypt-stalwart" {
        let Some(output) = output else {
            eprintln!("--output is required.\n\n{USAGE}");
            return ExitCode::from(2);
        };
        let key = match load_backup_key(key_file.as_deref()) {
            Ok(Some(key)) => key,
            Ok(None) => {
                eprintln!(
                    "decrypt-stalwart requires --key-file PATH or DMAIL_BACKUP_ENCRYPTION_KEY."
                );
                return ExitCode::from(2);
            }
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(2);
            }
        };
        return match decrypt_stalwart_backup_directory(&from, &output, &key).await {
            Ok((bytes, files)) => {
                println!(
                    "Decrypted {files} files from {} into {} ({bytes} bytes).",
                    from.display(),
                    output.display()
                );
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        };
    }

    let key = match load_backup_key(key_file.as_deref()) {
        Ok(key) => key,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    match restore_sqlite_snapshot_with_key(&from, &database, force, key.as_ref()).await {
        Ok(bytes) => {
            println!(
                "Restored Dmail SQLite database {} from {} ({bytes} bytes).",
                database.display(),
                from.display()
            );
            println!("Start Dmail and verify the admin login and backup history.");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

async fn run_update_command(args: &[String]) -> ExitCode {
    let Some(subcommand) = args.first().map(String::as_str) else {
        eprintln!("Missing update subcommand.\n\n{USAGE}");
        return ExitCode::from(2);
    };
    if matches!(subcommand, "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if !matches!(subcommand, "status" | "check" | "apply") {
        eprintln!("Unknown update subcommand `{subcommand}`.\n\n{USAGE}");
        return ExitCode::from(2);
    }
    let mut json = false;
    for arg in &args[1..] {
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
    let settings = UpdateSettings::from_env();
    let exit = match subcommand {
        "status" => match cli_status(&pool, &settings).await {
            Ok(dashboard) => {
                if json {
                    match serde_json::to_string_pretty(&dashboard) {
                        Ok(text) => println!("{text}"),
                        Err(error) => {
                            eprintln!("Could not serialize update status: {error}");
                            let _ = pool.close().await;
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    print!("{}", render_status_text(&dashboard));
                }
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        },
        "check" => match cli_check(&pool, &settings).await {
            Ok((outcome, dashboard)) => {
                if json {
                    let payload = serde_json::json!({
                        "outcome": outcome,
                        "dashboard": dashboard
                    });
                    match serde_json::to_string_pretty(&payload) {
                        Ok(text) => println!("{text}"),
                        Err(error) => {
                            eprintln!("Could not serialize update check result: {error}");
                            let _ = pool.close().await;
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    println!("Check result: {}", outcome.as_str());
                    print!("{}", render_status_text(&dashboard));
                }
                if matches!(
                    outcome,
                    UpdateCheckOutcome::Success | UpdateCheckOutcome::UpToDate
                ) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        },
        "apply" => match cli_apply(&pool, &settings).await {
            Ok(dashboard) => {
                if json {
                    let payload = serde_json::json!({
                        "applied": true,
                        "dashboard": dashboard
                    });
                    match serde_json::to_string_pretty(&payload) {
                        Ok(text) => println!("{text}"),
                        Err(error) => {
                            eprintln!("Could not serialize update apply result: {error}");
                            let _ = pool.close().await;
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    println!("Update request accepted by dmail-updater.");
                    print!("{}", render_status_text(&dashboard));
                }
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(1)
            }
        },
        _ => unreachable!("update subcommands are validated above"),
    };
    pool.close().await;
    exit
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
