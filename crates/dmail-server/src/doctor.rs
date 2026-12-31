//! Dmail Doctor: non-destructive health checks for the Dmail deployment.
//!
//! Checks are read-only: DNS lookups, TCP connects, TLS certificate inspection,
//! disk/memory reads, and Stalwart management API queries. The report never
//! includes credentials, tokens, mailbox passwords, or message contents.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use sqlx::{Row, SqlitePool};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpStream, UdpSocket},
    process::Command,
    task::JoinSet,
    time::timeout,
};

use crate::{
    BUILD_COMMIT, MasterKey, VERSION,
    outbound::{OutboundMode, load_outbound},
    relay::{RelayTestConfig, test_relay_connection},
    stalwart::{Domain, StalwartClient, days_from_civil},
};

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const PORT_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

const MAIL_PORTS: [(u16, &str); 7] = [
    (25, "SMTP"),
    (587, "Submission"),
    (465, "SMTPS"),
    (143, "IMAP"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (4190, "ManageSieve"),
];

/// Settings that control Dmail Doctor behavior.
#[derive(Debug, Clone, Default)]
pub struct DoctorSettings {
    /// Hostname clients use to reach the mail server. When unset, `mail.<domain>`
    /// is checked for each domain.
    pub mail_hostname: Option<String>,
    /// Optional DNS server override (`IP` or `IP:port`), mainly for testing.
    pub dns_server: Option<String>,
}

impl DoctorSettings {
    /// Read Doctor settings from `DMAIL_MAIL_HOSTNAME` and `DMAIL_DOCTOR_DNS_SERVER`.
    pub fn from_env() -> Self {
        let read = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        Self {
            mail_hostname: read("DMAIL_MAIL_HOSTNAME"),
            dns_server: read("DMAIL_DOCTOR_DNS_SERVER"),
        }
    }
}

/// Inputs needed to run Doctor checks.
#[derive(Clone, Copy)]
pub struct DoctorContext<'a> {
    pub db: Option<&'a SqlitePool>,
    pub stalwart: Option<&'a StalwartClient>,
    pub settings: &'a DoctorSettings,
    pub master_key: Option<&'a MasterKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Error,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSummary {
    pub status: String,
    pub ok: usize,
    pub warning: usize,
    pub error: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub generated_at: String,
    pub summary: DoctorSummary,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorCheck {
    fn new(
        id: impl Into<String>,
        category: &str,
        title: impl Into<String>,
        status: CheckStatus,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            category: category.to_owned(),
            title: title.into(),
            status,
            summary: summary.into(),
            detail: None,
            remediation: None,
        }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    fn remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }
}

/// Run all non-destructive health checks.
pub async fn run_doctor(context: DoctorContext<'_>) -> DoctorReport {
    let mut checks = Vec::new();
    checks.push(DoctorCheck::new(
        "dmail.version",
        "Dmail",
        "Dmail version",
        CheckStatus::Ok,
        format!(
            "Dmail {VERSION} (build {})",
            &BUILD_COMMIT[..BUILD_COMMIT.len().min(12)]
        ),
    ));

    match context.db {
        Some(db) => match sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(db).await {
            Ok(_) => checks.push(DoctorCheck::new(
                "dmail.database",
                "Dmail",
                "SQLite database",
                CheckStatus::Ok,
                "Dmail can query its SQLite database.",
            )),
            Err(error) => {
                tracing::warn!(%error, "doctor database query failed");
                checks.push(
                    DoctorCheck::new(
                        "dmail.database",
                        "Dmail",
                        "SQLite database",
                        CheckStatus::Error,
                        "Dmail could not query its SQLite database.",
                    )
                    .detail("Check the database path, permissions, and available disk space.")
                    .remediation(
                        "Verify DMAIL_DATABASE_PATH and that /data is mounted and writable.",
                    ),
                );
            }
        },
        None => checks.push(DoctorCheck::new(
            "dmail.database",
            "Dmail",
            "SQLite database",
            CheckStatus::Skipped,
            "Database check was skipped.",
        )),
    }

    let mut domains: Vec<Domain> = Vec::new();
    match context.stalwart {
        None => checks.push(
            DoctorCheck::new(
                "stalwart.api",
                "Stalwart",
                "Stalwart management API",
                CheckStatus::Warning,
                "Stalwart management API is not configured.",
            )
            .remediation("Set DMAIL_STALWART_URL and DMAIL_STALWART_TOKEN, then restart Dmail."),
        ),
        Some(client) => {
            match client.list_domains().await {
                Ok(found) => {
                    checks.push(DoctorCheck::new(
                        "stalwart.api",
                        "Stalwart",
                        "Stalwart management API",
                        CheckStatus::Ok,
                        format!(
                            "Stalwart management API is reachable ({} domain{} configured).",
                            found.len(),
                            if found.len() == 1 { "" } else { "s" }
                        ),
                    ));
                    domains = found;
                }
                Err(error) => {
                    checks.push(
                        DoctorCheck::new(
                            "stalwart.api",
                            "Stalwart",
                            "Stalwart management API",
                            CheckStatus::Error,
                            "Dmail could not query the Stalwart management API.",
                        )
                        .detail(error.to_string())
                        .remediation(
                            "Verify DMAIL_STALWART_URL, DMAIL_STALWART_TOKEN, and that the Stalwart service is running.",
                        ),
                    );
                }
            }

            match client.server_time().await {
                Ok(server_time) => {
                    let skew = clock_skew_seconds(SystemTime::now(), server_time);
                    if skew.abs() > 120 {
                        checks.push(
                            DoctorCheck::new(
                                "time.clock",
                                "Time",
                                "System clock",
                                CheckStatus::Warning,
                                format!(
                                    "Dmail and Stalwart clocks differ by {} seconds.",
                                    skew.abs()
                                ),
                            )
                            .detail("Mail delivery and TLS validation can fail when clocks drift.")
                            .remediation(
                                "Enable time synchronization (systemd-timesyncd, chrony, or NTP) on the host.",
                            ),
                        );
                    } else {
                        checks.push(DoctorCheck::new(
                            "time.clock",
                            "Time",
                            "System clock",
                            CheckStatus::Ok,
                            format!(
                                "Dmail and Stalwart clocks match within {} seconds.",
                                skew.abs()
                            ),
                        ));
                    }
                }
                Err(error) => checks.push(
                    DoctorCheck::new(
                        "time.clock",
                        "Time",
                        "System clock",
                        CheckStatus::Warning,
                        "Could not compare the system clock with Stalwart.",
                    )
                    .detail(error.to_string())
                    .remediation(
                        "Verify the host clock with timedatectl or chronyc and enable NTP.",
                    ),
                ),
            }
        }
    }

    let dns = match DnsClient::from_settings(context.settings) {
        Ok(client) => {
            let servers = client
                .servers
                .iter()
                .map(|server| server.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            checks.push(DoctorCheck::new(
                "dns.resolver",
                "DNS",
                "DNS resolver",
                CheckStatus::Ok,
                format!("Using DNS resolver: {servers}"),
            ));
            Some(client)
        }
        Err(message) => {
            checks.push(
                DoctorCheck::new(
                    "dns.resolver",
                    "DNS",
                    "DNS resolver",
                    CheckStatus::Error,
                    "No usable DNS resolver is configured.",
                )
                .detail(message)
                .remediation("Check /etc/resolv.conf or set DMAIL_DOCTOR_DNS_SERVER."),
            );
            None
        }
    };

    let mut unique_hosts: BTreeSet<String> = BTreeSet::new();
    if let Some(dns) = &dns {
        if domains.is_empty() && context.stalwart.is_some() {
            checks.push(DoctorCheck::new(
                "dns.domains",
                "DNS",
                "Domain checks",
                CheckStatus::Warning,
                "No domains are configured in Stalwart, so DNS checks were skipped.",
            ));
        } else if !domains.is_empty() {
            let mut domain_tasks = JoinSet::new();
            for (index, domain) in domains.iter().cloned().enumerate() {
                let dns = dns.clone();
                let mail_hostname = context.settings.mail_hostname.clone();
                let host = mail_hostname
                    .clone()
                    .unwrap_or_else(|| format!("mail.{}", domain.name));
                unique_hosts.insert(host);
                domain_tasks.spawn(async move {
                    (
                        index,
                        run_domain_checks(&dns, &domain, &mail_hostname).await,
                    )
                });
            }
            let mut domain_results = Vec::new();
            while let Some(result) = domain_tasks.join_next().await {
                match result {
                    Ok(result) => domain_results.push(result),
                    Err(error) => {
                        tracing::warn!(%error, "doctor domain task failed");
                    }
                }
            }
            domain_results.sort_by_key(|(index, _)| *index);
            for (_, domain_checks) in domain_results {
                checks.extend(domain_checks);
            }
        }

        if !unique_hosts.is_empty() {
            let mut host_tasks = JoinSet::new();
            for host in unique_hosts {
                let dns = dns.clone();
                host_tasks.spawn(async move { run_host_checks(&dns, &host).await });
            }
            let mut host_results = Vec::new();
            while let Some(result) = host_tasks.join_next().await {
                match result {
                    Ok(host_checks) => host_results.push(host_checks),
                    Err(error) => tracing::warn!(%error, "doctor host task failed"),
                }
            }
            // Tasks can finish in any order; sort so the report is stable.
            host_results.sort_by(|left, right| {
                left.first()
                    .map(|check| check.id.as_str())
                    .cmp(&right.first().map(|check| check.id.as_str()))
            });
            for host_checks in host_results {
                checks.extend(host_checks);
            }
        }
    }

    checks.push(check_relay(context).await);
    checks.push(check_disk().await);
    checks.push(check_memory());
    checks.push(check_backup_health(context.db).await);
    checks.push(check_database_integrity(context.db).await);
    checks.push(check_queue(context.stalwart, context.db).await);
    checks.push(check_update_status(context.db).await);

    let summary = summarize_checks(&checks);

    DoctorReport {
        generated_at: format_rfc3339(SystemTime::now()),
        summary,
        checks,
    }
}

/// Summarize check statuses using the same severity ordering as Doctor.
pub fn summarize_checks(checks: &[DoctorCheck]) -> DoctorSummary {
    let mut summary = DoctorSummary {
        status: "ok".to_owned(),
        ok: 0,
        warning: 0,
        error: 0,
        skipped: 0,
    };
    for check in checks {
        match check.status {
            CheckStatus::Ok => summary.ok += 1,
            CheckStatus::Warning => summary.warning += 1,
            CheckStatus::Error => summary.error += 1,
            CheckStatus::Skipped => summary.skipped += 1,
        }
    }
    if summary.error > 0 {
        summary.status = "error".to_owned();
    } else if summary.warning > 0 {
        summary.status = "warning".to_owned();
    }
    summary
}

/// Run the full public-DNS checklist for one domain using Doctor's resolver
/// configuration: MX, SPF, DMARC, DKIM, mail host A/AAAA, IPv4/IPv6 PTR,
/// autoconfig/autodiscover CNAMEs, and client SRV records.
pub async fn check_domain_dns(
    domain: &Domain,
    settings: &DoctorSettings,
) -> Result<Vec<DoctorCheck>, String> {
    let dns = DnsClient::from_settings(settings)?;
    let mut checks = run_domain_checks(&dns, domain, &settings.mail_hostname).await;
    let expected_host = settings
        .mail_hostname
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("mail.{}", domain.name));
    checks.extend(run_domain_dns_checklist(&dns, domain, &expected_host).await);
    Ok(checks)
}

async fn run_domain_dns_checklist(
    dns: &DnsClient,
    domain: &Domain,
    expected_host: &str,
) -> Vec<DoctorCheck> {
    let (ips4, ips6, lookup_errors) = lookup_host_addresses(dns, expected_host).await;
    let v4_ips: Vec<IpAddr> = ips4.iter().copied().map(IpAddr::V4).collect();
    let v6_ips: Vec<IpAddr> = ips6.iter().copied().map(IpAddr::V6).collect();

    let autoconfig_name = format!("autoconfig.{}", domain.name);
    let autodiscover_name = format!("autodiscover.{}", domain.name);
    let (autoconfig, autodiscover) = tokio::join!(
        check_cname(dns, &autoconfig_name, expected_host, "autoconfig CNAME"),
        check_cname(dns, &autodiscover_name, expected_host, "autodiscover CNAME")
    );
    let (imap, imaps, submission, submissions, smtps, autodiscover_srv) = tokio::join!(
        check_srv(dns, &domain.name, "imap", "_imap._tcp", 143, expected_host),
        check_srv(
            dns,
            &domain.name,
            "imaps",
            "_imaps._tcp",
            993,
            expected_host
        ),
        check_srv(
            dns,
            &domain.name,
            "submission",
            "_submission._tcp",
            587,
            expected_host,
        ),
        check_srv(
            dns,
            &domain.name,
            "submissions",
            "_submissions._tcp",
            465,
            expected_host,
        ),
        check_srv(
            dns,
            &domain.name,
            "smtps",
            "_smtps._tcp",
            465,
            expected_host,
        ),
        check_srv(
            dns,
            &domain.name,
            "autodiscover",
            "_autodiscover._tcp",
            443,
            expected_host,
        )
    );

    vec![
        host_address_check(expected_host, &ips4, &ips6, &lookup_errors),
        check_ptr(dns, expected_host, &v4_ips, false).await,
        check_ptr(dns, expected_host, &v6_ips, true).await,
        autoconfig,
        autodiscover,
        imap,
        imaps,
        submission,
        submissions,
        smtps,
        autodiscover_srv,
    ]
}

async fn check_cname(
    dns: &DnsClient,
    name: &str,
    expected_target: &str,
    purpose: &str,
) -> DoctorCheck {
    let id = format!("dns.cname.{name}");
    let title = format!("{purpose} for {name}");
    match dns.lookup(name, TYPE_CNAME).await {
        Ok(records) => {
            let targets: Vec<String> = records
                .iter()
                .filter_map(|record| match record {
                    DnsRecord::Cname(target) => {
                        Some(target.trim_end_matches('.').to_ascii_lowercase())
                    }
                    _ => None,
                })
                .collect();
            if targets.is_empty() {
                DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Warning,
                    format!("No CNAME record was found for {name}."),
                )
                .remediation(format!(
                    "Publish a CNAME record {name} -> {expected_target} (or use the equivalent path on {expected_target})."
                ))
            } else if targets
                .iter()
                .any(|target| target.eq_ignore_ascii_case(expected_target))
            {
                DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Ok,
                    format!("CNAME points to {}.", targets.join(", ")),
                )
            } else {
                DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Warning,
                    format!(
                        "CNAME points to {}, not the expected host {}.",
                        targets.join(", "),
                        expected_target
                    ),
                )
                .remediation(format!(
                    "Point {name} at {expected_target} with a DNS-only CNAME record."
                ))
            }
        }
        Err(error) => DoctorCheck::new(
            id,
            "DNS",
            title,
            CheckStatus::Warning,
            "CNAME lookup failed.",
        )
        .detail(error)
        .remediation("Check DNS resolution and the domain's public DNS zone."),
    }
}

async fn check_srv(
    dns: &DnsClient,
    domain: &str,
    service: &str,
    owner: &str,
    expected_port: u16,
    expected_target: &str,
) -> DoctorCheck {
    let name = format!("{owner}.{domain}");
    let id = format!("dns.srv.{service}.{domain}");
    let title = format!("SRV record for {name}");
    match dns.lookup(&name, TYPE_SRV).await {
        Ok(records) => {
            let entries: Vec<(u16, String)> = records
                .iter()
                .filter_map(|record| match record {
                    DnsRecord::Srv { port, target, .. } => {
                        Some((*port, target.trim_end_matches('.').to_ascii_lowercase()))
                    }
                    _ => None,
                })
                .collect();
            if entries.is_empty() {
                DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Warning,
                    format!("No SRV record was found for {name}."),
                )
                .remediation(format!(
                    "Optional but recommended: publish {name}. IN SRV 0 1 {expected_port} {expected_target}."
                ))
            } else if entries.iter().any(|(port, target)| {
                *port == expected_port && target.eq_ignore_ascii_case(expected_target)
            }) {
                let summaries: Vec<String> = entries
                    .iter()
                    .map(|(port, target)| format!("{target}:{port}"))
                    .collect();
                DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Ok,
                    format!("SRV points to {}.", summaries.join(", ")),
                )
            } else {
                let summaries: Vec<String> = entries
                    .iter()
                    .map(|(port, target)| format!("{target}:{port}"))
                    .collect();
                DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Warning,
                    format!(
                        "SRV points to {}, not the expected {}:{}.",
                        summaries.join(", "),
                        expected_target,
                        expected_port
                    ),
                )
                .remediation(format!(
                    "Publish {name}. IN SRV 0 1 {expected_port} {expected_target}."
                ))
            }
        }
        Err(error) => {
            DoctorCheck::new(id, "DNS", title, CheckStatus::Warning, "SRV lookup failed.")
                .detail(error)
                .remediation("Check DNS resolution and the domain's public DNS zone.")
        }
    }
}

fn clock_skew_seconds(now: SystemTime, other: SystemTime) -> i64 {
    match now.duration_since(other) {
        Ok(duration) => duration.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    }
}

async fn run_domain_checks(
    dns: &DnsClient,
    domain: &Domain,
    mail_hostname: &Option<String>,
) -> Vec<DoctorCheck> {
    let expected_host = mail_hostname
        .clone()
        .unwrap_or_else(|| format!("mail.{}", domain.name));
    let domain_name = domain.name.clone();
    let dmarc_name = format!("_dmarc.{domain_name}");
    let dkim_selectors = extract_dkim_selectors(domain.dns_zone_file.as_deref());

    let (mx_result, spf_result, dmarc_result, dkim_results) = tokio::join!(
        dns.lookup(&domain_name, TYPE_MX),
        dns.lookup(&domain_name, TYPE_TXT),
        dns.lookup(&dmarc_name, TYPE_TXT),
        lookup_dkim_records(dns, &dkim_selectors)
    );

    let mut checks = Vec::new();

    checks.push(match mx_result {
        Ok(records) => {
            let exchanges: Vec<String> = records
                .iter()
                .filter_map(|record| match record {
                    DnsRecord::Mx { exchange, .. } => {
                        Some(exchange.trim_end_matches('.').to_ascii_lowercase())
                    }
                    _ => None,
                })
                .collect();
            if exchanges.is_empty() {
                DoctorCheck::new(
                    format!("dns.mx.{}", domain.name),
                    "DNS",
                    format!("MX records for {}", domain.name),
                    CheckStatus::Warning,
                    "No MX records were found.",
                )
                .remediation(format!(
                    "Publish an MX record pointing to {} (or your inbound mail host).",
                    expected_host
                ))
            } else if exchanges
                .iter()
                .any(|exchange| exchange.eq_ignore_ascii_case(&expected_host))
            {
                DoctorCheck::new(
                    format!("dns.mx.{}", domain.name),
                    "DNS",
                    format!("MX records for {}", domain.name),
                    CheckStatus::Ok,
                    format!("MX points to {}.", exchanges.join(", ")),
                )
            } else {
                DoctorCheck::new(
                    format!("dns.mx.{}", domain.name),
                    "DNS",
                    format!("MX records for {}", domain.name),
                    CheckStatus::Warning,
                    format!(
                        "MX points to {}, not the expected host {}.",
                        exchanges.join(", "),
                        expected_host
                    ),
                )
                .remediation(format!(
                    "Set the MX record to {} with preference 10.",
                    expected_host
                ))
            }
        }
        Err(error) => DoctorCheck::new(
            format!("dns.mx.{}", domain.name),
            "DNS",
            format!("MX records for {}", domain.name),
            CheckStatus::Warning,
            "MX lookup failed.",
        )
        .detail(error)
        .remediation("Check DNS resolution and the domain's public DNS zone."),
    });

    checks.push(check_txt_policy(
        &spf_result,
        format!("dns.spf.{}", domain.name),
        format!("SPF record for {}", domain.name),
        "v=spf1",
        "Publish a TXT record such as `v=spf1 mx -all` at the domain apex.",
    ));
    checks.push(check_txt_policy(
        &dmarc_result,
        format!("dns.dmarc.{}", domain.name),
        format!("DMARC record for {}", domain.name),
        "v=dmarc1",
        format!(
            "Publish a TXT record at {} such as `v=DMARC1; p=reject; rua=mailto:postmaster@{}`.",
            dmarc_name, domain.name
        ),
    ));

    let dkim_check = if dkim_selectors.is_empty() {
        DoctorCheck::new(
            format!("dns.dkim.{}", domain.name),
            "DNS",
            format!("DKIM record for {}", domain.name),
            CheckStatus::Warning,
            "Stalwart did not publish a DKIM record in this domain's DNS zone.",
        )
        .remediation(
            "Generate a DKIM key for the domain in Stalwart, then publish the selector TXT record.",
        )
    } else {
        match dkim_results {
            Ok(results) => {
                let missing: Vec<String> = results
                    .iter()
                    .filter(|(_, present)| !present)
                    .map(|(selector, _)| selector.clone())
                    .collect();
                if missing.is_empty() {
                    DoctorCheck::new(
                        format!("dns.dkim.{}", domain.name),
                        "DNS",
                        format!("DKIM record for {}", domain.name),
                        CheckStatus::Ok,
                        format!(
                            "DKIM selector{} {} found in public DNS.",
                            if dkim_selectors.len() == 1 { "" } else { "s" },
                            dkim_selectors.join(", ")
                        ),
                    )
                } else {
                    DoctorCheck::new(
                        format!("dns.dkim.{}", domain.name),
                        "DNS",
                        format!("DKIM record for {}", domain.name),
                        CheckStatus::Warning,
                        format!("DKIM TXT record missing for: {}.", missing.join(", ")),
                    )
                    .remediation(
                        "Publish the DKIM TXT record from Stalwart's zone at the selector name shown in DNS records.",
                    )
                }
            }
            Err(error) => DoctorCheck::new(
                format!("dns.dkim.{}", domain.name),
                "DNS",
                format!("DKIM record for {}", domain.name),
                CheckStatus::Warning,
                "DKIM lookup failed.",
            )
            .detail(error)
            .remediation("Check DNS resolution and publish the DKIM selector TXT record."),
        }
    };
    checks.push(dkim_check);
    checks
}

fn check_txt_policy(
    result: &Result<Vec<DnsRecord>, String>,
    id: String,
    title: String,
    prefix: &str,
    remediation: impl Into<String>,
) -> DoctorCheck {
    match result {
        Ok(records) => {
            let found = records.iter().find_map(|record| match record {
                DnsRecord::Txt(text)
                    if text.trim_start().to_ascii_lowercase().starts_with(prefix) =>
                {
                    Some(text.clone())
                }
                _ => None,
            });
            match found {
                Some(text) => {
                    let summary: String = text.chars().take(180).collect();
                    DoctorCheck::new(id, "DNS", title, CheckStatus::Ok, summary)
                }
                None => DoctorCheck::new(
                    id,
                    "DNS",
                    title,
                    CheckStatus::Warning,
                    format!("No {} record was found in public DNS.", prefix),
                )
                .remediation(remediation),
            }
        }
        Err(error) => {
            DoctorCheck::new(id, "DNS", title, CheckStatus::Warning, "TXT lookup failed.")
                .detail(error)
                .remediation("Check DNS resolution and the domain's public DNS zone.")
        }
    }
}

fn extract_dkim_selectors(zone_file: Option<&str>) -> Vec<String> {
    let mut selectors = Vec::new();
    for line in zone_file.unwrap_or_default().lines() {
        let line = line.trim();
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        let lower_name = name.trim_end_matches('.').to_ascii_lowercase();
        if lower_name.contains("._domainkey.")
            && line.to_ascii_uppercase().contains(" IN TXT ")
            && !selectors.contains(&lower_name)
        {
            selectors.push(lower_name);
        }
    }
    selectors
}

async fn lookup_dkim_records(
    dns: &DnsClient,
    selectors: &[String],
) -> Result<Vec<(String, bool)>, String> {
    let mut results = Vec::new();
    for selector in selectors {
        let records = dns.lookup(selector, TYPE_TXT).await?;
        let present = records.iter().any(|record| match record {
            DnsRecord::Txt(text) => {
                let lower = text.to_ascii_lowercase();
                lower.contains("v=dkim1") || lower.contains("k=")
            }
            _ => false,
        });
        results.push((selector.clone(), present));
    }
    Ok(results)
}

async fn lookup_host_addresses(
    dns: &DnsClient,
    host: &str,
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>, Vec<String>) {
    let (a_result, aaaa_result) =
        tokio::join!(dns.lookup(host, TYPE_A), dns.lookup(host, TYPE_AAAA));
    let mut ips4 = Vec::new();
    let mut ips6 = Vec::new();
    let mut lookup_errors = Vec::new();

    match a_result {
        Ok(records) => {
            for record in records {
                if let DnsRecord::A(ip) = record {
                    ips4.push(ip);
                }
            }
        }
        Err(error) => lookup_errors.push(format!("A lookup: {error}")),
    }
    match aaaa_result {
        Ok(records) => {
            for record in records {
                if let DnsRecord::Aaaa(ip) = record {
                    ips6.push(ip);
                }
            }
        }
        Err(error) => lookup_errors.push(format!("AAAA lookup: {error}")),
    }
    ips4.sort();
    ips4.dedup();
    ips6.sort();
    ips6.dedup();
    (ips4, ips6, lookup_errors)
}

fn host_address_check(
    host: &str,
    ips4: &[Ipv4Addr],
    ips6: &[Ipv6Addr],
    lookup_errors: &[String],
) -> DoctorCheck {
    if ips4.is_empty() && ips6.is_empty() {
        if lookup_errors.len() == 2 {
            DoctorCheck::new(
                format!("dns.host.{host}"),
                "DNS",
                format!("A/AAAA records for {host}"),
                CheckStatus::Error,
                "DNS lookups for the mail hostname failed.",
            )
            .detail(lookup_errors.join("; "))
            .remediation(format!(
                "Publish A and/or AAAA records for {host} pointing to this server."
            ))
        } else {
            DoctorCheck::new(
                format!("dns.host.{host}"),
                "DNS",
                format!("A/AAAA records for {host}"),
                CheckStatus::Warning,
                "No A or AAAA records were found for the mail hostname.",
            )
            .remediation(format!(
                "Publish an A record (and AAAA if IPv6 is used) for {host} pointing to this server's public IP."
            ))
        }
    } else {
        let mut parts = Vec::new();
        if !ips4.is_empty() {
            parts.push(format!(
                "A: {}",
                ips4.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !ips6.is_empty() {
            parts.push(format!(
                "AAAA: {}",
                ips6.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let mut check = DoctorCheck::new(
            format!("dns.host.{host}"),
            "DNS",
            format!("A/AAAA records for {host}"),
            CheckStatus::Ok,
            parts.join("; "),
        );
        if !lookup_errors.is_empty() {
            check = check.detail(lookup_errors.join("; "));
        }
        check
    }
}

async fn run_host_checks(dns: &DnsClient, host: &str) -> Vec<DoctorCheck> {
    let (ips4, ips6, lookup_errors) = lookup_host_addresses(dns, host).await;
    let host_check = host_address_check(host, &ips4, &ips6, &lookup_errors);

    let (ports, tls) = tokio::join!(
        check_ports(host, &ips4, &ips6),
        check_tls(host, &ips4, &ips6)
    );

    let v4_ips: Vec<IpAddr> = ips4.iter().copied().map(IpAddr::V4).collect();
    let v6_ips: Vec<IpAddr> = ips6.iter().copied().map(IpAddr::V6).collect();
    vec![
        host_check,
        check_ptr(dns, host, &v4_ips, false).await,
        check_ptr(dns, host, &v6_ips, true).await,
        ports,
        tls,
    ]
}

async fn check_ptr(dns: &DnsClient, host: &str, ips: &[IpAddr], ipv6: bool) -> DoctorCheck {
    let (id, title, family, restart) = if ipv6 {
        (
            format!("dns.ptr.v6.{host}"),
            format!("IPv6 PTR record for {host}"),
            "IPv6",
            "the IPv6 PTR (reverse DNS) record",
        )
    } else {
        (
            format!("dns.ptr.v4.{host}"),
            format!("IPv4 PTR record for {host}"),
            "IPv4",
            "the IPv4 PTR (reverse DNS) record",
        )
    };
    if ips.is_empty() {
        return DoctorCheck::new(
            id,
            "DNS",
            title,
            CheckStatus::Skipped,
            format!("No {family} address was found for {host}."),
        );
    }

    let expected = host.to_ascii_lowercase();
    let mut matched = Vec::new();
    let mut mismatched = Vec::new();
    let mut errors = Vec::new();
    for ip in ips.iter().take(2) {
        let reverse = match ip {
            IpAddr::V4(ip) => reverse_v4(*ip),
            IpAddr::V6(ip) => reverse_v6(*ip),
        };
        match dns.lookup(&reverse, TYPE_PTR).await {
            Ok(records) => {
                let names: Vec<String> = records
                    .iter()
                    .filter_map(|record| match record {
                        DnsRecord::Ptr(name) => Some(name.clone()),
                        _ => None,
                    })
                    .collect();
                if names.is_empty() {
                    mismatched.push(format!("{ip} has no PTR record"));
                } else if names
                    .iter()
                    .any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(&expected))
                {
                    matched.push(format!("{ip} -> {}", names.join(", ")));
                } else {
                    mismatched.push(format!("{ip} -> {}", names.join(", ")));
                }
            }
            Err(error) => errors.push(format!("{ip}: {error}")),
        }
    }

    if !errors.is_empty() {
        return DoctorCheck::new(
            id,
            "DNS",
            title,
            CheckStatus::Warning,
            format!("{family} PTR lookup failed."),
        )
        .detail(errors.join("; "))
        .remediation(format!(
            "Set {restart} for the server IP to {host} at your hosting provider."
        ));
    }
    if !mismatched.is_empty() {
        return DoctorCheck::new(
            id,
            "DNS",
            title,
            CheckStatus::Warning,
            format!(
                "{family} PTR does not match {host}: {}.",
                mismatched.join("; ")
            ),
        )
        .remediation(format!(
            "Set {restart} for the server IP to {host} at your VPS or network provider; only the IP owner can change it."
        ));
    }
    DoctorCheck::new(
        id,
        "DNS",
        title,
        CheckStatus::Ok,
        format!("{family} PTR matches {host} ({}).", matched.join("; ")),
    )
}

async fn check_ports(host: &str, ips4: &[Ipv4Addr], ips6: &[Ipv6Addr]) -> DoctorCheck {
    let ips: Vec<IpAddr> = ips4
        .iter()
        .copied()
        .map(IpAddr::V4)
        .chain(ips6.iter().copied().map(IpAddr::V6))
        .collect();
    let id = format!("mail.ports.{host}");
    let title = format!("Mail ports for {host}");
    if ips.is_empty() {
        return DoctorCheck::new(
            id,
            "Mail",
            title,
            CheckStatus::Skipped,
            "Mail port checks were skipped because the hostname did not resolve.",
        );
    }

    let mut tasks = JoinSet::new();
    for ip in ips.iter().take(2).copied() {
        for (port, _label) in MAIL_PORTS {
            tasks.spawn(async move {
                let reachable = timeout(
                    PORT_CHECK_TIMEOUT,
                    TcpStream::connect(SocketAddr::new(ip, port)),
                )
                .await
                .is_ok_and(|result| result.is_ok());
                (port, reachable)
            });
        }
    }
    let mut open: BTreeSet<u16> = BTreeSet::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok((port, reachable)) = result
            && reachable
        {
            open.insert(port);
        }
    }

    let tested = ips
        .iter()
        .take(2)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let open_list = MAIL_PORTS
        .iter()
        .filter(|(port, _)| open.contains(port))
        .map(|(port, _)| port.to_string())
        .collect::<Vec<_>>();
    let closed_list = MAIL_PORTS
        .iter()
        .filter(|(port, _)| !open.contains(port))
        .map(|(port, _)| port.to_string())
        .collect::<Vec<_>>();

    let core_ready =
        open.contains(&25) && open.contains(&465) && open.contains(&993) && open.contains(&143);
    if closed_list.is_empty() {
        DoctorCheck::new(
            id,
            "Mail",
            title,
            CheckStatus::Ok,
            format!(
                "All standard mail ports are reachable ({}).",
                open_list.join(", ")
            ),
        )
        .detail(format!("Tested against: {tested}"))
    } else if open.is_empty() {
        DoctorCheck::new(
            id,
            "Mail",
            title,
            CheckStatus::Warning,
            "No standard mail ports were reachable from Dmail.",
        )
        .detail(format!(
            "Tested against: {tested}. If Dmail runs in Docker, the container network may not hairpin to the public IP."
        ))
        .remediation(
            "Open/forward ports 25, 465, 587, 143, 993, 995, and 4190 in the firewall/router and verify the public IP.",
        )
    } else {
        let status = if core_ready {
            CheckStatus::Ok
        } else {
            CheckStatus::Warning
        };
        let mut check = DoctorCheck::new(
            id,
            "Mail",
            title,
            status,
            format!(
                "Reachable: {}. Unreachable: {}.",
                open_list.join(", "),
                closed_list.join(", ")
            ),
        )
        .detail(format!("Tested against: {tested}"));
        if !core_ready {
            check = check.remediation(
                "Open/forward ports 25, 465, 587, 143, 993, 995, and 4190 in the firewall/router and verify the public IP.",
            );
        }
        check
    }
}

async fn check_tls(host: &str, ips4: &[Ipv4Addr], ips6: &[Ipv6Addr]) -> DoctorCheck {
    let id = format!("tls.cert.{host}");
    let title = format!("TLS certificate for {host}");
    let ips: Vec<IpAddr> = ips4
        .iter()
        .copied()
        .map(IpAddr::V4)
        .chain(ips6.iter().copied().map(IpAddr::V6))
        .collect();
    if ips.is_empty() {
        return DoctorCheck::new(
            id,
            "TLS",
            title,
            CheckStatus::Skipped,
            "TLS check was skipped because the hostname did not resolve.",
        );
    }

    let mut last_error = String::new();
    for ip in ips.iter().take(2).copied() {
        match certificate_expiry(host, ip, 993).await {
            Ok(expiry) => {
                let now = SystemTime::now();
                let days_left = match expiry.duration_since(now) {
                    Ok(duration) => (duration.as_secs() / 86_400) as i64,
                    Err(error) => -((error.duration().as_secs() / 86_400) as i64),
                };
                let expires = format_rfc3339(expiry);
                if days_left < 0 {
                    return DoctorCheck::new(
                        id,
                        "TLS",
                        title,
                        CheckStatus::Error,
                        format!("Certificate for {host} expired on {expires}."),
                    )
                    .detail(format!("Checked {ip}:993."))
                    .remediation(
                        "Renew the TLS certificate and reload the mail service (or your TLS reverse proxy).",
                    );
                }
                if days_left < 7 {
                    return DoctorCheck::new(
                        id,
                        "TLS",
                        title,
                        CheckStatus::Error,
                        format!("Certificate for {host} expires in {days_left} days ({expires})."),
                    )
                    .detail(format!("Checked {ip}:993."))
                    .remediation("Renew the TLS certificate now and confirm automatic renewal.");
                }
                if days_left < 30 {
                    return DoctorCheck::new(
                        id,
                        "TLS",
                        title,
                        CheckStatus::Warning,
                        format!("Certificate for {host} expires in {days_left} days ({expires})."),
                    )
                    .detail(format!("Checked {ip}:993."))
                    .remediation("Renew the TLS certificate and confirm automatic renewal.");
                }
                return DoctorCheck::new(
                    id,
                    "TLS",
                    title,
                    CheckStatus::Ok,
                    format!(
                        "Certificate for {host} is valid for {days_left} more days (expires {expires})."
                    ),
                )
                .detail(format!("Checked {ip}:993."));
            }
            Err(error) => last_error = error,
        }
    }

    DoctorCheck::new(
        id,
        "TLS",
        title,
        CheckStatus::Warning,
        format!("Could not inspect the TLS certificate on {host}:993."),
    )
    .detail(last_error)
    .remediation(
        "Verify that SMTPS/IMAPS are listening, a certificate is installed in Stalwart or a TLS proxy, and port 993 is reachable.",
    )
}

/// Inspect the TLS certificate on port 993 for a hostname and return the whole
/// days remaining until expiry (negative when already expired).
pub(crate) async fn certificate_expiry_days(host: &str) -> Result<(i64, SystemTime), String> {
    let addresses = timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, 993_u16)),
    )
    .await
    .map_err(|_| "hostname resolution timed out".to_owned())?
    .map_err(|error| format!("hostname resolution failed: {error}"))?;
    let mut last_error = "hostname did not resolve".to_owned();
    for address in addresses.take(2) {
        match certificate_expiry(host, address.ip(), 993).await {
            Ok(expiry) => {
                let now = SystemTime::now();
                let days = match expiry.duration_since(now) {
                    Ok(duration) => (duration.as_secs() / 86_400) as i64,
                    Err(error) => -((error.duration().as_secs() / 86_400) as i64),
                };
                return Ok((days, expiry));
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

async fn certificate_expiry(host: &str, ip: IpAddr, port: u16) -> Result<SystemTime, String> {
    let connect = format!("{ip}:{port}");
    let child = Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            &connect,
            "-servername",
            host,
            "-showcerts",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "openssl is not installed in this environment.".to_owned()
            } else {
                format!("could not start openssl: {error}")
            }
        })?;
    let output = timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .map_err(|_| "TLS handshake timed out".to_owned())?
        .map_err(|error| format!("TLS handshake failed: {error}"))?;
    if !output.status.success() {
        return Err("TLS handshake failed or no certificate was presented.".to_owned());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let pem = extract_first_pem(&stdout)
        .ok_or_else(|| "openssl did not return a PEM certificate.".to_owned())?;

    let mut x509 = Command::new("openssl")
        .args(["x509", "-noout", "-enddate"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("could not start openssl: {error}"))?;
    {
        let mut stdin = x509
            .stdin
            .take()
            .ok_or_else(|| "could not write to openssl".to_owned())?;
        stdin
            .write_all(pem.as_bytes())
            .await
            .map_err(|error| format!("could not send certificate to openssl: {error}"))?;
    }
    let x509_output = timeout(Duration::from_secs(3), x509.wait_with_output())
        .await
        .map_err(|_| "certificate parsing timed out".to_owned())?
        .map_err(|error| format!("certificate parsing failed: {error}"))?;
    if !x509_output.status.success() {
        return Err("openssl could not parse the certificate.".to_owned());
    }
    let text = String::from_utf8_lossy(&x509_output.stdout);
    let value = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("notAfter="))
        .ok_or_else(|| "certificate expiry date was not found.".to_owned())?;
    parse_openssl_date(value)
}

fn extract_first_pem(output: &str) -> Option<String> {
    let start = output.find("-----BEGIN CERTIFICATE-----")?;
    let end_marker = "-----END CERTIFICATE-----";
    let end = output[start..].find(end_marker)? + start + end_marker.len();
    Some(output[start..end].to_owned())
}

fn parse_openssl_date(value: &str) -> Result<SystemTime, String> {
    let mut parts = value.split_whitespace();
    let month = match parts.next().ok_or_else(|| "missing month".to_owned())? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        other => return Err(format!("unknown certificate month `{other}`")),
    };
    let day: u32 = parts
        .next()
        .ok_or_else(|| "missing day".to_owned())?
        .parse()
        .map_err(|_| "invalid certificate day".to_owned())?;
    let mut time_parts = parts
        .next()
        .ok_or_else(|| "missing time".to_owned())?
        .split(':');
    let hour: u64 = time_parts
        .next()
        .ok_or_else(|| "missing hour".to_owned())?
        .parse()
        .map_err(|_| "invalid certificate hour".to_owned())?;
    let minute: u64 = time_parts
        .next()
        .ok_or_else(|| "missing minute".to_owned())?
        .parse()
        .map_err(|_| "invalid certificate minute".to_owned())?;
    let second: u64 = time_parts
        .next()
        .ok_or_else(|| "missing second".to_owned())?
        .parse()
        .map_err(|_| "invalid certificate second".to_owned())?;
    let year: i64 = parts
        .next()
        .ok_or_else(|| "missing year".to_owned())?
        .parse()
        .map_err(|_| "invalid certificate year".to_owned())?;
    if parts.next() != Some("GMT") || day == 0 || day > 31 || hour > 23 || minute > 59 {
        return Err("certificate expiry date has an unexpected format".to_owned());
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err("certificate expiry date is before the Unix epoch".to_owned());
    }
    UNIX_EPOCH
        .checked_add(Duration::from_secs(
            days as u64 * 86_400 + hour * 3_600 + minute * 60 + second,
        ))
        .ok_or_else(|| "certificate expiry date is out of range".to_owned())
}

async fn check_relay(context: DoctorContext<'_>) -> DoctorCheck {
    let Some(db) = context.db else {
        return DoctorCheck::new(
            "relay.connectivity",
            "Mail",
            "Outbound relay connectivity",
            CheckStatus::Skipped,
            "Relay check skipped because no database is available.",
        );
    };
    let stored = match load_outbound(db).await {
        Ok(stored) => stored,
        Err(error) => {
            tracing::warn!(%error, "could not read outbound settings for doctor");
            return DoctorCheck::new(
                "relay.connectivity",
                "Mail",
                "Outbound relay connectivity",
                CheckStatus::Warning,
                "Outbound settings could not be read from the Dmail database.",
            )
            .remediation("Check the SQLite database and run migrations by restarting Dmail.");
        }
    };
    if stored.mode == OutboundMode::Direct {
        return DoctorCheck::new(
            "relay.connectivity",
            "Mail",
            "Outbound relay connectivity",
            CheckStatus::Skipped,
            "Direct MX delivery is configured; relay test skipped.",
        );
    }
    let Some(host) = stored
        .host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
    else {
        return DoctorCheck::new(
            "relay.connectivity",
            "Mail",
            "Outbound relay connectivity",
            CheckStatus::Error,
            "Relay mode is enabled but no relay host is configured.",
        )
        .remediation("Set the relay host in Outbound settings.");
    };

    let password = match stored.password_encrypted.as_deref() {
        Some(encrypted) => match context.master_key {
            Some(key) => match key
                .decrypt_secret(encrypted)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
            {
                Some(password) => Some(password),
                None => {
                    return DoctorCheck::new(
                        "relay.connectivity",
                        "Mail",
                        "Outbound relay connectivity",
                        CheckStatus::Error,
                        "The stored relay password could not be decrypted.",
                    )
                    .remediation(
                        "Re-enter the relay password in Outbound settings (DMAIL_MASTER_KEY may have changed).",
                    );
                }
            },
            None => {
                return DoctorCheck::new(
                    "relay.connectivity",
                    "Mail",
                    "Outbound relay connectivity",
                    CheckStatus::Warning,
                    "Relay password is configured but DMAIL_MASTER_KEY is unavailable for decryption.",
                )
                .remediation(
                    "Run dmail doctor with DMAIL_MASTER_KEY set, or test the relay from the admin console.",
                );
            }
        },
        None => None,
    };

    let ehlo_domain = context
        .settings
        .mail_hostname
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("localhost");
    match test_relay_connection(&RelayTestConfig {
        host,
        port: stored.port,
        tls: stored.tls,
        username: stored.username.as_deref(),
        password: password.as_deref(),
        ehlo_domain,
    })
    .await
    {
        Ok(outcome) => {
            let summary = if outcome.authenticated {
                format!(
                    "Relay {host}:{} accepted TLS and authenticated using AUTH {}.",
                    stored.port,
                    outcome.mechanism.as_deref().unwrap_or("PLAIN")
                )
            } else {
                format!(
                    "Relay {host}:{} accepted TLS without authentication.",
                    stored.port
                )
            };
            DoctorCheck::new(
                "relay.connectivity",
                "Mail",
                "Outbound relay connectivity",
                CheckStatus::Ok,
                summary,
            )
        }
        Err(error) => DoctorCheck::new(
            "relay.connectivity",
            "Mail",
            "Outbound relay connectivity",
            CheckStatus::Error,
            format!("Relay {host}:{} connectivity test failed.", stored.port),
        )
        .detail(error.to_string())
        .remediation(
            "Verify the relay host, port, TLS mode, username, and password in Outbound settings, and allow outbound connections to the relay.",
        ),
    }
}

async fn check_disk() -> DoctorCheck {
    let path = if Path::new("/data").is_dir() {
        "/data"
    } else {
        "/"
    };
    let output = timeout(
        Duration::from_secs(3),
        Command::new("df").args(["-Pk", path]).output(),
    )
    .await;
    let parsed = match output {
        Err(_) => Err("df timed out".to_owned()),
        Ok(Err(error)) => Err(format!("df could not run: {error}")),
        Ok(Ok(output)) if !output.status.success() => Err("df failed".to_owned()),
        Ok(Ok(output)) => {
            let text = String::from_utf8_lossy(&output.stdout);
            let last = text.lines().rev().find(|line| !line.trim().is_empty());
            match last {
                Some(line) => {
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    if fields.len() >= 6 {
                        let used_percent = fields[4].trim_end_matches('%').parse::<u8>();
                        let available_kb = fields[3].parse::<u64>();
                        match (used_percent, available_kb) {
                            (Ok(used_percent), Ok(available_kb)) => {
                                Ok((used_percent, available_kb))
                            }
                            _ => Err("df output could not be parsed".to_owned()),
                        }
                    } else {
                        Err("df output was incomplete".to_owned())
                    }
                }
                None => Err("df returned no output".to_owned()),
            }
        }
    };

    match parsed {
        Ok((used_percent, available_kb)) => {
            let title = format!("Disk usage ({path})");
            let summary = format!(
                "Disk usage is {used_percent}% (about {} GiB available).",
                available_kb / (1024 * 1024)
            );
            if used_percent >= 95 {
                DoctorCheck::new("host.disk", "Host", title, CheckStatus::Error, summary)
                    .remediation(
                        "Free disk space now; mail delivery and backups can fail on a full disk.",
                    )
            } else if used_percent >= 85 {
                DoctorCheck::new("host.disk", "Host", title, CheckStatus::Warning, summary)
                    .remediation("Free disk space or expand the volume before it fills up.")
            } else {
                DoctorCheck::new("host.disk", "Host", title, CheckStatus::Ok, summary)
            }
        }
        Err(error) => DoctorCheck::new(
            "host.disk",
            "Host",
            "Disk usage",
            CheckStatus::Skipped,
            "Disk usage could not be determined.",
        )
        .detail(error),
    }
}

fn check_memory() -> DoctorCheck {
    let Ok(contents) = std::fs::read_to_string("/proc/meminfo") else {
        return DoctorCheck::new(
            "host.memory",
            "Host",
            "Memory usage",
            CheckStatus::Skipped,
            "Memory information is not available on this platform.",
        );
    };
    let mut total_kb = 0u64;
    let mut available_kb = 0u64;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("MemTotal:") => total_kb = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            Some("MemAvailable:") => {
                available_kb = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0)
            }
            _ => {}
        }
    }
    if total_kb == 0 {
        return DoctorCheck::new(
            "host.memory",
            "Host",
            "Memory usage",
            CheckStatus::Skipped,
            "Memory information was incomplete.",
        );
    }
    let available_percent = available_kb * 100 / total_kb;
    let used_percent = 100 - available_percent;
    let summary = format!(
        "Host memory usage is {used_percent}% ({} MiB available of {} MiB).",
        available_kb / 1024,
        total_kb / 1024
    );
    if used_percent >= 95 {
        DoctorCheck::new(
            "host.memory",
            "Host",
            "Memory usage",
            CheckStatus::Error,
            summary,
        )
        .remediation(
            "Free memory or add RAM/swap; services may be killed when memory is exhausted.",
        )
    } else if used_percent >= 85 {
        DoctorCheck::new(
            "host.memory",
            "Host",
            "Memory usage",
            CheckStatus::Warning,
            summary,
        )
        .remediation("Check container memory usage with docker stats and add RAM if needed.")
    } else {
        DoctorCheck::new(
            "host.memory",
            "Host",
            "Memory usage",
            CheckStatus::Ok,
            summary,
        )
    }
}

async fn check_backup_health(db: Option<&SqlitePool>) -> DoctorCheck {
    let id = "backup.health";
    let category = "Backup";
    let title = "Backup health";
    let Some(db) = db else {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Skipped,
            "Database check was skipped.",
        );
    };
    let settings =
        sqlx::query("SELECT enabled, target, schedule_hours FROM backup_settings WHERE id = 1")
            .fetch_optional(db)
            .await;
    let settings = match settings {
        Ok(Some(row)) => row,
        Ok(None) => {
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Skipped,
                "Backup settings were not found.",
            );
        }
        Err(error) => {
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Warning,
                "Could not inspect backup settings.",
            )
            .detail(error.to_string())
            .remediation("Check the Dmail SQLite database and migrations.");
        }
    };
    let enabled = settings.try_get::<i64, _>("enabled").unwrap_or(0) != 0;
    let target = settings
        .try_get::<String, _>("target")
        .unwrap_or_else(|_| "local".to_owned());
    let schedule_hours = settings
        .try_get::<i64, _>("schedule_hours")
        .unwrap_or(6)
        .max(1);

    let latest_run = match sqlx::query(
        "SELECT id, status, error, target FROM backup_runs ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    {
        Ok(row) => row,
        Err(error) => {
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Warning,
                "Could not inspect backup history.",
            )
            .detail(error.to_string())
            .remediation("Check the Dmail SQLite database and backup tables.");
        }
    };
    let latest_success = match sqlx::query(
        "SELECT id, target,
                CAST((julianday('now') - julianday(finished_at)) * 24.0 AS REAL) AS age_hours
         FROM backup_runs
         WHERE status = 'success' AND finished_at IS NOT NULL
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    {
        Ok(row) => row,
        Err(error) => {
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Warning,
                "Could not inspect successful backup history.",
            )
            .detail(error.to_string())
            .remediation("Check the Dmail SQLite database and backup tables.");
        }
    };

    let last_success_text = latest_success
        .as_ref()
        .map(|row| {
            let run_id: i64 = row.try_get("id").unwrap_or_default();
            let age = row
                .try_get::<Option<f64>, _>("age_hours")
                .ok()
                .flatten()
                .unwrap_or(0.0)
                .max(0.0);
            format!("Last successful backup was {age:.1}h ago (run #{run_id}).")
        })
        .unwrap_or_else(|| "No successful backup has been recorded yet.".to_owned());

    if let Some(run) = latest_run.as_ref() {
        let status: String = run.try_get("status").unwrap_or_default();
        if status == "running" {
            let run_id: i64 = run.try_get("id").unwrap_or_default();
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Ok,
                format!("Backup run #{run_id} is currently running."),
            );
        }
        if status == "failed" {
            let run_id: i64 = run.try_get("id").unwrap_or_default();
            let error: Option<String> = run.try_get("error").ok().flatten();
            let reason = error
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.chars().take(160).collect::<String>())
                .unwrap_or_else(|| "unknown error".to_owned());
            let severity = if enabled {
                CheckStatus::Error
            } else {
                CheckStatus::Warning
            };
            return DoctorCheck::new(
                id,
                category,
                title,
                severity,
                format!("Latest backup run #{run_id} failed: {reason}"),
            )
            .detail(last_success_text)
            .remediation(
                "Check the error in Backup & restore, verify disk space and S3/network connectivity, then run Backup now.",
            );
        }
    }

    let Some(success) = latest_success.as_ref() else {
        let summary = if enabled {
            format!(
                "No successful backup has been recorded yet (scheduled every {schedule_hours}h to {target})."
            )
        } else {
            "Scheduled backups are disabled and no successful backup exists.".to_owned()
        };
        return DoctorCheck::new(id, category, title, CheckStatus::Warning, summary)
            .remediation(
                "Open Backup & restore, confirm the target settings, and run Backup now; enable scheduled backups for automatic protection.",
            );
    };

    let run_id: i64 = success.try_get("id").unwrap_or_default();
    let success_target: String = success.try_get("target").unwrap_or_else(|_| target.clone());
    let age_hours = success
        .try_get::<Option<f64>, _>("age_hours")
        .ok()
        .flatten()
        .unwrap_or(0.0)
        .max(0.0);
    if !enabled {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Warning,
            format!(
                "Scheduled backups are disabled; last successful backup was {age_hours:.1}h ago (run #{run_id}, {success_target})."
            ),
        )
        .remediation(
            "Enable scheduled backups in Backup & restore if this server should back up automatically.",
        );
    }
    let age_limit = (schedule_hours + 1) as f64;
    if age_hours > age_limit {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Warning,
            format!(
                "Last successful backup was {age_hours:.1}h ago, older than the {schedule_hours}h schedule + 1h grace."
            ),
        )
        .detail(format!(
            "Last successful run #{run_id} targeted {success_target}."
        ))
        .remediation(
            "Check Backup & restore history and errors, confirm the Dmail container is running, and run Backup now.",
        );
    }
    DoctorCheck::new(
        id,
        category,
        title,
        CheckStatus::Ok,
        format!(
            "Last successful backup was {age_hours:.1}h ago (run #{run_id}, {success_target}); schedule is every {schedule_hours}h."
        ),
    )
}

async fn check_database_integrity(db: Option<&SqlitePool>) -> DoctorCheck {
    let id = "dmail.database.integrity";
    let category = "Dmail";
    let title = "SQLite integrity";
    let Some(db) = db else {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Skipped,
            "Database check was skipped.",
        );
    };
    match sqlx::query_scalar::<_, String>("PRAGMA quick_check")
        .fetch_all(db)
        .await
    {
        Ok(results) if results.len() == 1 && results[0].eq_ignore_ascii_case("ok") => {
            DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Ok,
                "SQLite quick_check passed.",
            )
        }
        Ok(results) => {
            let detail: String = results.join("; ").chars().take(300).collect();
            DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Error,
                "SQLite quick_check reported database issues.",
            )
            .detail(detail)
            .remediation(
                "Restore the latest verified Dmail SQLite snapshot and investigate disk or corruption causes.",
            )
        }
        Err(error) => DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Error,
            "Could not run SQLite integrity check.",
        )
        .detail(error.to_string())
        .remediation("Check the Dmail database path, permissions, and disk health."),
    }
}

async fn check_queue(stalwart: Option<&StalwartClient>, db: Option<&SqlitePool>) -> DoctorCheck {
    let id = "stalwart.queue";
    let category = "Stalwart";
    let title = "Mail queue";
    let Some(client) = stalwart else {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Skipped,
            "Stalwart management API is not configured.",
        );
    };
    let threshold = match db {
        Some(db) => sqlx::query_scalar::<_, i64>(
            "SELECT queue_high_threshold FROM notification_settings WHERE id = 1",
        )
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(100)
        .clamp(1, 100_000) as usize,
        None => 100,
    };
    match client.list_queued_messages(None, 0, 0).await {
        Ok(page) if page.total == 0 => DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Ok,
            "Mail queue is empty.",
        ),
        Ok(page) if page.total >= threshold => DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Warning,
            format!(
                "Mail queue has {} message(s), at or above the warning threshold {threshold}.",
                page.total
            ),
        )
        .remediation(
            "Inspect Mail queue errors, retry or delete stuck messages, and check outbound/relay connectivity.",
        ),
        Ok(page) => DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Ok,
            format!(
                "Mail queue has {} message(s) (warning threshold {threshold}).",
                page.total
            ),
        ),
        Err(error) => DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Warning,
            "Could not inspect the Stalwart mail queue.",
        )
        .detail(error.to_string())
        .remediation("Verify the Stalwart management API token and that Stalwart is running."),
    }
}

async fn check_update_status(db: Option<&SqlitePool>) -> DoctorCheck {
    let id = "dmail.updates";
    let category = "Dmail";
    let title = "Update check";
    let Some(db) = db else {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Skipped,
            "Database check was skipped.",
        );
    };
    let state = sqlx::query(
        "SELECT last_checked_at, last_check_status, last_check_error,
                latest_version, latest_eligible
         FROM update_state WHERE id = 1",
    )
    .fetch_optional(db)
    .await;
    let row = match state {
        Ok(Some(row)) => row,
        Ok(None) => {
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Skipped,
                "No update check has run yet.",
            )
            .remediation("Run Check for updates now in Updates or `dmail update check`.");
        }
        Err(error) => {
            return DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Warning,
                "Could not inspect update state.",
            )
            .detail(error.to_string())
            .remediation("Check the Dmail SQLite database and update state tables.");
        }
    };
    let checked_at: Option<String> = row.try_get("last_checked_at").ok().flatten();
    let status: Option<String> = row.try_get("last_check_status").ok().flatten();
    let error: Option<String> = row.try_get("last_check_error").ok().flatten();
    let latest_version: Option<String> = row.try_get("latest_version").ok().flatten();
    let latest_eligible = row.try_get::<i64, _>("latest_eligible").unwrap_or(0) != 0;
    let Some(checked_at) = checked_at else {
        return DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Skipped,
            "No update check has run yet.",
        )
        .remediation("Run Check for updates now in Updates or `dmail update check`.");
    };
    let status_text = status.unwrap_or_else(|| "unknown".to_owned());
    match status_text.as_str() {
        "success" | "up_to_date" => {
            let summary = if latest_eligible {
                match latest_version {
                    Some(version) => {
                        format!("Last update check at {checked_at}: Dmail {version} is available.")
                    }
                    None => format!("Last update check at {checked_at}: update available."),
                }
            } else {
                format!("Last update check at {checked_at}: up to date.")
            };
            DoctorCheck::new(id, category, title, CheckStatus::Ok, summary)
        }
        "error" | "rate_limited" => {
            let reason = error
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| format!(": {}", value.chars().take(200).collect::<String>()))
                .unwrap_or_default();
            DoctorCheck::new(
                id,
                category,
                title,
                CheckStatus::Warning,
                format!("Last update check at {checked_at} failed ({status_text}){reason}"),
            )
            .remediation(
                "Check GitHub connectivity or API rate limits and run Check for updates now later.",
            )
        }
        _ => DoctorCheck::new(
            id,
            category,
            title,
            CheckStatus::Warning,
            format!("Last update check at {checked_at} has an unexpected status `{status_text}`."),
        )
        .remediation("Run Check for updates now in Updates to refresh state."),
    }
}

/// Render a report for the `dmail doctor` CLI.
pub fn render_doctor_text(report: &DoctorReport) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "Dmail Doctor - {}", report.generated_at);
    let _ = writeln!(
        output,
        "Status: {} (ok: {}, warning: {}, error: {}, skipped: {})",
        report.summary.status.to_ascii_uppercase(),
        report.summary.ok,
        report.summary.warning,
        report.summary.error,
        report.summary.skipped
    );
    for check in &report.checks {
        let label = match check.status {
            CheckStatus::Ok => "OK",
            CheckStatus::Warning => "WARN",
            CheckStatus::Error => "ERROR",
            CheckStatus::Skipped => "SKIP",
        };
        let _ = writeln!(output, "\n[{label}] {} - {}", check.title, check.summary);
        if let Some(detail) = &check.detail {
            let _ = writeln!(output, "  Detail: {detail}");
        }
        if let Some(remediation) = &check.remediation {
            let _ = writeln!(output, "  Fix: {remediation}");
        }
    }
    output
}

/// Format a system time as an RFC 3339 UTC timestamp without external dependencies.
pub fn format_rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0) as i64;
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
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

// ---------------------------------------------------------------------------
// Small DNS client (A, AAAA, MX, TXT, PTR) over UDP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsRecord {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Mx {
        preference: u16,
        exchange: String,
    },
    Txt(String),
    Ptr(String),
    Cname(String),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
}

#[derive(Debug, Clone)]
struct ParsedDns {
    rcode: u8,
    truncated: bool,
    records: Vec<DnsRecord>,
}

#[derive(Debug, Clone)]
struct DnsClient {
    servers: Vec<SocketAddr>,
}

impl DnsClient {
    fn from_settings(settings: &DoctorSettings) -> Result<Self, String> {
        if let Some(raw) = settings
            .dns_server
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let server = if let Ok(addr) = raw.parse::<SocketAddr>() {
                addr
            } else if let Ok(ip) = raw.parse::<IpAddr>() {
                SocketAddr::new(ip, 53)
            } else {
                return Err("DMAIL_DOCTOR_DNS_SERVER must be an IP address or IP:port.".to_owned());
            };
            return Ok(Self {
                servers: vec![server],
            });
        }

        let contents = std::fs::read_to_string("/etc/resolv.conf")
            .map_err(|_| "Could not read /etc/resolv.conf.".to_owned())?;
        let servers: Vec<SocketAddr> = contents
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                if parts.next()? != "nameserver" {
                    return None;
                }
                let ip: IpAddr = parts.next()?.parse().ok()?;
                Some(SocketAddr::new(ip, 53))
            })
            .collect();
        if servers.is_empty() {
            Err("No nameserver was found in /etc/resolv.conf.".to_owned())
        } else {
            Ok(Self { servers })
        }
    }

    async fn lookup(&self, name: &str, qtype: u16) -> Result<Vec<DnsRecord>, String> {
        let mut current = name.trim_end_matches('.').to_ascii_lowercase();
        for _ in 0..3 {
            let parsed = self.query_once(&current, qtype).await?;
            if parsed.rcode == 3 {
                return Ok(Vec::new());
            }
            let matching: Vec<DnsRecord> = parsed
                .records
                .iter()
                .filter(|record| record.matches(qtype))
                .cloned()
                .collect();
            if !matching.is_empty() {
                return Ok(matching);
            }
            if let Some(cname) = parsed.records.iter().find_map(|record| match record {
                DnsRecord::Cname(target) => Some(target.clone()),
                _ => None,
            }) {
                current = cname.trim_end_matches('.').to_ascii_lowercase();
                continue;
            }
            return Ok(Vec::new());
        }
        Err("DNS CNAME chain was too long.".to_owned())
    }

    async fn query_once(&self, name: &str, qtype: u16) -> Result<ParsedDns, String> {
        let query = build_dns_query(name, qtype)?;
        let mut last_error = "No DNS server is configured.".to_owned();
        for server in &self.servers {
            let bind = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = match UdpSocket::bind(bind).await {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = format!("Could not open a DNS socket: {error}");
                    continue;
                }
            };
            if let Err(error) = socket.connect(*server).await {
                last_error = format!("Could not reach DNS server {server}: {error}");
                continue;
            }
            if let Err(error) = socket.send(&query).await {
                last_error = format!("DNS query to {server} failed: {error}");
                continue;
            }
            let mut buffer = [0u8; 2048];
            match timeout(DNS_TIMEOUT, socket.recv(&mut buffer)).await {
                Err(_) => last_error = format!("DNS server {server} timed out."),
                Ok(Err(error)) => last_error = format!("DNS response failed: {error}"),
                Ok(Ok(length)) => {
                    let parsed =
                        parse_dns_response(&buffer[..length], [query[0], query[1]], qtype)?;
                    if parsed.truncated {
                        return Err("DNS response was truncated.".to_owned());
                    }
                    if parsed.rcode == 0 || parsed.rcode == 3 {
                        return Ok(parsed);
                    }
                    last_error = format!("DNS server {server} returned RCODE {}.", parsed.rcode);
                }
            }
        }
        Err(last_error)
    }
}

impl DnsRecord {
    fn matches(&self, qtype: u16) -> bool {
        matches!(
            (self, qtype),
            (Self::A(_), TYPE_A)
                | (Self::Aaaa(_), TYPE_AAAA)
                | (Self::Mx { .. }, TYPE_MX)
                | (Self::Txt(_), TYPE_TXT)
                | (Self::Ptr(_), TYPE_PTR)
                | (Self::Cname(_), TYPE_CNAME)
                | (Self::Srv { .. }, TYPE_SRV)
        )
    }
}

fn build_dns_query(name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut id_bytes = [0u8; 2];
    getrandom::fill(&mut id_bytes).map_err(|_| "Could not generate a DNS query id.".to_owned())?;
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&id_bytes);
    packet.extend_from_slice(&[0x01, 0x00]);
    packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    encode_dns_name(name, &mut packet)?;
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err("DNS name is empty or too long.".to_owned());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("DNS name has an invalid label.".to_owned());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

fn parse_dns_response(
    packet: &[u8],
    expected_id: [u8; 2],
    _qtype: u16,
) -> Result<ParsedDns, String> {
    if packet.len() < 12 {
        return Err("DNS response is too short.".to_owned());
    }
    if packet[0..2] != expected_id {
        return Err("DNS response id does not match the query.".to_owned());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS response is missing the response flag.".to_owned());
    }
    let rcode = (flags & 0x000f) as u8;
    let truncated = flags & 0x0200 != 0;
    let question_count = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12;
    for _ in 0..question_count {
        read_dns_name(packet, &mut offset)?;
        if offset + 4 > packet.len() {
            return Err("DNS question is truncated.".to_owned());
        }
        offset += 4;
    }

    let mut records = Vec::new();
    for _ in 0..answer_count {
        read_dns_name(packet, &mut offset)?;
        if offset + 10 > packet.len() {
            return Err("DNS answer is truncated.".to_owned());
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err("DNS answer data is truncated.".to_owned());
        }
        let rdata_start = offset;
        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;
        if class != 1 {
            continue;
        }
        match rtype {
            TYPE_A if rdlength == 4 => records.push(DnsRecord::A(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ))),
            TYPE_AAAA if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                records.push(DnsRecord::Aaaa(Ipv6Addr::from(octets)));
            }
            TYPE_MX if rdlength >= 3 => {
                let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
                let mut position = rdata_start + 2;
                let exchange = read_dns_name(packet, &mut position)?;
                records.push(DnsRecord::Mx {
                    preference,
                    exchange,
                });
            }
            TYPE_TXT => {
                let mut position = 0;
                let mut text = String::new();
                while position < rdata.len() {
                    let length = usize::from(rdata[position]);
                    position += 1;
                    if position + length > rdata.len() {
                        return Err("DNS TXT record is malformed.".to_owned());
                    }
                    text.push_str(&String::from_utf8_lossy(
                        &rdata[position..position + length],
                    ));
                    position += length;
                }
                records.push(DnsRecord::Txt(text));
            }
            TYPE_PTR => {
                let mut position = rdata_start;
                let name = read_dns_name(packet, &mut position)?;
                records.push(DnsRecord::Ptr(name));
            }
            TYPE_CNAME => {
                let mut position = rdata_start;
                let name = read_dns_name(packet, &mut position)?;
                records.push(DnsRecord::Cname(name));
            }
            TYPE_SRV if rdlength >= 7 => {
                let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
                let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                let mut position = rdata_start + 6;
                let target = read_dns_name(packet, &mut position)?;
                records.push(DnsRecord::Srv {
                    priority,
                    weight,
                    port,
                    target,
                });
            }
            _ => {}
        }
    }

    Ok(ParsedDns {
        rcode,
        truncated,
        records,
    })
}

fn read_dns_name(packet: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut labels = Vec::new();
    let mut position = *offset;
    let mut jumped = false;
    let mut jumps = 0;
    let mut end_offset = None;

    loop {
        if position >= packet.len() {
            return Err("DNS name extends past the packet.".to_owned());
        }
        let length = packet[position];
        if length & 0xC0 == 0xC0 {
            if position + 1 >= packet.len() {
                return Err("DNS compression pointer is truncated.".to_owned());
            }
            let pointer = ((usize::from(length & 0x3F)) << 8) | usize::from(packet[position + 1]);
            if pointer >= packet.len() {
                return Err("DNS compression pointer is out of bounds.".to_owned());
            }
            if !jumped {
                end_offset = Some(position + 2);
                jumped = true;
            }
            jumps += 1;
            if jumps > 16 {
                return Err("DNS compression pointer loop detected.".to_owned());
            }
            position = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return Err("DNS label has invalid type bits.".to_owned());
        }
        position += 1;
        if length == 0 {
            if !jumped {
                end_offset = Some(position);
            }
            break;
        }
        let length = usize::from(length);
        if position + length > packet.len() {
            return Err("DNS label extends past the packet.".to_owned());
        }
        labels.push(String::from_utf8_lossy(&packet[position..position + length]).into_owned());
        position += length;
    }
    *offset = end_offset.ok_or_else(|| "DNS name did not terminate.".to_owned())?;
    Ok(labels.join("."))
}

fn reverse_v4(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

fn reverse_v6(ip: Ipv6Addr) -> String {
    let mut labels = Vec::with_capacity(32);
    for octet in ip.octets().iter().rev() {
        labels.push(format!("{:x}", octet & 0x0f));
        labels.push(format!("{:x}", octet >> 4));
    }
    format!("{}.ip6.arpa", labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_dates_and_reverses_addresses() {
        assert_eq!(format_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            reverse_v4(Ipv4Addr::new(203, 0, 113, 10)),
            "10.113.0.203.in-addr.arpa"
        );
        assert_eq!(
            reverse_v6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn parses_openssl_certificate_dates() {
        let expiry = parse_openssl_date("Dec 25 12:00:00 2026 GMT").unwrap();
        assert_eq!(
            expiry.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1_798_200_000
        );
        assert!(parse_openssl_date("not a date").is_err());
    }

    #[test]
    fn extracts_first_pem_certificate_and_dkim_selectors() {
        let output = "noise\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\nmore";
        assert_eq!(
            extract_first_pem(output).unwrap(),
            "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----"
        );
        let zone = "selector1._domainkey.example.com. IN TXT \"v=DKIM1; p=abc\"\nselector2._domainkey.example.com. IN CNAME target\n";
        assert_eq!(
            extract_dkim_selectors(Some(zone)),
            vec!["selector1._domainkey.example.com".to_owned()]
        );
    }

    #[test]
    fn encodes_and_parses_dns_queries_and_responses() {
        let query = build_dns_query("Example.COM", TYPE_A).unwrap();
        assert_eq!(&query[12..], b"\x07Example\x03COM\x00\x00\x01\x00\x01");
        let id = [query[0], query[1]];

        let mut response = Vec::new();
        response.extend_from_slice(&id);
        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0]);
        encode_dns_name("example.com", &mut response).unwrap();
        response.extend_from_slice(&TYPE_A.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        // A record with a compression pointer to the question name.
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&TYPE_A.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 10]);
        // TXT record "v=spf1 -all"
        encode_dns_name("example.com", &mut response).unwrap();
        response.extend_from_slice(&TYPE_TXT.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, 12]);
        response.push(11);
        response.extend_from_slice(b"v=spf1 -all");
        // MX record pointing to mail.example.com
        encode_dns_name("example.com", &mut response).unwrap();
        response.extend_from_slice(&TYPE_MX.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, 20]);
        response.extend_from_slice(&[0, 10]);
        encode_dns_name("mail.example.com", &mut response).unwrap();

        let parsed = parse_dns_response(&response, id, TYPE_A).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert!(!parsed.truncated);
        assert_eq!(
            parsed.records,
            vec![
                DnsRecord::A(Ipv4Addr::new(203, 0, 113, 10)),
                DnsRecord::Txt("v=spf1 -all".to_owned()),
                DnsRecord::Mx {
                    preference: 10,
                    exchange: "mail.example.com".to_owned(),
                },
            ]
        );

        let mut wrong_id = response.clone();
        wrong_id[0] ^= 0xff;
        assert!(parse_dns_response(&wrong_id, id, TYPE_A).is_err());
        assert!(parse_dns_response(&response[..8], id, TYPE_A).is_err());
    }

    #[test]
    fn parses_cname_and_srv_records() {
        let id = [0x12, 0x34];
        let mut response = Vec::new();
        response.extend_from_slice(&id);
        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
        encode_dns_name("autoconfig.example.com", &mut response).unwrap();
        response.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        let mut cname_data = Vec::new();
        encode_dns_name("mail.example.com", &mut cname_data).unwrap();
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        response.extend_from_slice(&(cname_data.len() as u16).to_be_bytes());
        response.extend_from_slice(&cname_data);

        encode_dns_name("_imaps._tcp.example.com", &mut response).unwrap();
        response.extend_from_slice(&TYPE_SRV.to_be_bytes());
        response.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        let mut srv_data = Vec::new();
        srv_data.extend_from_slice(&[0, 0]); // priority
        srv_data.extend_from_slice(&[0, 1]); // weight
        srv_data.extend_from_slice(&993u16.to_be_bytes());
        encode_dns_name("mail.example.com", &mut srv_data).unwrap();
        response.extend_from_slice(&(srv_data.len() as u16).to_be_bytes());
        response.extend_from_slice(&srv_data);

        let parsed = parse_dns_response(&response, id, TYPE_CNAME).unwrap();
        assert_eq!(
            parsed.records,
            vec![
                DnsRecord::Cname("mail.example.com".to_owned()),
                DnsRecord::Srv {
                    priority: 0,
                    weight: 1,
                    port: 993,
                    target: "mail.example.com".to_owned(),
                },
            ]
        );
        assert!(parsed.records[0].matches(TYPE_CNAME));
        assert!(parsed.records[1].matches(TYPE_SRV));
    }

    #[test]
    fn renders_text_report() {
        let report = DoctorReport {
            generated_at: "2026-12-25T00:00:00Z".to_owned(),
            summary: DoctorSummary {
                status: "warning".to_owned(),
                ok: 1,
                warning: 1,
                error: 0,
                skipped: 0,
            },
            checks: vec![
                DoctorCheck::new("a", "Dmail", "Version", CheckStatus::Ok, "Dmail test"),
                DoctorCheck::new("b", "DNS", "MX", CheckStatus::Warning, "Missing MX")
                    .remediation("Publish MX"),
            ],
        };
        let text = render_doctor_text(&report);
        assert!(text.contains("Status: WARNING"));
        assert!(text.contains("[OK] Version - Dmail test"));
        assert!(text.contains("Fix: Publish MX"));
    }

    #[tokio::test]
    async fn checks_direct_delivery_and_configured_relay_without_leaking_password() {
        let db = crate::connect_in_memory_database().await.unwrap();
        let key =
            MasterKey::from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let settings = DoctorSettings::default();
        let context = DoctorContext {
            db: Some(&db),
            stalwart: None,
            settings: &settings,
            master_key: Some(&key),
        };
        let direct = check_relay(context).await;
        assert_eq!(direct.status, CheckStatus::Skipped);
        assert!(direct.summary.contains("Direct MX delivery"));

        let secret = "relay-test-secret-password";
        let encrypted = key.encrypt_secret(secret.as_bytes()).unwrap();
        sqlx::query(
            "UPDATE outbound_settings
             SET mode = 'relay', relay_host = '127.0.0.1', relay_port = 1,
                 relay_tls = 'starttls', relay_username = 'relay-user',
                 relay_password_encrypted = ?
             WHERE id = 1",
        )
        .bind(&encrypted)
        .execute(&db)
        .await
        .unwrap();
        let failed = check_relay(context).await;
        assert_eq!(failed.status, CheckStatus::Error);
        assert_eq!(
            failed.summary,
            "Relay 127.0.0.1:1 connectivity test failed."
        );
        assert!(
            failed
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("Could not connect to relay 127.0.0.1:1"))
        );
        assert!(failed.remediation.is_some());
        assert!(
            !failed
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains(secret)
        );
    }

    #[test]
    fn rejects_invalid_dns_names() {
        assert!(build_dns_query("", TYPE_A).is_err());
        assert!(build_dns_query("bad..name", TYPE_A).is_err());
        assert!(build_dns_query("a".repeat(64).as_str(), TYPE_A).is_err());
    }

    #[tokio::test]
    async fn backup_health_reports_fresh_ok_stale_failed_and_disabled() {
        let db = crate::connect_in_memory_database().await.unwrap();
        let fresh = check_backup_health(Some(&db)).await;
        assert_eq!(fresh.status, CheckStatus::Warning);
        assert!(fresh.summary.contains("No successful backup"));
        assert!(fresh.remediation.is_some());

        sqlx::query(
            "INSERT INTO backup_runs (trigger, target, status, started_at, finished_at)
             VALUES ('schedule', 'local', 'success',
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-2 hours'),
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-2 hours'))",
        )
        .execute(&db)
        .await
        .unwrap();
        let ok = check_backup_health(Some(&db)).await;
        assert_eq!(ok.status, CheckStatus::Ok, "{ok:?}");
        assert!(ok.summary.contains("schedule is every 6h"));

        sqlx::query("UPDATE backup_settings SET schedule_hours = 1 WHERE id = 1")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE backup_runs
             SET finished_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-4 hours')",
        )
        .execute(&db)
        .await
        .unwrap();
        let stale = check_backup_health(Some(&db)).await;
        assert_eq!(stale.status, CheckStatus::Warning);
        assert!(stale.summary.contains("older than the 1h schedule"));

        sqlx::query(
            "INSERT INTO backup_runs (trigger, target, status, started_at, error)
             VALUES ('manual', 's3', 'failed',
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'S3 upload failed')",
        )
        .execute(&db)
        .await
        .unwrap();
        let failed = check_backup_health(Some(&db)).await;
        assert_eq!(failed.status, CheckStatus::Error);
        assert!(failed.summary.contains("S3 upload failed"));
        assert!(
            failed
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("Last successful backup"))
        );

        sqlx::query("UPDATE backup_settings SET enabled = 0 WHERE id = 1")
            .execute(&db)
            .await
            .unwrap();
        let disabled_failed = check_backup_health(Some(&db)).await;
        assert_eq!(disabled_failed.status, CheckStatus::Warning);

        sqlx::query("DELETE FROM backup_runs WHERE status = 'failed'")
            .execute(&db)
            .await
            .unwrap();
        let disabled = check_backup_health(Some(&db)).await;
        assert_eq!(disabled.status, CheckStatus::Warning);
        assert!(disabled.summary.contains("Scheduled backups are disabled"));

        let skipped = check_backup_health(None).await;
        assert_eq!(skipped.status, CheckStatus::Skipped);
    }

    #[tokio::test]
    async fn database_integrity_and_update_status_checks() {
        let db = crate::connect_in_memory_database().await.unwrap();
        let integrity = check_database_integrity(Some(&db)).await;
        assert_eq!(integrity.status, CheckStatus::Ok);
        assert!(integrity.summary.contains("quick_check passed"));
        assert_eq!(
            check_database_integrity(None).await.status,
            CheckStatus::Skipped
        );

        let never = check_update_status(Some(&db)).await;
        assert_eq!(never.status, CheckStatus::Skipped);
        sqlx::query(
            "UPDATE update_state
             SET last_checked_at = '2026-12-31T08:00:00Z',
                 last_check_status = 'up_to_date'
             WHERE id = 1",
        )
        .execute(&db)
        .await
        .unwrap();
        let current = check_update_status(Some(&db)).await;
        assert_eq!(current.status, CheckStatus::Ok);
        assert!(current.summary.contains("up to date"));

        sqlx::query(
            "UPDATE update_state
             SET last_check_status = 'success', latest_version = '1.0.0',
                 latest_eligible = 1
             WHERE id = 1",
        )
        .execute(&db)
        .await
        .unwrap();
        let available = check_update_status(Some(&db)).await;
        assert_eq!(available.status, CheckStatus::Ok);
        assert!(available.summary.contains("Dmail 1.0.0 is available"));

        sqlx::query(
            "UPDATE update_state
             SET last_check_status = 'error',
                 last_check_error = 'GitHub API returned HTTP 503.'
             WHERE id = 1",
        )
        .execute(&db)
        .await
        .unwrap();
        let failed = check_update_status(Some(&db)).await;
        assert_eq!(failed.status, CheckStatus::Warning);
        assert!(failed.summary.contains("HTTP 503"));

        sqlx::query(
            "UPDATE update_state
             SET last_check_status = 'rate_limited', last_check_error = NULL
             WHERE id = 1",
        )
        .execute(&db)
        .await
        .unwrap();
        let limited = check_update_status(Some(&db)).await;
        assert_eq!(limited.status, CheckStatus::Warning);
        assert!(limited.summary.contains("rate_limited"));
        assert_eq!(check_update_status(None).await.status, CheckStatus::Skipped);
    }
}
