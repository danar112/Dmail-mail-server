# Dmail Installation Guide

> [!WARNING]
> **Status: pre-alpha.** The current pre-release is `0.4.0-alpha.36`. The generic Docker setup script, Compose stack, admin panel with configurable security policy and local break-glass recovery CLI, mail management features, searchable/filterable audit log, per-domain public DNS verification, antispam settings, outbound relay settings, scheduled local and S3-compatible backups with retention, optional client-side encryption, backup verification, and restore CLI, automated Stalwart TLS certificate deploy hook, structured JSON logs with request IDs and log rotation, failure notifications by email and webhook, configurable anti-abuse send-rate/recipient/message/attachment limits, mail queue and log viewer, Dmail Doctor with redacted diagnostics bundle download, reproducible RAM benchmark harness with published budgets/reports, Update Center with stable-release checks, signed manifest verification, and host-side dmail-updater with backup/healthcheck/rollback, mailbox self-service account portal, webmail MVP with attachment upload, rich-text compose, autosaved drafts, archive, spam/not-spam feedback, bulk message actions, custom labels, live refresh, optional browser notifications, conversation-thread panels, conversation grouping in message lists, quick filters, keyboard shortcuts, compact density and user preferences, Sieve mail filters, and vacation auto-reply are usable for evaluation and have been validated locally on rootless Docker 29.1.3. The CloudPanel deployment path (preflight, Docker/Stalwart deploy, reverse proxy/TLS, DNS/MX/SPF/DKIM/DMARC) has been validated on a real Ubuntu 26.04 + CloudPanel server (U1); the U1 findings are captured in the placeholder step-by-step tutorial [`docs/cloudpanel-tutorial.md`](cloudpanel-tutorial.md) and [`deploy/cloudpanel/README.md`](../deploy/cloudpanel/README.md), and reflected in setup port auto-selection/Stalwart hostname sync/restart, the vhost template, and regression tests. U2–U6 local validation flows (admin/mailbox, local mail flow, security/resilience, backup/restore/updater/certificates, and soak/pilot simulation) are repeatable with `scripts/u2_validation.py` through `scripts/u6_validation.py` (see [`docs/validation/`](validation/)). Core U2–U5 flows and a 5-minute U6 soak also passed on a fresh Ubuntu 26.04 VPS (generic Docker + Nginx/Certbot path); external delivery, public port/PTR/outbound-25 checks, 24–72 hour soak/pilot, and MX cutover remain pending (see [`docs/validation/u2-u6-vps.md`](validation/u2-u6-vps.md)). The Update Center and host-side `dmail-updater` service (installed with `scripts/install-updater.sh`) verify and execute updates with backup/rollback; the release workflow signs manifests and publishes multi-arch images to GHCR. Steps that are still planned are marked as **planned**.

This guide is being prepared for Dmail `1.0.0`; commands reflect the current pre-release state where implemented.

## Contents

1. [Requirements](#1-requirements)
2. [Preflight checks](#2-preflight-checks)
3. [DNS and PTR records](#3-dns-and-ptr-records)
4. [Installation path A: CloudPanel](#4-installation-path-a-cloudpanel)
5. [Installation path B: generic Docker](#5-installation-path-b-generic-docker)
6. [First-run setup](#6-first-run-setup)
7. [Connect a mail client](#7-connect-a-mail-client)
8. [Backups](#8-backups)
9. [Failure notifications](#9-failure-notifications)
10. [Anti-abuse limits](#10-anti-abuse-limits)
11. [Updates](#11-updates)
12. [Verification](#12-verification)
13. [Troubleshooting](#13-troubleshooting)
14. [Upgrade, rollback, and uninstall](#14-upgrade-rollback-and-uninstall)

## 1. Requirements

### Server

- A KVM or full-virtualization Linux VPS (not an OpenVZ/LXC container)
- Ubuntu 26.04 LTS is the primary tested target; Debian 13 and Ubuntu 24.04 are planned secondary targets
- 64-bit x86_64 or arm64 architecture
- 1 GB RAM is enough for an evaluation trial with the default prebuilt image, a 2 GB swap file, and a lightweight reverse proxy (no CloudPanel); this low-memory configuration is not yet benchmarked on a real VPS
- At least 4 GB RAM for a comfortable CloudPanel + Dmail deployment
- At least 40 GB disk; more if you keep a large local backup history
- A public IPv4 address and, optionally, a public IPv6 address
- Systemd, for automatic updates (backup scheduling runs inside the Dmail container)

### Network

The following ports must be reachable from the internet:

| Port | Protocol | Purpose |
|---|---|---|
| 25 | TCP | SMTP between mail servers |
| 465 | TCP | SMTP submission with implicit TLS |
| 587 | TCP | SMTP submission with STARTTLS |
| 143 | TCP | IMAP with STARTTLS |
| 993 | TCP | IMAP with implicit TLS |
| 110 / 995 | TCP | POP3 / POP3S (optional; POP3S host port is bound to loopback `127.0.0.1` by default) |
| 4190 | TCP | ManageSieve (optional; host port is bound to loopback `127.0.0.1` by default) |
| 80 / 443 | TCP | Web interface and TLS, handled by your reverse proxy |

Outbound port 25 must be open if Dmail sends mail directly. If your provider blocks outbound port 25, configure an SMTP relay in the dashboard instead. **A relay does not solve blocked inbound port 25**; other mail servers must be able to reach your server on port 25 to deliver mail.

### DNS

- Control of the domain used for email, including MX, TXT, and CNAME records
- Ability to set PTR (reverse DNS) records for both IPv4 and IPv6 at your VPS provider
- A hostname for the mail server, referred to in this guide as `mail.example.com`. Replace it with your own hostname.

> [!IMPORTANT]
> If your DNS provider is Cloudflare, the record for `mail.example.com` must be **DNS only** (grey cloud), not proxied. Cloudflare's proxy only handles HTTP/HTTPS ports and will break SMTP, IMAP, and POP3.

### Software

- Docker Engine 24.0.0 or newer
- Docker Compose v2.0.0 or newer (`docker compose`, not the legacy `docker-compose`)
- `git`, `curl`, `openssl`, `python3`, `bash` (required by `scripts/setup.sh`); `jq` is optional for manual API checks
- A synced system clock (NTP); TOTP, TLS validation, and Dmail Doctor clock checks depend on it

## 2. Preflight checks

Run the preflight script from a clone of this repository, or run the commands manually. The script checks Docker, Compose, mail ports, time sync, disk, CPU, memory, and network information. It does not modify your server.

```bash
git clone https://github.com/danar112/Dmail-mail-server.git /opt/dmail
cd /opt/dmail
sudo ./scripts/preflight.sh
```

The checks below are equivalent and work in the current pre-release:

```bash
docker version && docker compose version
sudo ss -tlpn | grep -E -w '25|110|143|465|587|993|995|4190' || true
timedatectl status
df -h /
ip -brief addr
```

Expected result:

- Docker Engine is 24.0.0 or newer and the daemon is reachable.
- Compose is v2.0.0 or newer.
- No other mail service is listening on ports 25, 110, 143, 465, 587, 993, 995, or 4190. Ports 80 and 443 are normally occupied by CloudPanel's Nginx or your own reverse proxy and are not a conflict. Loopback ports 8080/8081 may also be occupied by CloudPanel; fresh setup selects free 18080+/18081+ ports automatically.
- `NTP synchronized: yes`.
- Enough free disk space for mailboxes and backups.

> [!TIP]
> **1 GB VPS trial:** use the default prebuilt image (do **not** build from source), add a 2 GB swap file, and use a lightweight reverse proxy such as Caddy or Nginx instead of CloudPanel. `scripts/preflight.sh` reports the detected CPU core count, memory, and whether source builds would be CPU-limited.
>
> ```bash
> sudo fallocate -l 2G /swapfile
> sudo chmod 600 /swapfile
> sudo mkswap /swapfile
> sudo swapon /swapfile
> echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
> ```
>
> On hosts with 6 or fewer CPU cores, `scripts/setup.sh --build` limits Cargo to 1 job on 1–2 cores or under 2 GB RAM, 2 jobs on 3–4 cores, and 3 jobs on 5–6 cores. Hosts with more than 6 cores use full Cargo parallelism. Source builds on 1 GB RAM are still likely to run out of memory even with 1 job; use the prebuilt image.

If Postfix, Exim, or another MTA is installed on the host, preserve any queued mail and stop/disable it before continuing:

```bash
sudo systemctl status postfix 2>/dev/null || true
sudo postqueue -p 2>/dev/null || true
sudo systemctl disable --now postfix 2>/dev/null || true
```

Queued mail remains in the old Postfix queue and is not migrated by Dmail. Sites on the same host that send mail through local `sendmail` need to be configured to relay through an SMTP endpoint after Postfix is disabled. Repeat the check for Exim if it is installed.

## 3. DNS and PTR records

Replace every value in angle brackets with your own. `mail.example.com` is the hostname clients use for SMTP and IMAP, and it is the name on your TLS certificate.

| Type | Name | Value | Notes |
|---|---|---|---|
| A | `mail` | `<IPv4 of your VPS>` | DNS only if using Cloudflare |
| AAAA | `mail` | `<IPv6 of your VPS>` | DNS only if using Cloudflare; omit if you do not use IPv6 |
| MX | `@` | `mail.example.com` | Priority 10 |
| TXT | `@` | `v=spf1 mx -all` | If you send through a relay, include the relay's SPF mechanism instead |
| TXT | `<selector>._domainkey` | `v=DKIM1; ...` | Create from the DKIM record generated in Dmail |
| TXT | `_dmarc` | `v=DMARC1; p=none; rua=mailto:dmarc@example.com` | Start with monitoring, then move to `quarantine` or `reject` after reviewing reports |
| CNAME | `autodiscover` | `mail.example.com` | Used by clients that support autodiscover |
| CNAME | `autoconfig` | `mail.example.com` | Used by clients that support autoconfig |

Optional SRV records for client auto-discovery:

```text
_imap._tcp          SRV 0 1 143 mail.example.com.
_imaps._tcp         SRV 0 1 993 mail.example.com.
_submission._tcp    SRV 0 1 587 mail.example.com.
_submissions._tcp   SRV 0 1 465 mail.example.com.
_smtps._tcp         SRV 0 1 465 mail.example.com.
_autodiscover._tcp  SRV 0 1 443 mail.example.com.
_caldavs._tcp       SRV 0 1 443 mail.example.com.
_carddavs._tcp      SRV 0 1 443 mail.example.com.
```

Dmail serves public Thunderbird autoconfig and Outlook Autodiscover XML endpoints
(see section 7). If you create the `autoconfig`/`autodiscover` CNAMEs, their
TLS certificate must include those hostnames (for example a SAN certificate
covering `mail.example.com`, `autoconfig.example.com`, and
`autodiscover.example.com`), or point clients directly at the equivalent paths
on `mail.example.com`.

**PTR (reverse DNS)** records are set at your VPS provider, not in your domain's DNS zone:

- `<IPv4 of your VPS>` → `mail.example.com`
- `<IPv6 of your VPS>` → `mail.example.com` (if you use IPv6)

The PTR record must match the hostname used in SMTP greetings and TLS. Incorrect PTR records are a common reason large providers reject or spam-folder your mail.

## 4. Installation path A: CloudPanel

> [!NOTE]
> This path is the primary deployment target and was validated on a real Ubuntu 26.04.1 LTS + CloudPanel 6.0.8 server (Docker 29.1.3, Compose 2.40.3) as validation step U1: Stalwart + Dmail containers healthy, CloudPanel reverse proxy/TLS for the DNS-only mail hostname, MX/SPF/DKIM/DMARC records and Doctor checks verified. Remaining U2–U6 validation (mail delivery with external providers, backup/restore, soak) is still in progress. See [`docs/cloudpanel-tutorial.md`](cloudpanel-tutorial.md) for the step-by-step tutorial using only angle-bracket placeholders, and [`deploy/cloudpanel/README.md`](../deploy/cloudpanel/README.md) for the complete validated runbook and vhost template.

1. Install Docker Engine and the Docker Compose plugin using Docker's official Ubuntu instructions for Ubuntu 26.04.
2. Add your admin user to the `docker` group, or run setup commands with `sudo`. Log out and back in after changing group membership.
3. Create the DNS-only `mail.example.com` record pointing to your VPS. Do not enable the Cloudflare proxy.
4. Run the preflight checks and disable any host mail service as described in sections 2 and 3.
5. Clone Dmail to `/opt/dmail` and run the setup script:
   ```bash
   cd /opt/dmail
   DMAIL_MAIL_HOSTNAME=mail.example.com DMAIL_PRIMARY_DOMAIN=example.com ./scripts/setup.sh
   ```
   Run it as a user that can access Docker (or with `sudo` when using the system Docker daemon). The script generates `.env` secrets, auto-selects free 18080+/18081+ loopback ports when CloudPanel already occupies 8080/8081, starts Stalwart, bootstraps it, creates a Dmail API key, creates the Stalwart `submission` (587) and `imap` (143) listeners, configures a persistent `Log` tracer in the Stalwart data volume, syncs Stalwart's `defaultHostname` to `DMAIL_MAIL_HOSTNAME` (restarting Stalwart when it changes), and pulls and starts the versioned Dmail image (it persists `DMAIL_IMAGE` in `.env`; no local Rust/Node build is performed). Optional POP3S/ManageSieve bind to `127.0.0.1` by default (`STALWART_POP3S_BIND`/`STALWART_SIEVE_BIND`; set `0.0.0.0` only with firewall rules). Use `./scripts/setup.sh --build` or `DMAIL_BUILD_FROM_SOURCE=1` only when developing locally; build parallelism is limited automatically on hosts with 6 or fewer CPU cores. Install the optional host-side updater separately with `sudo ./scripts/install-updater.sh` (see Section 11).
6. In CloudPanel, create a reverse-proxy site for `mail.example.com` that forwards HTTPS traffic to the Dmail loopback upstream from `.env` (`DMAIL_HTTP_PORT`, commonly `18080` on CloudPanel because Nginx listens on 8080). Issue a Let's Encrypt certificate with `clpctl lets-encrypt:install:certificate --domainName=mail.example.com`. CloudPanel's generated vhost does not include Dmail's required SSE/upload settings; apply [`deploy/cloudpanel/nginx.conf`](../deploy/cloudpanel/nginx.conf) or ensure `client_max_body_size 32m;`, `proxy_http_version 1.1;`, `proxy_set_header Connection "";`, `proxy_buffering off;`, and `proxy_cache off;` are present, then run `nginx -t && systemctl reload nginx`.
7. Deploy the same certificate to Stalwart and configure automatic renewal (do not run a second ACME client inside Stalwart). Run the hook once after issuance, then wire it to renewal through your ACME deploy hook or the provided systemd timer:
   ```bash
   cd /opt/dmail
   sudo ./scripts/deploy-stalwart-cert.sh \
     --cert /path/to/live/fullchain.pem \
     --key /path/to/live/privkey.pem \
     --hostname mail.example.com \
     --env-file /opt/dmail/.env
   ```
   The script validates the PEM/key pair and hostname with OpenSSL, stores the certificate in Stalwart via the loopback management API, sets it as the default certificate, and runs `ReloadTlsCertificates` without restarting containers. It never prints the private key or token. For Certbot, install `deploy/certbot-deploy-hook.sh` as `/etc/letsencrypt/renewal-hooks/deploy/dmail-stalwart-cert.sh` (adjust `DMAIL_DIR` if the repo is not at `/opt/dmail`). CloudPanel versions differ in certificate paths and hook support; locate the live certificate paths in the CloudPanel reverse-proxy configuration, run the script once, then install `deploy/dmail-cert-deploy.service` and `.timer` (replace hostname/certificate paths and enable the timer) so renewals deploy automatically with `--if-changed`. See [`deploy/README.md`](../deploy/README.md) for details. Verify the served certificate and Dmail Doctor after renewal.
8. Open only the required ports in the firewall. CloudPanel's default UFW rules allow 80/443 only from Cloudflare ranges, so add direct `ufw allow 80/tcp` and `ufw allow 443/tcp` for a DNS-only mail hostname, plus 25/465/587/143/993. Docker-published ports bypass UFW: optional POP3S/ManageSieve bind to `127.0.0.1` by default; keep admin loopback ports private and add explicit `DOCKER-USER` rules or provider firewall rules when exposing optional ports:
   ```bash
   sudo ufw allow 80/tcp
   sudo ufw allow 443/tcp
   sudo ufw allow 25/tcp
   sudo ufw allow 465/tcp
   sudo ufw allow 587/tcp
   sudo ufw allow 143/tcp
   sudo ufw allow 993/tcp
   # Persistent backstop for Docker-published optional ports (persist with your firewall tooling):
   sudo iptables -I DOCKER-USER -p tcp -m multiport --dports 995,4190 -j DROP
   ```
   Verify from an external host that only 25/465/587/143/993 and 80/443 respond; see [`deploy/cloudpanel/README.md`](../deploy/cloudpanel/README.md) and [`docs/cloudpanel-tutorial.md`](cloudpanel-tutorial.md).
9. Continue with [First-run setup](#6-first-run-setup). After publishing DNS records, flush local caches and restart Dmail before running Doctor if negative caching hides new SPF/DMARC/DKIM records:
   ```bash
   sudo resolvectl flush-caches
   cd /opt/dmail
   sudo docker compose -p dmail --env-file .env -f compose.yaml restart dmail
   sudo docker compose -p dmail --env-file .env -f compose.yaml exec -T dmail dmail doctor
   ```
   When uninstalling later, delete the CloudPanel site (`printf 'yes\n' | clpctl site:delete --domainName=mail.example.com`) before removing its certificate files so Nginx config remains valid.

## 5. Installation path B: generic Docker

This path is for a VPS that does not use CloudPanel. It uses Docker Compose and your own reverse proxy.

> [!NOTE]
> The Compose stack and setup script have been validated locally. Ready-to-adapt Nginx and Caddy reverse-proxy examples plus the Stalwart certificate deploy hook/service/timer are in [`deploy/`](../deploy/README.md).

1. Install Docker Engine 24+ and the Compose plugin on Ubuntu 26.04 (or another supported distribution).
2. Create the DNS-only `mail.example.com` record, MX, SPF, DKIM, DMARC, and PTR records from section 3.
3. Clone Dmail to `/opt/dmail` and run the setup script as a user with Docker access (or with `sudo` when using the system Docker daemon), setting `DMAIL_MAIL_HOSTNAME`, `DMAIL_PRIMARY_DOMAIN`, and `DMAIL_DOCTOR_DNS_SERVER` if needed. The script also configures Stalwart's submission (587) and IMAP (143) listeners and persistent log directory:
   ```bash
   cd /opt/dmail
   sudo DMAIL_MAIL_HOSTNAME=mail.example.com DMAIL_PRIMARY_DOMAIN=example.com ./scripts/setup.sh
   ```
   Dmail logs JSON by default (`DMAIL_LOG_FORMAT=json`); set `DMAIL_LOG_FORMAT=text` for human-readable local logs. Both containers use Docker `json-file` rotation (`DMAIL_LOG_MAX_SIZE=10m`, `DMAIL_LOG_MAX_FILES=5`), and Stalwart writes daily rotated logs in its data volume. See [Structured logs and request IDs](#structured-logs-and-request-ids).

   The setup script pulls the published image for the checked-out version by default (`ghcr.io/danar112/dmail-mail-server:<version>`), so a 1 GB VPS does not need to compile Rust/Node. To build from source instead, run `sudo DMAIL_MAIL_HOSTNAME=mail.example.com DMAIL_PRIMARY_DOMAIN=example.com ./scripts/setup.sh --build` (or set `DMAIL_BUILD_FROM_SOURCE=1`); on hosts with 6 or fewer CPU cores Cargo jobs are capped automatically (1 job on 1–2 cores or <2 GB RAM, 2 on 3–4 cores, 3 on 5–6 cores), while hosts with more than 6 cores use full parallelism. Override with `DMAIL_BUILD_JOBS` if needed. The web build caps Node's heap at 1024 MB by default (512 MB under 2 GB RAM). Keep `DMAIL_IMAGE` unset or use a pinned `image@sha256:...` digest; pinned digests and custom references are preserved on re-runs, while unpinned official tags are refreshed to the repository version.
4. Install Nginx or Caddy on the host and reverse-proxy `mail.example.com` to Dmail on loopback (`127.0.0.1:8080` by default) using the examples in `deploy/nginx/dmail.conf` or `deploy/Caddyfile`. The examples disable response buffering for the SSE stream, allow 32 MB webmail uploads, and forward all autoconfig/autodiscover paths.
   ```bash
   # Nginx example (adjust hostname/certificate paths first):
   sudo cp deploy/nginx/dmail.conf /etc/nginx/sites-available/dmail.conf
   sudo ln -s /etc/nginx/sites-available/dmail.conf /etc/nginx/sites-enabled/dmail.conf
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot --nginx -d mail.example.com

   # Caddy example (automatic HTTPS):
   sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
   # Replace mail.example.com in /etc/caddy/Caddyfile first, then:
   sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
   ```
5. Obtain a TLS certificate for `mail.example.com` and deploy it to Stalwart so SMTP/IMAP use the same trusted certificate (the reverse proxy `deploy/` examples cover the HTTPS web certificate; include `autoconfig`/`autodiscover` CNAME names in the SANs if you use them):
   ```bash
   cd /opt/dmail
   sudo ./scripts/deploy-stalwart-cert.sh \
     --cert /etc/letsencrypt/live/mail.example.com/fullchain.pem \
     --key /etc/letsencrypt/live/mail.example.com/privkey.pem \
     --hostname mail.example.com \
     --env-file /opt/dmail/.env
   ```
   For automatic renewal, install the Certbot deploy hook (`deploy/certbot-deploy-hook.sh` -> `/etc/letsencrypt/renewal-hooks/deploy/dmail-stalwart-cert.sh`) or use the example systemd service/timer in `deploy/README.md`. The script validates the pair/hostname, sets Stalwart's default certificate, and reloads TLS certificates without printing secrets. Confirm with `openssl s_client -connect mail.example.com:993 -servername mail.example.com` and Dmail Doctor.
6. Open ports 25, 465, 587, 143, and 993 in your firewall. Keep ports 80/443 for the reverse proxy.
7. Continue with [First-run setup](#6-first-run-setup).

Automatic update installation requires systemd on the host and the host-side `dmail-updater` service (`sudo ./scripts/install-updater.sh`, see Section 11). Without it, updates are manual.

## 6. First-run setup

1. Open `https://mail.example.com/setup` (or `http://127.0.0.1:8080/setup` locally) and complete the one-time setup using the `DMAIL_SETUP_TOKEN` from `.env`. There is no default password.
2. Create the superadmin account. Strong password rules apply, and TOTP enrollment is required before the panel is fully usable.
3. Add your first domain. Dmail creates it in Stalwart and shows the generated DNS records (MX, SPF, DKIM, DMARC, autodiscover/autoconfig, and more) with a copy button. After publishing records, use **Verify public DNS** next to the domain to run the full Doctor-style checklist through the configured resolver: MX, SPF, DMARC, DKIM, mail-host A/AAAA, IPv4/IPv6 PTR, `autoconfig`/`autodiscover` CNAMEs, and IMAP/IMAPS/submission/submissions/SMTPS/autodiscover SRV records, with per-record status, remediation hints, and the `domain.dns_checked` audit entry. **Rotate DKIM** generates new Ed25519/RSA keys, moves previous active keys to `retiring`, and deletes older inactive keys; publish the new selector TXT records, keep the retiring selector records for at least the DNS TTL/overlap window, then remove them. The action is recorded as `domain.dkim_rotated`, and private key material is never returned or logged.
4. Create a test mailbox. You can add single-destination aliases, set one catch-all address per domain, and create mailing lists/distribution groups for multiple recipients.
5. In **Outbound mail** (superadmin only), choose direct MX delivery or an authenticated SMTP relay. Relay passwords are encrypted at rest and never displayed again; use **Test relay connection** to verify DNS, TLS, and AUTH before saving. Changes apply through Stalwart's `ReloadSettings` action. In **Security policy** (superadmin only), tune admin/mailbox session hours, idle timeouts, failed-login lockouts, and minimum password lengths; changes apply to new logins, lockout calculations, password changes/creation, and the next request's idle check. In **Antispam settings**, administrators can enable or disable Stalwart's spam filter, set spam/reject/discard thresholds (0 disables reject/discard), toggle trusted contacts/replies, and manage blocked/trusted domain lists (exact domains or `*.domain`, up to 100 each). Domain lists sync to Stalwart's `blocked-domains`/`trusted-domains` lookup namespaces and trigger `ReloadLookupStores`; no antivirus engine is included.
6. In **Backup & restore** (superadmin only), keep the default local shared-volume target or select **S3-compatible storage** and fill endpoint, region, bucket, key prefix, access key ID, and secret key. Use **Test S3 connection** before saving, set the schedule interval and successful-run retention, save, then use **Backup now** and confirm the history shows a successful run with Stalwart and Dmail artifact sizes. See [Backups](#8-backups) for what is included and the restore runbook.
7. In **Failure notifications** (superadmin only), enable the background monitors and choose an administrator email address and/or a webhook URL. Enter an optional From address and webhook signing secret, tune the disk, TLS expiry, queue, and cooldown thresholds, save, then press **Send test notification** and confirm **Recent deliveries** shows Delivered. See [Failure notifications](#9-failure-notifications).
8. In **Anti-abuse limits** (superadmin only), review and adjust sends per hour per authenticated user and sender domain, maximum recipients, maximum message and attachment sizes, and maximum attachments. Save to apply the limits through Stalwart and webmail immediately. See [Anti-abuse limits](#10-anti-abuse-limits).
9. Use **Mail queue** to inspect blocked messages, see recipient errors, retry delivery, or cancel a message, **Server and delivery logs** to search recent Stalwart events by text or level, and **Security audit log** to search/filter audit events by text, result, and actor with pagination, export the filtered results as CSV/JSON (audited), and let superadmins configure the retention window (default 90 days; expired events are pruned on save and hourly).
10. Tell mailbox users to sign in at `https://mail.example.com/account/login`. From `/account` they can change their display name and password, enable Dmail web TOTP with recovery codes, and create labeled app passwords with optional expiry for mail clients. **Open webmail** takes them to `/mail` to browse folders, read and search mail, compose/send in rich-text or plain-text mode with optional attachments (default limits: 10 files / 10 MB total, adjustable under Anti-abuse limits), reply, reply all, forward, flag, move, delete, and download attachments. Compose To/Cc/Bcc fields offer recent recipient suggestions learned from that mailbox's previous successful sends (stored per Stalwart account in Dmail SQLite and never shared across mailboxes). Messages in the list are grouped into conversations by default; use the **Grouped / Ungrouped** toggle next to the quick filters or the conversation-grouping checkbox in `/account` → **Preferences** to switch. Compose drafts save automatically to Stalwart's Drafts folder, can be reopened with recipients, Bcc, body, and attachments intact, and are removed after sending or when discarded; rich messages include both text and sanitized HTML parts. Use message checkboxes or **Select all on page** to run bulk actions (mark read/unread, star/unstar, archive, move, mark spam/not spam, add/remove label, delete). **Archive** creates a role-`archive` folder named `Archive` in Stalwart on first use. **Mark spam** moves messages to Junk and sets `$junk`; **Not spam** moves them to Inbox and sets `$notjunk`; these feed Stalwart's native spam classifier when it is enabled. Under **Mail labels** on `/account`, users can create up to 30 labels and delete them with confirmation; `/mail` shows labels in the sidebar, lets the reader toggle them, adds/removes them in bulk, and filters messages by label across folders. Label definitions live in Dmail SQLite and message membership uses Stalwart keyword atoms (`dmail-label-*`); deleting a label also removes its keyword from matching messages. `/mail` refreshes automatically through an authenticated SSE stream backed by Stalwart JMAP change tracking, with a 15-second polling fallback if the stream is unavailable. **Enable notifications** in the webmail header asks the browser for permission and then shows sender/subject notifications when inbox unread mail increases; notifications are optional and never sent without permission. When reading a message that belongs to a multi-message conversation, the reader shows a **Conversation** panel listing the thread in chronological order; click another entry to switch the open message. Single-message threads do not show the panel. Use the **All / Unread / Starred / Attachments** quick-filter buttons above the message list, or keyboard shortcuts when enabled (`c` compose, `/` search, `j`/`k` next/previous, `r`/`a`/`f` reply/reply all/forward, `u` read/unread, `s` star, `e` archive, `Esc` close/clear). `/account` → **Preferences** lets each user choose **Comfortable** or **Compact** message-list density, enable/disable keyboard shortcuts, and toggle conversation grouping in the message list. HTML is rendered in a sandboxed frame with remote images blocked until explicitly loaded; attachments are not scanned for malware. Theme, timezone, and email signature can be set under **Preferences** on `/account`. Under **Vacation auto-reply** they can enable an auto-reply, under **Sender allow / deny lists** they can add exact sender email addresses or domains (up to 100 per list; deny rules run first and mark Junk + move to the Junk folder, allow rules mark `$notjunk` and keep in Inbox), and under **Mail filters** they can create simple rules (From/To/Subject/Body contains → move to folder, mark read, star, delete, or add a custom label). A label filter stores the mailbox label keyword (`dmail-label-*`) and applies it with Sieve `imap4flags addflag`; delete or update filters using a label before deleting that label. Dmail compiles filters and vacation together into one active Sieve script named `dmail-filters` in Stalwart; avoid editing that script outside Dmail.
11. Run **Dmail Doctor** from the admin console, or from the host:
   ```bash
   cd /opt/dmail
   sudo docker compose exec dmail dmail doctor
   sudo docker compose exec dmail dmail doctor --json
   ```
   Resolve the reported DNS, relay, port, TLS, clock, disk, memory, backup, SQLite integrity, mail queue, and update-check warnings as needed. For bug reports, use **Dmail Doctor → Download diagnostics bundle** in `/admin`; the JSON attachment contains system/Doctor data and redacted Dmail/Stalwart logs without passwords, tokens, email content, or private keys.
12. Verified automatic updates, 24-hour/real-VPS benchmark reports, and CloudPanel validation remain planned before `1.0.0`.

### Break-glass administrator recovery

If no administrator can sign in or an account is locked, run the local recovery CLI from the host while the container is running (it edits only Dmail's SQLite database and never calls Stalwart):

```bash
cd /opt/dmail
sudo docker compose exec dmail dmail admin list
sudo docker compose exec dmail dmail admin reset-password --email admin@example.com
# For scripted recovery, provide the new password on stdin instead of generating one:
printf '%s\n' 'new strong password 123' | sudo docker compose exec -T dmail dmail admin reset-password --email admin@example.com --password-stdin
sudo docker compose exec dmail dmail admin disable-2fa --email admin@example.com
sudo docker compose exec dmail dmail admin unlock --email admin@example.com
```

- `reset-password` reactivates the account, clears login lockout, revokes all active admin sessions, and prints a generated temporary password once unless `--password-stdin` is used. Change the temporary password after signing in.
- `disable-2fa` clears TOTP and recovery codes, revokes sessions, and forces TOTP enrollment again at the next sign-in.
- `unlock` clears the login lockout without changing the password or TOTP.
- Each action writes a `break_glass` audit entry (`admin.password_reset`, `admin.totp_reset`, or `admin.unlocked`). Treat local shell/Docker access as a trusted administrative capability.

## 7. Connect a mail client

### Automatic configuration (autoconfig / Autodiscover)

Dmail serves public client-configuration endpoints from the same reverse proxy:

| Client | Endpoint |
|---|---|
| Thunderbird `autoconfig.<domain>` | `https://autoconfig.example.com/mail/config-v1.1.xml?emailaddress=user@example.com` |
| Thunderbird `.well-known` | `https://example.com/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=user@example.com` |
| Path form (any host) | `https://mail.example.com/autoconfig/example.com/mail/config-v1.1.xml` |
| Outlook Autodiscover | `POST https://autodiscover.example.com/autodiscover/autodiscover.xml` (also `/Autodiscover/Autodiscover.xml` and GET with `?email=user@example.com` for testing) |

The XML returned uses IMAP 993 SSL/TLS, IMAP 143 STARTTLS, POP3 995 SSL/TLS,
SMTP 465 SSL/TLS, and SMTP 587 STARTTLS, with `DMAIL_MAIL_HOSTNAME` as the
server hostname (falling back to `mail.<email-domain>`). The endpoints expose
only public connection settings and require no authentication. For clients
that probe `autoconfig.<domain>` or `autodiscover.<domain>`, publish the DNS
CNAMEs from section 3 and make sure the HTTPS certificate covers those names;
otherwise configure the client manually with the settings below.

### Manual settings

Use these settings for any standard IMAP/SMTP client. Replace `user@example.com` with the mailbox address.

| Setting | Value |
|---|---|
| Incoming mail | `mail.example.com`, IMAP, port 993, SSL/TLS |
| Incoming mail (STARTTLS) | `mail.example.com`, IMAP, port 143, STARTTLS |
| Outgoing mail | `mail.example.com`, SMTP, port 465, SSL/TLS (or 587, STARTTLS) |
| Username | `user@example.com` |
| Password | Mailbox password, or an app password when TOTP is enabled |

Create an **app password** for each mail client at `https://mail.example.com/account` (or `http://127.0.0.1:8080/account` locally). App passwords can be named, given an expiry, revoked individually, and are shown only once. Dmail web TOTP (managed in the account portal) currently protects Dmail web sign-in; IMAP/SMTP clients do not yet use OAuth or Dmail TOTP, so use app passwords for mail clients and keep mailbox passwords strong.

Thunderbird can discover the settings automatically when `autoconfig.example.com` points at Dmail; Outlook can use the `autodiscover.example.com` CNAME/SRV record or the manual settings above. Tested clients and screenshots will be published with the first release. If your client asks whether to trust the certificate, stop and verify that the hostname and certificate match before continuing.

> [!WARNING]
> Dmail does not include an antivirus scanner in the default stack. Attachments are not scanned for malware. Treat unexpected attachments with caution.

## 8. Backups

> [!NOTE]
> Backup configuration, scheduling, retention, manual runs, S3 connection tests, optional client-side encryption, and restore/decrypt procedures are available. Client-side encryption is optional and off by default; without it, protect the local volume and S3 bucket with disk permissions, bucket policies, TLS, and server-side encryption where available.

Each backup run creates two artifacts:

- **Stalwart data-store backup:** Stalwart's native online backup (`StoreMaintenance` task of type `backup`) of its RocksDB data store. With the default Stalwart configuration (`Default` blob store), this includes accounts, domains, mailbox metadata, configuration objects, DKIM keys, and message blobs/attachments.
- **Dmail SQLite snapshot:** a consistent `VACUUM INTO` copy of Dmail's control-plane database (admins, encrypted TOTP/recovery/S3/relay secrets, settings, preferences, labels, filters, audit logs, backup history).

Keep these **outside** the automated backup as well:

- `.env` (contains `DMAIL_MASTER_KEY`, `DMAIL_SETUP_TOKEN`, and `DMAIL_STALWART_TOKEN`)
- `secrets/stalwart-admin.json` (Stalwart administrator recovery credential)
- the Stalwart `stalwart-etc` volume's `/etc/stalwart/config.json` (for example, `docker compose cp stalwart:/etc/stalwart/config.json ./stalwart-config.json`)

The Dmail snapshot's encrypted secrets (TOTP, relay password, S3 secret key) require the same `DMAIL_MASTER_KEY` to decrypt after restore. Without it, restore the database anyway and use the local break-glass CLI plus re-enter secrets.

### Configure backups

1. Sign in as a **superadmin** and open **Admin → Backup & restore** (`/admin`).
2. Choose a destination:
   - **Local shared volume (default):** the Compose stack mounts the `dmail-backups` volume at `/backups` in both containers. Stalwart writes `/backups/stalwart/backup-<timestamp>/`, and Dmail writes `/backups/dmail/dmail-<run>-<timestamp>.db` (`.enc` suffix on files when client-side encryption is enabled). The volume persists across container recreation; include it in host-level snapshots and ensure it has free space for current data plus retained copies.
   - **S3-compatible storage:** enter an `http://` or `https://` endpoint (without bucket/path), region, existing bucket name, key prefix (default `dmail/`), access key ID, and secret key. Addressing is path-style (`endpoint/bucket/key`). Stalwart backups are stored under `<prefix>stalwart/backup-<timestamp>/` and Dmail snapshots under `<prefix>dmail/dmail-<run>-<timestamp>.db` (`.enc` suffix when encrypted). The credentials are sent to Stalwart for its native backup upload and encrypted in Dmail SQLite for its own upload, connection test, and retention cleanup; the secret is never returned by the API or shown in the UI again. With client-side encryption enabled, Stalwart stages each backup locally in the shared volume, Dmail encrypts the files, uploads them to S3, and removes the local staging directory. The bucket must already exist and credentials need permission to list the bucket, put objects, and delete objects (for example `s3:ListBucket`, `s3:PutObject`, `s3:DeleteObject` scoped to the bucket/prefix).
3. Use **Test S3 connection** to verify the endpoint and bucket before relying on it. Errors from S3 are shown in the UI without including the secret key.
4. Set **Schedule every (hours)** (default 6, range 1–168) and **Retention (successful runs)** (default 28, range 1–365). Scheduled backups are enabled by default on the local target; the scheduler runs inside Dmail and is single-flight.
5. **Optional — Client-side backup encryption:** enable **Encrypt backups before storage** and enter or **Generate key** a 64-hex-character key (`openssl rand -hex 32`). Dmail encrypts every Stalwart backup file and the Dmail SQLite snapshot as authenticated **`DMENC1`** ChaCha20-Poly1305 containers (1 MiB independently authenticated chunks, unique nonce prefix per file) before they reach local or S3 storage; snapshot names gain a `.db.enc` suffix and each Stalwart file gains `.enc`. The key is stored encrypted under `DMAIL_MASTER_KEY` and never returned by the API, so **copy and store it outside the server** (password manager/offline backup): without the key, no encrypted backup can be restored. Losing `DMAIL_MASTER_KEY` also prevents Dmail from reading the stored key. Changing/rotating the key affects future runs only; older backups still require the previous key. Client-side encryption is optional and off by default; existing unencrypted backups remain restorable.
6. Save, click **Backup now** for an immediate run, and confirm the history shows **Success** with Stalwart and Dmail sizes and names. Failures show the recorded error; interrupted runs are marked failed after a restart.

Retention prunes older **successful** runs after each new success, removing both Dmail snapshots and Stalwart backup folders (local or S3 objects). Failed runs do not count toward retention and their temporary Dmail snapshot is removed. For S3, use a lifecycle rule as an extra safety net for incomplete uploads or orphaned prefixes when credentials/buckets change.

Backup runs, settings changes, connection tests, and completions/failures are recorded in the audit log (`backup.settings_updated`, `backup.tested`, `backup.completed`, `backup.failed`). Stalwart's native backup scheduler is deliberately disabled; Dmail configures the target only for each run and disables it afterward so Dmail's schedule and retention remain authoritative.

### Verify backups and run drills

Before relying on a backup (and periodically after upgrades), validate the artifact without modifying live data. The verifier works on local backup files or directories and S3 artifacts after download; encrypted backups require the 64-hex key via `--key-file` or `DMAIL_BACKUP_ENCRYPTION_KEY`:

```bash
cd /opt/dmail
# SQLite snapshot (choose the .db or .db.enc name from Backup & restore):
sudo docker compose run --rm --no-deps --entrypoint /usr/local/bin/dmail dmail \
  backup verify --from /backups/dmail/<snapshot>.db.enc --key-file /restore/backup.key --json
# Stalwart backup directory:
sudo docker compose run --rm --no-deps --entrypoint /usr/local/bin/dmail dmail \
  backup verify --from /backups/stalwart/<backup-name> --key-file /restore/backup.key --json
```

`dmail backup verify` removes any temporary decrypted copy after validation, checks SQLite `integrity_check` plus the Dmail `instance_state` table for snapshots, and checks Stalwart's `manifest.json` shape plus every manifest-listed file (after decrypting and authenticating `DMENC1` files) for Stalwart backups. Exit status is non-zero for wrong keys, missing files, malformed manifests, or invalid databases. Use `--json` for scripts/audit records.

**Key rotation:** changing the backup encryption key only affects future backups; existing backups remain encrypted with their previous key. Keep old keys labeled by rotation date until those backups expire. To rotate, generate a new key (`openssl rand -hex 32`), save it in Backup & restore (or provide it via the UI), run **Backup now**, verify the new artifact with the new key, and store both keys safely outside the server. Losing `DMAIL_MASTER_KEY` also prevents Dmail from reading the stored key; without the key itself, encrypted backups cannot be recovered.

**Clean-host drill:** restore a backup into a fresh Docker volume/stack (not over production data) using the runbooks below, verify login/mailboxes/Stalwart data, and record the result. For SQLite-only drills, `backup verify` plus `backup restore-sqlite --database /tmp/restored.db --force --key-file ...` on a temporary path is safe. Include `.env` (or at least `DMAIL_MASTER_KEY`), `secrets/stalwart-admin.json`, and Stalwart `config.json` in the drill copy.

### Restore from a local backup

Stop both services before restoring so no process holds the databases open. Replace placeholders with names from **Backup & restore → Backup history**.

```bash
cd /opt/dmail

# 1. Stop Dmail and Stalwart.
sudo docker compose stop dmail stalwart

# 2. Restore Dmail SQLite from /backups/dmail/dmail-<run>-<timestamp>.db (or .db.enc).
# For encrypted snapshots add: --key-file /restore/backup.key (or set DMAIL_BACKUP_ENCRYPTION_KEY).
sudo docker compose run --rm --no-deps --entrypoint /usr/local/bin/dmail dmail \
  backup restore-sqlite --from /backups/dmail/<snapshot>.db --force

# 3. Restore the newest Stalwart backup from /backups/stalwart, or name one explicitly.
# If client-side encryption is enabled, first decrypt into an empty directory:
#   dmail backup decrypt-stalwart --from /backups/stalwart/backup-<timestamp> \
#     --output /restore/stalwart-backup --key-file /restore/backup.key
# Then point --restore-backup at /restore/stalwart-backup instead of /backups/stalwart.
sudo docker compose run --rm --no-deps --entrypoint /usr/local/bin/stalwart stalwart \
  --config /etc/stalwart/config.json --restore-backup /backups/stalwart --force
# To pick a specific backup, add: --backup-name backup-<timestamp>

# 4. Start the stack again.
sudo docker compose up -d stalwart dmail
```

`dmail backup restore-sqlite` verifies SQLite integrity and the Dmail schema before replacing `/data/dmail.db` (or the `--database` path), removes stale `-wal`/`-shm` sidecars, and refuses to overwrite an existing database without `--force`. Stalwart's `--restore-backup` restores into the data store named in `config.json`, verifies staging data, and refuses to overwrite an existing database unless `--force` is supplied. `--force` discards data written after the chosen backup.

### Restore from S3-compatible storage

Download the backup objects with any S3 CLI, for example AWS CLI:

```bash
# Download one Stalwart backup folder (include manifest.json and every chunk under data/).
aws s3 sync \
  s3://<bucket>/<prefix>/stalwart/backup-<timestamp>/ \
  /tmp/stalwart-backup/

# Download one Dmail SQLite snapshot (use .db.enc when encrypted).
aws s3 cp \
  s3://<bucket>/<prefix>/dmail/dmail-<run>-<timestamp>.db \
  /tmp/dmail-snapshot.db

cd /opt/dmail
sudo docker compose stop dmail stalwart

sudo docker compose run --rm --no-deps \
  -v /tmp/dmail-snapshot.db:/restore/dmail-snapshot.db:ro \
  --entrypoint /usr/local/bin/dmail dmail \
  backup restore-sqlite --from /restore/dmail-snapshot.db --force

# Encrypted Stalwart backups: decrypt into an empty host directory first and
# download all *.enc files preserving directory layout, then:
#   dmail backup decrypt-stalwart --from /restore/encrypted --output /restore/plain \
#     --key-file /restore/backup.key
sudo docker compose run --rm --no-deps \
  -v /tmp/stalwart-backup:/restore/stalwart-backup:ro \
  --entrypoint /usr/local/bin/stalwart stalwart \
  --config /etc/stalwart/config.json --restore-backup /restore/stalwart-backup --force

sudo docker compose up -d stalwart dmail
```

Restore into a clean VPS also means restoring `.env`, `secrets/stalwart-admin.json`, and the Stalwart `config.json` beforehand (or recreating the deployment from `scripts/setup.sh` and applying the backup before starting Dmail). Reuse the original `DMAIL_MASTER_KEY` from `.env` so encrypted Dmail secrets remain readable.

### Verify and drill

- After starting, sign in to `/admin` as an administrator, confirm domains/mailboxes/messages are present, check **Backup & restore** history, and check `dmail doctor`.
- A backup that has never been restored is not a tested backup. Restore into a clean environment at least once before going live and periodically after Stalwart/Dmail upgrades.
- Before upgrading Dmail, keep a copy of `.env`, `secrets/`, `config.json`, a Dmail snapshot, and a Stalwart backup outside the server.
- Do not rotate or lose `DMAIL_MASTER_KEY` without re-entering encrypted secrets. When **client-side backup encryption** is enabled, keep the 64-hex backup key (and keys from older backup rotations) outside the server; `dmail backup verify --from PATH --key-file PATH`, `dmail backup restore-sqlite --key-file PATH`, and `dmail backup decrypt-stalwart --from DIR --output DIR --key-file PATH` validate/decrypt backups (or set `DMAIL_BACKUP_ENCRYPTION_KEY`). Without the key, encrypted `DMENC1`/`.enc` artifacts cannot be recovered even with `DMAIL_MASTER_KEY`.

## 9. Failure notifications

Dmail can alert the administrator by email and/or webhook when something needs attention. Configure it as a superadmin under **Admin → Failure notifications** (`/admin`), or through `GET`/`PUT /api/v1/admin/notifications` and `POST /api/v1/admin/notifications/test`.

| Option | Default | Behaviour |
|---|---|---|
| Enable background monitors | off | Runs checks every 60 seconds while enabled; manual test works with saved channel settings even when monitors are off |
| Email administrator | off | Sends plain-text alerts through Stalwart's local SMTP listener (`stalwart:25` in Compose; override with `DMAIL_NOTIFICATION_SMTP_HOST` / `DMAIL_NOTIFICATION_SMTP_PORT`) |
| Administrator email | — | Required for the email channel |
| From address | derived | Optional sender; defaults to `dmail-notifications@$DMAIL_MAIL_HOSTNAME` (`dmail-notifications@localhost` if unset) |
| Webhook | off | HTTP POST JSON to an HTTP(S) URL; redirects are rejected, timeouts are 10 seconds, and URL credentials/control characters/link-local or unspecified literal hosts are rejected |
| Webhook signing secret | — | Optional; encrypted at rest, never returned by the API/UI, and sent as `X-Dmail-Signature: sha256=<hex>` over the raw request body |
| Low disk free-space (%) | 10 | Alerts when free space on `/data` (or `/` outside the container) is at or below the threshold |
| Certificate expiry (days) | 14 | Checks the TLS certificate on `$DMAIL_MAIL_HOSTNAME:993` (requires DNS resolution and `openssl` in the Dmail image) |
| Queue alert threshold | 100 | Alerts when Stalwart's outbound `QueuedMessage` total reaches the threshold |
| Cooldown (minutes) | 60 | Minimum gap between deliveries for the same event type; prevents alert storms |

Events monitored:

- `backup.failed` — queued as soon as a backup run fails (includes run id, trigger, target, and sanitized error; no S3 or other secrets).
- `disk.low` — free space threshold exceeded.
- `certificate.expiring` — certificate expires within the configured number of days (or already expired).
- `queue.high` — Stalwart queue total reaches the configured threshold.
- `service.down` — Stalwart management API cannot be reached or rejects the request.
- `update.available` — a newer stable Dmail release was found; sent once per version (tracked in update state) to configured channels.
- `update.success` — a host updater run completed successfully (includes versions, duration, and rollback flags).
- `update.failed` — a host updater run failed or was rolled back (sanitized error; no secrets or mailbox content).
- `test` — sent only by **Send test notification**; uses the last **saved** channel configuration.

Each channel is attempted up to three times with bounded backoff (0.3 s, 0.9 s); redirects and permanent 4xx responses are not retried. Email uses a minimal SMTP submission to the local Stalwart listener, and webhook payloads contain only the event type, severity, title, message, timestamp, instance hostname, and small event metadata. They never include mailbox content, passwords, tokens, webhook secrets, or other credentials. **Recent deliveries** shows the last 25 attempts with status, attempt count, and error.

> [!NOTE]
> Dmail cannot send an alert while its own container is stopped or the host is down. Use an external uptime monitor/watchdog for that failure mode. Email notifications also depend on Stalwart's local SMTP listener accepting mail from the Dmail container; verify with **Send test notification** after changing network or SMTP settings.

## 10. Anti-abuse limits

Configure anti-abuse limits as a superadmin under **Admin → Anti-abuse limits** (`/admin`), or through `GET`/`PUT /api/v1/admin/antiabuse`. Every save is applied to Stalwart immediately (including `ReloadSettings`) and audited as `antiabuse.updated`.

| Limit | Default | Allowed | Where enforced |
|---|---|---|---|
| Sends per hour per authenticated user | 200 | 1–100000 | Stalwart `MtaInboundThrottle` keyed on `authenticatedAs` (authenticated SMTP submission and JMAP webmail); violation returns temporary `452 4.4.5` |
| Sends per hour per sender domain | 1000 | 1–100000 | Stalwart `MtaInboundThrottle` keyed on `senderDomain` for authenticated sessions; violation returns temporary `452 4.4.5` |
| Maximum recipients per message | 50 | 1–1000 | Stalwart `MtaStageRcpt.maxRecipients` (SMTP RCPT TO, `455 4.5.3`) and webmail recipient validation |
| Maximum message size | 50 MB | 1–100 MB | Stalwart `MtaStageData.maxMessageSize` (SMTP DATA, `552 5.3.4`), `Email.maxMessageSize` (stored messages/JMAP), and webmail |
| Maximum attachment size | 10 MB | 1–20 MB; cannot exceed message size | Stalwart `Email.maxAttachmentSize` and webmail per-file/total attachment validation (the webmail total attachments cap equals this value) |
| Maximum attachments per message | 10 | 1–50 | Webmail compose/draft validation only (Stalwart has no attachment-count limit; this is a documented gap) |

Notes and Stalwart gaps:

- Stalwart's inbound throttles **defer** over-limit authenticated senders with a temporary `452 4.4.5 Rate limit exceeded` error rather than permanently rejecting them; clients may retry later. Webmail maps this and queue/system-full errors to clear HTTP errors (`429 send_rate_limited`, or 400 for recipient/size limits).
- The Stalwart defaults (sender-IP 5 connections/second and sender-domain-to-recipient 25/hour) remain in place in addition to the two Dmail-managed throttles. The Dmail UI/API only updates the two throttles whose descriptions start with `Dmail:`.
- Limits apply to both SMTP submission/JMAP webmail and webmail compose/drafts. An existing draft is also subject to the current limits when saved or sent. The webmail JSON request limit is 32 MB to fit a 20 MB base64 attachment.
- **No public registration:** Dmail has no self-signup endpoint. The first administrator requires the one-time setup token, and additional mailboxes/domains are created only by signed-in administrators.
- **Queue/send-volume warning:** the Anti-abuse card shows the current Stalwart queued-message count and warns when it reaches **Failure notifications → Queue alert threshold**. The background notification monitor also sends the `queue.high` alert through the configured email/webhook channels. There is no separate per-hour delivery-volume counter beyond the throttles and queue alert.
- No antivirus or message-content scanning is added.

## 11. Updates

The `/admin` console includes a sticky section navigator, consistent responsive cards/tables/badges and empty/error/loading states, keyboard-scrollable tables with screen-reader labels, and a persistent **English / Bahasa Indonesia** language selector; date/time formatting follows the selected locale via `Intl`.

> [!NOTE]
> `0.4.0-alpha.36` includes both the **Update Center** and the host-side **`dmail-updater`** service. The updater is the only component allowed to talk to Docker Engine for updates; the Dmail container only talks to its Unix socket bind-mounted read-only at `/run/dmail-updater` and never mounts the Docker socket. The release workflow signs `release.json` with the production Ed25519 key (`DMAIL_RELEASE_SIGNING_KEY` Actions secret) and publishes multi-arch images to GHCR with SBOM/provenance attestations. Current published releases are pre-releases, so real installations keep the manual fallback until a signed stable release exists. See [`docs/updates.md`](updates.md) for full details.

### Update Center

Open **Admin → Updates** (`/admin`; `GET /api/v1/admin/updates` is available to verified admins, while policy changes and actions require a superadmin and CSRF) to:

- review the running version, latest stable release, sanitized plain-text release notes, release link, verified manifest metadata (image digest, commit, tested Stalwart version, minimum updater version, safety flags), updater status/version, and update history;
- run **Check for updates now** or wait for the scheduled check (default every 6 hours; configurable 1–168 hours or disabled in the policy form);
- choose **Notify only** (default) or opt-in **Auto-apply** mode, check interval, and a daily UTC maintenance window (may cross midnight; start and end hours must differ).

Dmail checks only the official repository and considers only non-draft, non-prerelease releases with strict `vX.Y.Z` stable tags newer than the running version. It caches the GitHub ETag, backs off on rate limits (`Retry-After` / `X-RateLimit-Reset`), and network failures never affect mail delivery. Before a release is marked eligible, Dmail downloads `release.json`, `release.json.sha256`, and `release.json.sig`, verifies the SHA-256 checksum and Ed25519 signature with the pinned key, rejects malformed/mismatched manifests, requires `auto_update_safe` and `migration_reversible`, rejects major-version upgrades and Stalwart engine changes, and never executes scripts from release assets. New versions show a dismissible banner for admins and trigger one `update.available` notification per version when notification channels are configured. All checks, policy changes, dismissals, apply attempts, and completed runs are recorded in the audit log.

### Host-side dmail-updater service

`scripts/setup.sh` creates `./run/dmail-updater`, which Compose bind-mounts read-only at `/run/dmail-updater`. Install the systemd service from the repository checkout after setup:

```bash
cd /opt/dmail
sudo ./scripts/install-updater.sh
# Rootless Docker or mapped UID/GID:
# sudo ./scripts/install-updater.sh --socket-mode 0666
sudo systemctl status dmail-updater
sudo journalctl -u dmail-updater -f
```

Options include `--project`, `--env-file`, `--user`, `--socket`, `--socket-mode`, `--socket-uid`, `--socket-gid`, `--unit-dir`, `--no-start`, and `--no-enable`. The default state/backup directory is `/var/lib/dmail-updater` (root-only readable, with recent pre-update backups retained, default 10); backups contain a `VACUUM INTO` SQLite snapshot, a copy of `.env`, and Stalwart `config.json`. The updater takes one update at a time and:

1. re-verifies the official release by tag, checksum, Ed25519 signature, image digest, compatibility, and no-downgrade/Stalwart/migration rules;
2. backs up Dmail SQLite, `.env`, and the Stalwart config;
3. pulls the pinned `image@sha256:...` digest;
4. writes `DMAIL_IMAGE` in `.env` (Compose and `scripts/setup.sh` use the pinned image instead of rebuilding);
5. recreates Dmail and polls `/healthz` until the version matches;
6. on failure after changing `.env`, restores the previous image, stops Dmail, restores the SQLite snapshot through the previous image, recreates Dmail, and verifies the previous version's health once.

Dmail polls the updater for pending run results, updates the **Update history** row (`success`, `failed`, or `rolled_back` with duration/rollback/error), emits `update.success`/`update.failed` notifications, and stops showing the release once the running version catches up. The updater socket is narrow and local-only; for rootful Docker use `--socket-uid 10001 --socket-gid 10001` or a compatible group with mode `0660`, while rootless/mapped UID setups may use `--socket-mode 0666` (signature/digest verification still gates every update).

### Manual fallback and CLI

**Manual fallback:** whenever the updater is unavailable, a release is manual-only (major version, `auto_update_safe: false`, irreversible migrations, Stalwart change, missing/invalid manifest), or GitHub cannot be reached, the panel shows explicit manual update steps and does not try to install automatically. Those steps cover backing up Dmail/Stalwart, preserving `.env`/`secrets/`/`config.json`, checking out the release tag and running `./scripts/setup.sh` (which pulls that release's published image; no local rebuild), or following the manual upgrade section, then verifying `/healthz` and Dmail Doctor. Pre-releases are never installed by an updater.

**CLI (inside the Dmail container or via `cargo run --bin dmail --`):**

```bash
sudo docker compose exec dmail dmail update status
sudo docker compose exec dmail dmail update check
sudo docker compose exec dmail dmail update apply
# Add --json for machine-readable output.
# Backup helper used by the updater:
sudo docker compose exec dmail dmail backup snapshot-sqlite --output /tmp/dmail-snapshot.db
```

`apply` requests a verified update over the host updater Unix socket (`/run/dmail-updater/updater.sock` by default; override with `DMAIL_UPDATER_SOCKET`). Without the host updater, `apply` returns a clear `updater_unavailable` error and the manual instructions remain authoritative.

## 12. Verification

> [!NOTE]
> `dmail doctor` is available in current pre-releases; the full end-to-end verification flow will be finalized for Dmail `1.0.0`.

Before handing the server to users:

1. Visit `/healthz` on the server. It should return HTTP 200 with the running Dmail version.
   For a fresh **local** Compose stack (with `DMAIL_COOKIE_SECURE=false` on loopback), the repeatable U2 admin/mailbox validation script checks superadmin setup + TOTP, domain/DKIM/DNS zone records, mailbox/alias creation, webmail login/logout, IMAP/SMTP login, and audit entries without printing secrets:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u2_validation.py --env-file .env
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u2_validation.py --env-file .env --json
   ```
   It requires a fresh (uninitialized) setup state and uses `DMAIL_SETUP_TOKEN`, `DMAIL_HTTP_PORT`, `STALWART_IMAP_PORT`, and `STALWART_SUBMISSION_PORT` from the env file. See [`docs/validation/u2-local.md`](validation/u2-local.md) for the recorded local run and findings.
   For the local **U3 mail-flow** validation (SMTP submission -> webmail, webmail -> IMAP with an app password, DKIM-Signature, SPF/DMARC/DKIM zone records, and unauthenticated open-relay rejection on the SMTP port; PTR/external provider checks remain real-server steps), run against another fresh local stack:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u3_validation.py --env-file .env
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u3_validation.py --env-file .env --json
   ```
   It also reads `STALWART_SMTP_PORT` for the open-relay check. See [`docs/validation/u3-local.md`](validation/u3-local.md).
   For the local **U4 security and resilience** validation (HTTP security headers/strict CSP, Compose container hardening and loopback/optional port bindings, mail listener TLS, auth/CSRF gates, admin/mailbox brute-force lockout, Dmail restart persistence, and Stalwart outage error/recovery), run against another fresh local stack with Docker CLI access and the Compose project name:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u4_validation.py --env-file .env --project dmail
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u4_validation.py --env-file .env --project dmail --json
   ```
   See [`docs/validation/u4-local.md`](validation/u4-local.md). Disk-full/S3 outage fault injection, external public port scans, and external TLS checks remain real-server U4 steps.
   For the local **U5 backup, restore, updater, and certificate drill** on a fresh disposable stack (it stops containers and recreates Stalwart/Dmail data volumes from the latest backup during the clean restore step — never run this against production data):
   ```bash
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u5_validation.py --env-file .env --project dmail
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u5_validation.py --env-file .env --project dmail --json
   ```
   It verifies backup settings/retention, backup verify, clean SQLite restore, live `dmail-updater` integration/fallback, certificate deploy/if-changed/Certbot hook renewal, and a clean full restore drill. See [`docs/validation/u5-local.md`](validation/u5-local.md); S3/encrypted artifact drills and real-world network update apply/rollback remain separate checks.
   For the local **U6 soak and limited-team pilot simulation** on a fresh disposable stack (creates a test domain, pilot mailboxes, concurrent webmail workers, local pilot mail probes, and RAM/CPU/PID/disk samples; never run against production data):
   ```bash
   PYTHONDONTWRITEBYTECODE=1 ./scripts/u6_validation.py --env-file .env --project dmail \
     --duration 120s --sample-interval 5 --disk-interval 30 --mail-probe-interval 30 \
     --workers 4 --mailboxes 3 --output docs/validation/u6-local-soak
   ```
   It writes JSON + Markdown reports with pass/fail checks for container stability, pilot delivery, request/health errors, soft RAM budgets, memory growth, and host free space. Use a fresh stack for a real soak (`--duration 24h` or `72h` with longer intervals) when running on the real server; a 24–72 hour VPS soak, real team pilot, and MX cutover remain real-server U6 steps. See [`docs/validation/u6-local.md`](validation/u6-local.md) for the recorded local run and limits.
   Core real-server validation on a fresh Ubuntu 26.04 VPS (generic Docker + Nginx/Certbot) passed U2–U5 and a 5-minute U6 soak; follow-up public checks confirmed ports 143/465/587/993 with valid Let's Encrypt TLS and Doctor at 21 ok / 2 warnings. Findings, metrics, and remaining inbound-25/outbound-25/PTR/IPv6/24–72 hour blockers are recorded in [`docs/validation/u2-u6-vps.md`](validation/u2-u6-vps.md), and the release checklist is in [`docs/quality-gate.md`](quality-gate.md).
2. Sign in to `/account/login` with a test mailbox, enable TOTP if desired, create and test an app password, and change the mailbox display name/password once to verify the portal.
3. Run Dmail Doctor and resolve every error (and review warnings).
4. Sign in to `/mail`, send a test message (with and without an attachment) to a local mailbox and to an external provider (for example Gmail or Outlook), read it, and reply.
5. Check SPF, DKIM, and DMARC results in the message headers.
6. Verify the PTR record for IPv4 and IPv6.
7. Confirm that only the intended ports are reachable from the public internet.
8. Check RAM/CPU/disk usage after 24–72 hours of operation and compare it with the published benchmark; investigate significant growth or OOM risk rather than targeting a fixed 500 MB/1 GB cap, and make sure all planned security and operational features remain enabled. The local U6 soak/pilot harness above provides RAM/CPU/PID/disk samples and stability checks; for the release benchmark specifically, run the reproducible RAM benchmark harness against the local stack, create a dedicated mailbox without Dmail web TOTP, then from the repository root:
   ```bash
   export DMAIL_BENCH_EMAIL="bench@example.com"
   read -rsp 'Mailbox password: ' DMAIL_BENCH_PASSWORD && echo
   export DMAIL_BENCH_PASSWORD
   ./scripts/benchmark.py run --project dmail --dmail-url http://127.0.0.1:8080 --label local-vps
   ./scripts/benchmark.py check --report docs/benchmarks/0.4.0-alpha.35-local-rootless.json
   ```
   The harness measures idle and paced read-only webmail load working-set memory, writes JSON + Markdown reports, checks the soft per-container/total budgets in `docs/benchmarks/budgets.json`, and fails with exit status `2` on a budget, load-error, or >10% baseline regression. It never enforces a hard RAM cap and never needs Docker socket access from the Dmail container. See [`docs/benchmarks/README.md`](../docs/benchmarks/README.md) for methodology, budget tables, public-only mode, 24-hour idle commands (`--phase idle --idle-seconds 86400 --sample-interval 60`), and baseline updates.

### Structured logs and request IDs

- Dmail emits newline-delimited JSON logs by default (`DMAIL_LOG_FORMAT=json`), suitable for `docker compose logs dmail | jq` or log shippers. Set `DMAIL_LOG_FORMAT=text` for human-readable logs.
- Every HTTP response includes `X-Request-Id`. A client-supplied value is accepted only when it is 1–64 characters of ASCII letters, digits, `.`, `_`, or `-`; missing or invalid values are replaced with a generated ID. The same ID is attached to request spans and request completion log entries so supporting logs can be correlated.
- Request completion logs contain `request_id`, `method`, path only (never the query string), `status`, and `latency_ms`. They never log bodies, headers, cookies, attachment content, or email content. Successful reads and health checks log at DEBUG; mutating API calls and slow requests (≥1 s) log at INFO; 4xx log at WARN; 5xx log at ERROR.
- Compose rotates container logs with Docker `json-file` (`DMAIL_LOG_MAX_SIZE=10m`, `DMAIL_LOG_MAX_FILES=5` by default). For host-level or systemd deployments outside Compose, configure equivalent rotation in your runtime; Stalwart's own logs rotate daily.
- Use `LOG_LEVEL`/`RUST_LOG` (for example `RUST_LOG=dmail_server=debug`) to enable request completion logs for normal reads.

### Diagnostics bundle for bug reports

**Admin → Dmail Doctor → Download diagnostics bundle** (or `GET /api/v1/admin/diagnostics` as a verified administrator) downloads `dmail-diagnostics-<timestamp>.json`. It includes:

- Dmail version/commit, setup state, and whitelisted non-secret environment flags (raw `DMAIL_MASTER_KEY`, setup token, and Stalwart token are never included; only `*_SET` booleans).
- Host/container OS, kernel, hostname, CPU count, uptime, memory, and disk usage.
- The latest Dmail Doctor report.
- Recent Dmail application logs from a bounded in-memory buffer (500 events) and the newest 200 Stalwart log entries, when available.
- The newest 100 audit-log summaries (actor/action/target/result/metadata), Domain/mailbox/queue counts, and collection notes.
- A `redaction` section listing the active redaction rules.

Redaction removes private-key blocks, sensitive key/value assignments (`password`, `secret`, `token`, `authorization`, `cookie`, API/access keys, webhook/relay/S3/TOTP secrets, etc.), Bearer/Basic token values, URL userinfo, `v1:` encrypted secrets, long hex keys, common access-key prefixes, and email local parts (`***@domain`). The bundle never includes mailbox content, raw environment secrets, or file contents such as `.env`/`config.json`. Downloading the bundle writes a `diagnostics.downloaded` audit entry. Because redaction is pattern-based, still review a bundle before posting it publicly.

## 13. Troubleshooting

| Symptom | Likely cause | What to check |
|---|---|---|
| Incoming mail never arrives | Port 25 blocked, wrong MX, or host mail service running | `ss -tlpn`, provider firewall, MX record, external port check |
| Local sites cannot send mail after installing Dmail | Host Postfix/Exim was stopped | Preserve the old queue (`postqueue -p`) before stopping; configure local sites to relay through SMTP |
| Outgoing mail is rejected | Blocked outbound port 25, missing PTR, bad SPF/DKIM | Provider policy, PTR, DNS records, relay settings |
| DKIM fails | Wrong selector or missing TXT record | DKIM record in dashboard, DNS propagation |
| Certificate error in mail client | Hostname/certificate mismatch or expired certificate | CloudPanel certificate, deploy hook, `openssl s_client` |
| Login fails in mail client | Wrong port/security mode, or account uses an app password that was revoked/expired | Client settings, `/account` app passwords |
| Mailbox account portal rejects the password | Mailbox is suspended/deleted in Stalwart, or the password was changed | Check the mailbox in the admin console and reset the password |
| Locked out of the admin panel or lost TOTP | Password forgotten, login lockout, or authenticator lost | Run `docker compose exec dmail dmail admin reset-password --email EMAIL`, `disable-2fa --email EMAIL`, or `unlock --email EMAIL` from the host |
| Mailbox TOTP code is rejected | Clock drift, code reused within its 30-second window, or wrong secret | Sync the device clock, wait for the next code, or use a recovery code |
| Web interface works locally but not publicly | Reverse proxy, DNS, or Cloudflare proxy setting | CloudPanel site, DNS-only record, proxy logs |
| Docker ports are reachable despite UFW rules | Docker bypasses UFW | `DOCKER-USER` chain or provider firewall |
| CloudPanel vhost returns 502/504 or uploads fail | Upstream port mismatch or CloudPanel template missing Dmail SSE/upload settings | Check `DMAIL_HTTP_PORT` in `.env`, vhost `proxy_pass`, `client_max_body_size 32m`, `proxy_buffering off`, `proxy_cache off`, then `nginx -t && systemctl reload nginx` |
| Doctor reports SPF/DMARC/DKIM missing right after publishing DNS | Local `systemd-resolved`/Docker DNS negative cache | Wait for TTL, run `sudo resolvectl flush-caches`, restart Dmail, rerun Doctor |
| Stalwart DNS zone still shows old mail hostname | `defaultHostname` changed without restarting Stalwart | Rerun `scripts/setup.sh` (syncs hostname and restarts Stalwart when needed) or change `DMAIL_MAIL_HOSTNAME` and restart Stalwart |
| CloudPanel certificate deleted and `nginx -t` fails | Site still references the deleted certificate | Delete the CloudPanel site first (`clpctl site:delete --domainName=...`), then remove cert files |
| TOTP codes are rejected | Clock not synchronized | `timedatectl status`, start NTP |
| Backup fails | Wrong credentials, bucket permissions, missing shared backup volume, or no disk space | Backup history error, connection test, S3 permissions, `df -h`, Compose mounts for `/backups` |
| Notification test fails | Wrong SMTP host/port, recipient rejected, webhook URL unreachable or redirecting, or webhook returned 4xx/5xx | Recent deliveries error, `DMAIL_NOTIFICATION_SMTP_HOST`/`PORT`, webhook endpoint logs, `docker compose logs dmail` |
| Webmail rejects with too many recipients / message too large / too many attachments | Anti-abuse limits are lower than the message | Admin → Anti-abuse limits; adjust recipient or size caps |
| Messages are collapsed into one row or threads are not grouped | Conversation grouping preference (`group_threads`) or JMAP thread assignment | Use Grouped / Ungrouped in `/mail` or `/account` → Preferences; check References/In-Reply-To headers for external messages |
| RAM benchmark load phase reports HTTP 502 / many errors | Concurrency/think time too aggressive for Stalwart's default HTTP listener limit, or mailbox credentials/TOTP rejected | Keep the default 1000 ms think time or lower concurrency/raise think time; use a dedicated non-TOTP mailbox; inspect the report's error samples and `docs/benchmarks/README.md` |
| Sender gets `452 4.4.5 Rate limit exceeded` or webmail returns 429 `send_rate_limited` | Per-user or per-sender-domain hourly throttle reached | Wait for the throttle window, check Admin → Anti-abuse limits, and inspect Stalwart logs for `smtp.rate-limit-exceeded` |
| Queue warning shown in Anti-abuse card | Queue count reached Failure notifications threshold | Check Mail queue for stuck messages and notification settings; do not confuse with disk space |
| Need to report a bug but cannot use shell | Want redacted logs/system info | Admin → Dmail Doctor → **Download diagnostics bundle**; attach it to the issue (no secrets or email content) |
| Outbound mail is stuck in the queue | Relay credentials/TLS, blocked outbound port, or remote rejection | Outbound mail test result, Mail queue error, relay/provider logs |
| Outbound relay saves but mail still uses direct delivery | Stalwart settings reload failed | Check Dmail logs, Stalwart route/strategy, and `dmail doctor` relay check |
| Log viewer says logs are unavailable | Stalwart has no readable `Log` tracer directory | Re-run `scripts/setup.sh` or configure a Log tracer path readable by Stalwart |
| Filter or vacation reply does not apply | `dmail-filters` script was edited or another Sieve script is active | Re-save a filter/vacation setting in `/account` so Dmail recompiles and activates `dmail-filters` |
| Updates card says updater unavailable / Install disabled | Host-side `dmail-updater` is not installed, not running, or socket is not reachable | Install/restart with `scripts/install-updater.sh`, check `systemctl status dmail-updater` / `journalctl -u dmail-updater`, and verify `./run/dmail-updater/updater.sock` (rootless Docker may need `--socket-mode 0666`) |
| Host updater fails after pull or healthcheck | New container did not become healthy or version mismatched | Inspect update history/error and `journalctl -u dmail-updater`; the updater attempts automatic rollback of image and SQLite snapshot; if rollback failed, follow manual restore runbook |
| Update check reports rate-limited or network error | GitHub API rate limit/backoff or temporary connectivity failure | Wait for the backoff time shown in the card, use **Check for updates now** later, and use the manual update instructions if needed; mail keeps working |
| Update release marked manual-only / download rejects manifest | Major version, `auto_update_safe: false`, irreversible migration, Stalwart change, missing/invalid assets, or signature/checksum mismatch | Follow the manual update runbook in the panel/docs; never bypass signature verification |

## 14. Upgrade, rollback, and uninstall

> [!NOTE]
> Detailed runbooks will be added before Dmail `1.0.0`. In the current pre-alpha, the Update Center and host-side `dmail-updater` can verify, back up, install, and roll back eligible signed stable releases once a stable release is published; until then treat every pre-release as an evaluation build and update manually. Keep `.env`, `secrets/`, `config.json`, and the Docker volumes (or current backups) backed up before changing versions.

- Use **Admin → Updates** to check for eligible stable releases; if the updater is unavailable or the release is manual-only, follow the manual steps shown there.
- Before any manual upgrade, take a backup and read the release notes for manual steps.
- Check the release manifest for the tested Stalwart version before upgrading the mail engine. Never let an unattended process upgrade Stalwart.
- To roll back a failed application update, use the rollback procedure in the update history or restore the pre-update backup. Database migrations that are not reversible require a manual restore.
- To uninstall Dmail without deleting mail, stop and remove the containers but keep the data volumes and backups. Removing volumes permanently deletes mailboxes and cannot be undone.
- On CloudPanel, delete the reverse-proxy site first (`printf 'yes\n' | clpctl site:delete --domainName=<mail-host>`) before removing certificate files, otherwise `nginx -t` fails while the site references the deleted certificate; see [`docs/cloudpanel-tutorial.md`](cloudpanel-tutorial.md).

## Getting help

- Open an issue: <https://github.com/danar112/Dmail-mail-server/issues>
- Report a security vulnerability privately according to [SECURITY.md](../SECURITY.md)
- Include the Dmail version, operating system, relevant log excerpts with secrets removed, and the output of `dmail doctor` when available.
