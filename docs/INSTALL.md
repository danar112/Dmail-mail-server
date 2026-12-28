# Dmail Installation Guide

> [!WARNING]
> **Status: pre-alpha.** The current pre-release is `0.4.0-alpha.3`. The generic Docker setup script, Compose stack, admin panel with configurable security policy and local break-glass recovery CLI, mail management features, antispam settings, outbound relay settings, mail queue and log viewer, Dmail Doctor, mailbox self-service account portal, webmail MVP with attachment upload, rich-text compose, autosaved drafts, archive, spam/not-spam feedback, bulk message actions, custom labels, live refresh, optional browser notifications, conversation-thread panels, quick filters, keyboard shortcuts, compact density and user preferences, Sieve mail filters, and vacation auto-reply are usable for evaluation and have been validated locally on rootless Docker 29.1.3. The CloudPanel path has **not** yet been validated on a real CloudPanel server, and backup/automatic-update configuration is not implemented yet. Steps that are still planned are marked as **planned**.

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
9. [Updates](#9-updates)
10. [Verification](#10-verification)
11. [Troubleshooting](#11-troubleshooting)
12. [Upgrade, rollback, and uninstall](#12-upgrade-rollback-and-uninstall)

## 1. Requirements

### Server

- A KVM or full-virtualization Linux VPS (not an OpenVZ/LXC container)
- Ubuntu 26.04 LTS is the primary tested target; Debian 13 and Ubuntu 24.04 are planned secondary targets
- 64-bit x86_64 or arm64 architecture
- At least 4 GB RAM for a comfortable CloudPanel + Dmail deployment
- At least 40 GB disk; more if you keep a large local backup history
- A public IPv4 address and, optionally, a public IPv6 address
- Systemd, for automatic updates and backup timers

### Network

The following ports must be reachable from the internet:

| Port | Protocol | Purpose |
|---|---|---|
| 25 | TCP | SMTP between mail servers |
| 465 | TCP | SMTP submission with implicit TLS |
| 587 | TCP | SMTP submission with STARTTLS |
| 143 | TCP | IMAP with STARTTLS |
| 993 | TCP | IMAP with implicit TLS |
| 110 / 995 | TCP | POP3 / POP3S (optional, disabled by default) |
| 4190 | TCP | ManageSieve (optional, disabled by default) |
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

Run the preflight script from a clone of this repository, or run the commands manually. The script checks Docker, Compose, mail ports, time sync, disk, and network information. It does not modify your server.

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
- No other mail service is listening on ports 25, 110, 143, 465, 587, 993, 995, or 4190. Ports 80 and 443 are normally occupied by CloudPanel's Nginx or your own reverse proxy and are not a conflict.
- `NTP synchronized: yes`.
- Enough free disk space for mailboxes and backups.

If Postfix, Exim, or another MTA is installed on the host, stop and disable it before continuing:

```bash
sudo systemctl stop postfix
sudo systemctl disable postfix
```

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

**PTR (reverse DNS)** records are set at your VPS provider, not in your domain's DNS zone:

- `<IPv4 of your VPS>` → `mail.example.com`
- `<IPv6 of your VPS>` → `mail.example.com` (if you use IPv6)

The PTR record must match the hostname used in SMTP greetings and TLS. Incorrect PTR records are a common reason large providers reject or spam-folder your mail.

## 4. Installation path A: CloudPanel

> [!NOTE]
> This path is the primary deployment target, but the CloudPanel-specific steps are **not yet validated on a real CloudPanel server**. The setup script itself has been tested locally with rootless Docker and the generic Docker path. The exact CloudPanel UI steps and certificate deploy hook will be finalized and tested against CloudPanel on Ubuntu 26.04 before Dmail `1.0.0`.

1. Install Docker Engine and the Docker Compose plugin using Docker's official Ubuntu instructions for Ubuntu 26.04.
2. Add your admin user to the `docker` group, or run setup commands with `sudo`. Log out and back in after changing group membership.
3. Create the DNS-only `mail.example.com` record pointing to your VPS. Do not enable the Cloudflare proxy.
4. Run the preflight checks and disable any host mail service as described in sections 2 and 3.
5. Clone Dmail to `/opt/dmail` and run the setup script:
   ```bash
   cd /opt/dmail
   DMAIL_MAIL_HOSTNAME=mail.example.com DMAIL_PRIMARY_DOMAIN=example.com ./scripts/setup.sh
   ```
   Run it as a user that can access Docker (or with `sudo` when using the system Docker daemon). The script generates `.env` secrets, starts Stalwart, bootstraps it, creates a Dmail API key, creates the Stalwart `submission` (587) and `imap` (143) listeners, configures a persistent `Log` tracer in the Stalwart data volume, and builds and starts the Dmail container. `dmail-updater` installation is not part of the setup script yet.
6. In CloudPanel, create a reverse-proxy site for `mail.example.com` that forwards HTTPS traffic to the Dmail upstream on loopback (`127.0.0.1:8080` by default). Issue a Let's Encrypt certificate for `mail.example.com`.
7. **Planned:** install the certificate deploy hook so the same certificate is copied, read-only, into the Stalwart container and both services reload when the certificate renews. Do not run a second ACME client inside Stalwart. Until this hook is provided, configure TLS certificates for Stalwart manually and verify with Dmail Doctor.
8. Open only the required ports in the firewall. Docker-published ports bypass UFW, so add explicit rules in the `DOCKER-USER` chain or your provider's firewall.
9. Continue with [First-run setup](#6-first-run-setup).

## 5. Installation path B: generic Docker

This path is for a VPS that does not use CloudPanel. It uses Docker Compose and your own reverse proxy.

> [!NOTE]
> The Compose stack and setup script are available in `0.4.0-alpha.3` and have been validated locally. Example reverse-proxy configurations under `deploy/` and automated certificate deploy hooks are still planned.

1. Install Docker Engine 24+ and the Compose plugin on Ubuntu 26.04 (or another supported distribution).
2. Create the DNS-only `mail.example.com` record, MX, SPF, DKIM, DMARC, and PTR records from section 3.
3. Clone Dmail to `/opt/dmail` and run the setup script as a user with Docker access (or with `sudo` when using the system Docker daemon), setting `DMAIL_MAIL_HOSTNAME`, `DMAIL_PRIMARY_DOMAIN`, and `DMAIL_DOCTOR_DNS_SERVER` if needed. The script also configures Stalwart's submission (587) and IMAP (143) listeners and persistent log directory:
   ```bash
   cd /opt/dmail
   sudo DMAIL_MAIL_HOSTNAME=mail.example.com DMAIL_PRIMARY_DOMAIN=example.com ./scripts/setup.sh
   ```
4. Install Nginx or Caddy on the host and reverse-proxy `mail.example.com` to Dmail on loopback (`127.0.0.1:8080` by default). Example configurations under `deploy/` are planned.
5. Obtain a TLS certificate for `mail.example.com` and configure Stalwart with it. Automated certificate deploy hooks are planned. The certificate must be trusted by mail clients and by other mail servers.
6. Open ports 25, 465, 587, 143, and 993 in your firewall. Keep ports 80/443 for the reverse proxy.
7. Continue with [First-run setup](#6-first-run-setup).

Automatic update installation requires systemd on the host and is planned. Until `dmail-updater` is available, updates are manual.

## 6. First-run setup

1. Open `https://mail.example.com/setup` (or `http://127.0.0.1:8080/setup` locally) and complete the one-time setup using the `DMAIL_SETUP_TOKEN` from `.env`. There is no default password.
2. Create the superadmin account. Strong password rules apply, and TOTP enrollment is required before the panel is fully usable.
3. Add your first domain. Dmail creates it in Stalwart and shows the generated DNS records (MX, SPF, DKIM, DMARC, autodiscover/autoconfig, and more) with a copy button.
4. Create a test mailbox. You can add single-destination aliases, set one catch-all address per domain, and create mailing lists/distribution groups for multiple recipients.
5. In **Outbound mail** (superadmin only), choose direct MX delivery or an authenticated SMTP relay. Relay passwords are encrypted at rest and never displayed again; use **Test relay connection** to verify DNS, TLS, and AUTH before saving. Changes apply through Stalwart's `ReloadSettings` action. In **Security policy** (superadmin only), tune admin/mailbox session hours, idle timeouts, failed-login lockouts, and minimum password lengths; changes apply to new logins, lockout calculations, password changes/creation, and the next request's idle check. In **Antispam settings**, administrators can enable or disable Stalwart's spam filter, set spam/reject/discard thresholds (0 disables reject/discard), toggle trusted contacts/replies, and manage blocked/trusted domain lists (exact domains or `*.domain`, up to 100 each). Domain lists sync to Stalwart's `blocked-domains`/`trusted-domains` lookup namespaces and trigger `ReloadLookupStores`; no antivirus engine is included.
6. Use **Mail queue** to inspect blocked messages, see recipient errors, retry delivery, or cancel a message, and **Server and delivery logs** to search recent Stalwart events by text or level.
7. Tell mailbox users to sign in at `https://mail.example.com/account/login`. From `/account` they can change their display name and password, enable Dmail web TOTP with recovery codes, and create labeled app passwords with optional expiry for mail clients. **Open webmail** takes them to `/mail` to browse folders, read and search mail, compose/send in rich-text or plain-text mode with optional attachments (up to 10 files / 10 MB total), reply, reply all, forward, flag, move, delete, and download attachments. Compose drafts save automatically to Stalwart's Drafts folder, can be reopened with recipients, Bcc, body, and attachments intact, and are removed after sending or when discarded; rich messages include both text and sanitized HTML parts. Use message checkboxes or **Select all on page** to run bulk actions (mark read/unread, star/unstar, archive, move, mark spam/not spam, add/remove label, delete). **Archive** creates a role-`archive` folder named `Archive` in Stalwart on first use. **Mark spam** moves messages to Junk and sets `$junk`; **Not spam** moves them to Inbox and sets `$notjunk`; these feed Stalwart's native spam classifier when it is enabled. Under **Mail labels** on `/account`, users can create up to 30 labels and delete them with confirmation; `/mail` shows labels in the sidebar, lets the reader toggle them, adds/removes them in bulk, and filters messages by label across folders. Label definitions live in Dmail SQLite and message membership uses Stalwart keyword atoms (`dmail-label-*`); deleting a label also removes its keyword from matching messages. `/mail` refreshes automatically through an authenticated SSE stream backed by Stalwart JMAP change tracking, with a 15-second polling fallback if the stream is unavailable. **Enable notifications** in the webmail header asks the browser for permission and then shows sender/subject notifications when inbox unread mail increases; notifications are optional and never sent without permission. When reading a message that belongs to a multi-message conversation, the reader shows a **Conversation** panel listing the thread in chronological order; click another entry to switch the open message. Single-message threads do not show the panel. Use the **All / Unread / Starred / Attachments** quick-filter buttons above the message list, or keyboard shortcuts when enabled (`c` compose, `/` search, `j`/`k` next/previous, `r`/`a`/`f` reply/reply all/forward, `u` read/unread, `s` star, `e` archive, `Esc` close/clear). `/account` → **Preferences** lets each user choose **Comfortable** or **Compact** message-list density and enable/disable keyboard shortcuts. HTML is rendered in a sandboxed frame with remote images blocked until explicitly loaded; attachments are not scanned for malware. Theme, timezone, and email signature can be set under **Preferences** on `/account`. Under **Vacation auto-reply** they can enable an auto-reply, and under **Mail filters** they can create simple rules (From/To/Subject/Body contains → move to folder, mark read, star, or delete). Dmail compiles filters and vacation together into one active Sieve script named `dmail-filters` in Stalwart; avoid editing that script outside Dmail.
8. Run **Dmail Doctor** from the admin console, or from the host:
   ```bash
   cd /opt/dmail
   sudo docker compose exec dmail dmail doctor
   sudo docker compose exec dmail dmail doctor --json
   ```
   Resolve the reported DNS, relay, port, TLS, clock, disk, and memory warnings as needed.
9. Backup target configuration, server failure notifications, anti-abuse limits, webmail polish (thread grouping in message lists), and verified automatic updates are planned for later pre-releases; until then backups require manual procedures.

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

Use these settings for any standard IMAP/SMTP client. Replace `user@example.com` with the mailbox address.

| Setting | Value |
|---|---|
| Incoming mail | `mail.example.com`, IMAP, port 993, SSL/TLS |
| Incoming mail (STARTTLS) | `mail.example.com`, IMAP, port 143, STARTTLS |
| Outgoing mail | `mail.example.com`, SMTP, port 465, SSL/TLS (or 587, STARTTLS) |
| Username | `user@example.com` |
| Password | Mailbox password, or an app password when TOTP is enabled |

Create an **app password** for each mail client at `https://mail.example.com/account` (or `http://127.0.0.1:8080/account` locally). App passwords can be named, given an expiry, revoked individually, and are shown only once. Dmail web TOTP (managed in the account portal) currently protects Dmail web sign-in; IMAP/SMTP clients do not yet use OAuth or Dmail TOTP, so use app passwords for mail clients and keep mailbox passwords strong.

Tested clients and screenshots will be published with the first release. If your client asks whether to trust the certificate, stop and verify that the hostname and certificate match before continuing.

> [!WARNING]
> Dmail does not include an antivirus scanner in the default stack. Attachments are not scanned for malware. Treat unexpected attachments with caution.

## 8. Backups

> [!NOTE]
> Planned for Dmail `1.0.0`; see the restore runbook once published.

- Configure S3-compatible storage (endpoint, region, bucket, prefix, access key, secret key) in the admin dashboard.
- Default schedule: every 6 hours, with retention of 7 daily, 4 weekly, and 3 monthly snapshots in S3.
- Use a dedicated bucket with restricted credentials. Do not reuse credentials from another application.
- Keep the backup encryption key and restic passphrase outside the VPS.
- Run a manual backup and verify its status before relying on the schedule.
- A backup that has never been restored is not a tested backup. Restore into a clean environment at least once before going live.

## 9. Updates

> [!NOTE]
> Planned for Dmail `1.0.0`. The update system is implemented by `dmail-updater`, a host-side service that is the only component allowed to talk to Docker Engine.

Dmail checks the official GitHub repository for new **stable** releases. Drafts, pre-releases, and manual-only releases are never installed automatically.

Two modes are available:

- **Notify only (default):** the admin dashboard shows a banner with release notes and an Install button after signature and digest verification.
- **Auto-apply (opt-in):** eligible patch and minor stable Dmail updates are installed during a configured maintenance window.

Every update follows the same sequence: verify the signed release manifest and image digest, create a pre-update backup, pull the pinned image, restart Dmail, run the health check, and verify the running version. If the health check fails, the updater restores the previous image and database snapshot and reports the failure.

The following are never automated: pre-releases, major versions, releases marked `auto_update_safe: false`, releases that require a Stalwart upgrade, or databases that cannot be rolled back. Those require a manual upgrade with a backup.

To disable update checks or change the mode, open **Admin → Settings → Updates**.

## 10. Verification

> [!NOTE]
> `dmail doctor` is available in current pre-releases; the full end-to-end verification flow will be finalized for Dmail `1.0.0`.

Before handing the server to users:

1. Visit `/healthz` on the server. It should return HTTP 200 with the running Dmail version.
2. Sign in to `/account/login` with a test mailbox, enable TOTP if desired, create and test an app password, and change the mailbox display name/password once to verify the portal.
3. Run Dmail Doctor and resolve every error (and review warnings).
4. Sign in to `/mail`, send a test message (with and without an attachment) to a local mailbox and to an external provider (for example Gmail or Outlook), read it, and reply.
5. Check SPF, DKIM, and DMARC results in the message headers.
6. Verify the PTR record for IPv4 and IPv6.
7. Confirm that only the intended ports are reachable from the public internet.
8. Check RAM usage after 24 hours of operation and compare it with the published benchmark; investigate significant growth or OOM risk rather than targeting a fixed 500 MB/1 GB cap, and make sure all planned security and operational features remain enabled.

## 11. Troubleshooting

| Symptom | Likely cause | What to check |
|---|---|---|
| Incoming mail never arrives | Port 25 blocked, wrong MX, or host mail service running | `ss -tlpn`, provider firewall, MX record, external port check |
| Outgoing mail is rejected | Blocked outbound port 25, missing PTR, bad SPF/DKIM | Provider policy, PTR, DNS records, relay settings |
| DKIM fails | Wrong selector or missing TXT record | DKIM record in dashboard, DNS propagation |
| Certificate error in mail client | Hostname/certificate mismatch or expired certificate | CloudPanel certificate, deploy hook, `openssl s_client` |
| Login fails in mail client | Wrong port/security mode, or account uses an app password that was revoked/expired | Client settings, `/account` app passwords |
| Mailbox account portal rejects the password | Mailbox is suspended/deleted in Stalwart, or the password was changed | Check the mailbox in the admin console and reset the password |
| Locked out of the admin panel or lost TOTP | Password forgotten, login lockout, or authenticator lost | Run `docker compose exec dmail dmail admin reset-password --email EMAIL`, `disable-2fa --email EMAIL`, or `unlock --email EMAIL` from the host |
| Mailbox TOTP code is rejected | Clock drift, code reused within its 30-second window, or wrong secret | Sync the device clock, wait for the next code, or use a recovery code |
| Web interface works locally but not publicly | Reverse proxy, DNS, or Cloudflare proxy setting | CloudPanel site, DNS-only record, proxy logs |
| Docker ports are reachable despite UFW rules | Docker bypasses UFW | `DOCKER-USER` chain or provider firewall |
| TOTP codes are rejected | Clock not synchronized | `timedatectl status`, start NTP |
| Backup fails | Wrong credentials, bucket permissions, or no disk space | Dashboard error, S3 permissions, `df -h` |
| Outbound mail is stuck in the queue | Relay credentials/TLS, blocked outbound port, or remote rejection | Outbound mail test result, Mail queue error, relay/provider logs |
| Outbound relay saves but mail still uses direct delivery | Stalwart settings reload failed | Check Dmail logs, Stalwart route/strategy, and `dmail doctor` relay check |
| Log viewer says logs are unavailable | Stalwart has no readable `Log` tracer directory | Re-run `scripts/setup.sh` or configure a Log tracer path readable by Stalwart |
| Filter or vacation reply does not apply | `dmail-filters` script was edited or another Sieve script is active | Re-save a filter/vacation setting in `/account` so Dmail recompiles and activates `dmail-filters` |

## 12. Upgrade, rollback, and uninstall

> [!NOTE]
> Detailed runbooks will be added before Dmail `1.0.0`. In the current pre-alpha, automatic updates are not available; treat every pre-release as an evaluation build and keep `.env`, `secrets/`, and the Docker volumes backed up before changing versions.

- Prefer the in-app update flow for eligible stable releases.
- Before any manual upgrade, take a backup and read the release notes for manual steps.
- Check the release manifest for the tested Stalwart version before upgrading the mail engine. Never let an unattended process upgrade Stalwart.
- To roll back a failed application update, use the rollback procedure in the update history or restore the pre-update backup. Database migrations that are not reversible require a manual restore.
- To uninstall Dmail without deleting mail, stop and remove the containers but keep the data volumes and backups. Removing volumes permanently deletes mailboxes and cannot be undone.

## Getting help

- Open an issue: <https://github.com/danar112/Dmail-mail-server/issues>
- Report a security vulnerability privately according to [SECURITY.md](../SECURITY.md)
- Include the Dmail version, operating system, relevant log excerpts with secrets removed, and the output of `dmail doctor` when available.
