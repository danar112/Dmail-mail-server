# Dmail Installation Guide

> [!WARNING]
> **Status: pre-alpha.** Dmail has no installable release yet. This guide documents the planned installation flow for the first stable release and the checks you can already run. Commands that depend on unreleased scripts are clearly marked as **planned** and must not be treated as working today.

This guide is written for Dmail `1.0.0` and later releases. Every release will state which guide version applies to it.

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
- `git`, `curl`, `openssl`, `jq`
- A synced system clock (NTP); TOTP and TLS validation depend on it

## 2. Preflight checks

Run the preflight script from a clone of this repository, or run the commands manually. The script checks Docker, Compose, mail ports, time sync, disk, and network information. It does not modify your server.

```bash
git clone https://github.com/danar112/Dmail-mail-server.git /opt/dmail
cd /opt/dmail
sudo ./scripts/preflight.sh
```

The checks below are equivalent. They work today, even though Dmail itself is not installable yet:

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
> This path is the primary deployment target. The exact commands and CloudPanel UI steps will be finalized and tested against CloudPanel on Ubuntu 26.04 before Dmail `1.0.0`. The steps below describe the required end state.

1. Install Docker Engine and the Docker Compose plugin using Docker's official Ubuntu instructions for Ubuntu 26.04.
2. Add your admin user to the `docker` group, or run setup commands with `sudo`. Log out and back in after changing group membership.
3. Create the DNS-only `mail.example.com` record pointing to your VPS. Do not enable the Cloudflare proxy.
4. Run the preflight checks and disable any host mail service as described in sections 2 and 3.
5. Clone Dmail to `/opt/dmail` and run the setup script:
   ```bash
   cd /opt/dmail
   DMAIL_MAIL_HOSTNAME=mail.example.com DMAIL_PRIMARY_DOMAIN=example.com ./scripts/setup.sh
   ```
   Run it as a user that can access Docker (or with `sudo` when using the system Docker daemon). The script generates `.env` secrets, starts Stalwart, bootstraps it, creates a Dmail API key, and builds and starts the Dmail container. `dmail-updater` installation is not part of the setup script yet.
6. In CloudPanel, create a reverse-proxy site for `mail.example.com` that forwards HTTPS traffic to the Dmail upstream on loopback (`127.0.0.1:8080` by default). Issue a Let's Encrypt certificate for `mail.example.com`.
7. Install the certificate deploy hook so the same certificate is copied, read-only, into the Stalwart container and both services reload when the certificate renews. Do not run a second ACME client inside Stalwart.
8. Open only the required ports in the firewall. Docker-published ports bypass UFW, so add explicit rules in the `DOCKER-USER` chain or your provider's firewall.
9. Continue with [First-run setup](#6-first-run-setup).

## 5. Installation path B: generic Docker

This path is for a VPS that does not use CloudPanel. It uses Docker Compose and your own reverse proxy.

> [!NOTE]
> Planned for Dmail `1.0.0`; the Compose files and reverse-proxy examples will be added to the repository and tested before release.

1. Install Docker Engine 24+ and the Compose plugin on Ubuntu 26.04 (or another supported distribution).
2. Create the DNS-only `mail.example.com` record, MX, SPF, DKIM, DMARC, and PTR records from section 3.
3. Clone Dmail to `/opt/dmail` and run `scripts/setup.sh` as a user with Docker access, setting `DMAIL_MAIL_HOSTNAME` and `DMAIL_PRIMARY_DOMAIN` for your deployment.
4. Install Nginx or Caddy on the host and reverse-proxy `mail.example.com` to Dmail on loopback. Example configurations will live under `deploy/`.
5. Obtain a TLS certificate for `mail.example.com` and configure the deploy hook to copy it for Stalwart. The certificate must be trusted by mail clients and by other mail servers.
6. Open ports 25, 465, 587, 143, and 993 in your firewall. Keep ports 80/443 for the reverse proxy.
7. Continue with [First-run setup](#6-first-run-setup).

Automatic update installation requires systemd on the host. Without systemd, Dmail runs in manual/notify-only update mode.

## 6. First-run setup

> [!NOTE]
> Planned for Dmail `1.0.0`.

1. Open `https://mail.example.com` and complete the one-time setup using the bootstrap token printed by the installer. There is no default password.
2. Create the superadmin account. Strong password rules apply, and TOTP enrollment is required before the panel is fully usable.
3. Enter the mail hostname (`mail.example.com`) and add your first domain.
4. Choose how outbound mail is sent: direct SMTP on port 25, or an SMTP relay. The setup wizard includes a test.
5. Create a test mailbox and copy the generated DNS records. The **Dmail Doctor** page shows which records have propagated and which are still missing.
6. Configure a backup target (local and/or S3-compatible) and run a manual backup.

## 7. Connect a mail client

Use these settings for any standard IMAP/SMTP client. Replace `user@example.com` with the mailbox address.

| Setting | Value |
|---|---|
| Incoming mail | `mail.example.com`, IMAP, port 993, SSL/TLS |
| Incoming mail (STARTTLS) | `mail.example.com`, IMAP, port 143, STARTTLS |
| Outgoing mail | `mail.example.com`, SMTP, port 465, SSL/TLS (or 587, STARTTLS) |
| Username | `user@example.com` |
| Password | Mailbox password, or an app password when TOTP is enabled |

If two-factor authentication is enabled for a mailbox, create an **app password** in the web interface for each mail client. App passwords can be named, revoked individually, and are shown only once.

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
> `dmail doctor` and the full verification flow are planned for Dmail `1.0.0`.

Before handing the server to users:

1. Visit `/healthz` on the server. It should return HTTP 200 with the running Dmail version.
2. Run Dmail Doctor and resolve every error.
3. Send a message from a test mailbox to an external provider (for example Gmail or Outlook) and reply.
4. Check SPF, DKIM, and DMARC results in the message headers.
5. Verify the PTR record for IPv4 and IPv6.
6. Confirm that only the intended ports are reachable from the public internet.
7. Check RAM usage after 24 hours of idle operation and compare it with the published benchmark.

## 11. Troubleshooting

| Symptom | Likely cause | What to check |
|---|---|---|
| Incoming mail never arrives | Port 25 blocked, wrong MX, or host mail service running | `ss -tlpn`, provider firewall, MX record, external port check |
| Outgoing mail is rejected | Blocked outbound port 25, missing PTR, bad SPF/DKIM | Provider policy, PTR, DNS records, relay settings |
| DKIM fails | Wrong selector or missing TXT record | DKIM record in dashboard, DNS propagation |
| Certificate error in mail client | Hostname/certificate mismatch or expired certificate | CloudPanel certificate, deploy hook, `openssl s_client` |
| Login fails in mail client | Wrong port/security mode, or TOTP enabled without an app password | Client settings, app password |
| Web interface works locally but not publicly | Reverse proxy, DNS, or Cloudflare proxy setting | CloudPanel site, DNS-only record, proxy logs |
| Docker ports are reachable despite UFW rules | Docker bypasses UFW | `DOCKER-USER` chain or provider firewall |
| TOTP codes are rejected | Clock not synchronized | `timedatectl status`, start NTP |
| Backup fails | Wrong credentials, bucket permissions, or no disk space | Dashboard error, S3 permissions, `df -h` |

## 12. Upgrade, rollback, and uninstall

> [!NOTE]
> Detailed runbooks will be added before Dmail `1.0.0`.

- Prefer the in-app update flow for eligible stable releases.
- Before any manual upgrade, take a backup and read the release notes for manual steps.
- Check the release manifest for the tested Stalwart version before upgrading the mail engine. Never let an unattended process upgrade Stalwart.
- To roll back a failed application update, use the rollback procedure in the update history or restore the pre-update backup. Database migrations that are not reversible require a manual restore.
- To uninstall Dmail without deleting mail, stop and remove the containers but keep the data volumes and backups. Removing volumes permanently deletes mailboxes and cannot be undone.

## Getting help

- Open an issue: <https://github.com/danar112/Dmail-mail-server/issues>
- Report a security vulnerability privately according to [SECURITY.md](../SECURITY.md)
- Include the Dmail version, operating system, relevant log excerpts with secrets removed, and the output of `dmail doctor` when available.
