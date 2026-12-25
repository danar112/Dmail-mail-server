<p align="center">
  <img src="assets/brand/dmail-mark.svg" width="112" alt="Dmail logo">
</p>

<h1 align="center">Dmail Mail Server</h1>

<p align="center">
  <strong>Free, open-source, self-hosted mail server — packaged as a simple, secure, low-memory web app.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/changelog-Keep%20a%20Changelog-orange.svg" alt="Changelog"></a>
  <a href="docs/INSTALL.md"><img src="https://img.shields.io/badge/docs-installation%20guide-informational.svg" alt="Installation guide"></a>
  <img src="https://img.shields.io/badge/status-pre--alpha-red.svg" alt="Status: pre-alpha">
</p>

> [!IMPORTANT]
> **Dmail is in active early development (pre-alpha).** There is no installable release yet. The repository currently contains the project foundation: documentation, brand assets, preflight tooling, the first Rust/Axum service, and the initial SvelteKit landing page. Watch this repository or check the changelog for progress.

## What is Dmail?

Dmail is an open-source web application that turns Docker into a complete mail server you can run yourself. It combines the Stalwart mail engine with a Rust/Axum control plane and a SvelteKit web client for administration, webmail, and — later — calendars and contacts.

Dmail is designed for anyone who wants to self-host email:

- Free to use, with no paid-only features in Dmail itself
- No telemetry, tracking, or advertising
- No artificial limits on domains or mailboxes
- Simple Docker installation, with CloudPanel and generic reverse-proxy guides
- Low memory usage as a measured design goal
- Standard, portable protocols: SMTP, IMAP, POP3, JMAP, CalDAV, and CardDAV

Real capacity depends on the CPU, RAM, disk, and bandwidth of the server you run it on.

## Project status

Dmail is currently **pre-alpha**. Product requirements, architecture, and the research plan are in place. Implementation follows a staged path: local proof of concept, research with REA, then admin, webmail, operations, and hardening before the first stable release.

| Version | Milestone | Status |
|---|---|---|
| `0.1.0-alpha` | Repository foundation, Docker Compose, setup, admin authentication | In progress |
| `0.2.0-alpha` | Domains, mailboxes, aliases, DNS helper, outbound settings, Dmail Doctor | Planned |
| `0.3.0-beta` | Self-service portal, webmail, 2FA, app passwords | Planned |
| `1.0.0` | Backup, hardening, notifications, benchmarks, documentation, first stable release | Planned |
| `1.1.0` | Calendars, contacts, sharing, CalDAV/CardDAV | Planned |

## Planned features for 1.0

- **Administration:** domains, mailboxes, aliases, catch-all addresses, quotas, DKIM key management, DNS checklist, searchable logs, and audit trail
- **Webmail and self-service:** responsive webmail, folders and labels, search, drafts, attachments, filters, vacation replies, TOTP, recovery codes, and app passwords for IMAP/SMTP clients
- **Deliverability and security:** SPF, DKIM, and DMARC guidance; built-in Stalwart spam filtering; no antivirus engine in the default stack
- **Dmail Doctor:** server health checks for DNS, ports, TLS, PTR, NTP, disk, memory, and relay connectivity
- **Backup:** encrypted scheduled backups to local storage and any S3-compatible target, with documented CLI restore
- **Operations:** failure notifications, outbound abuse limits, break-glass admin recovery, and structured logs
- **Safe updates:** automatic checks for stable GitHub releases, with optional unattended updates protected by signature verification, pre-update backups, health checks, and automatic rollback
- **Deployment:** Docker for generic Linux servers and CloudPanel, with a step-by-step English [installation guide](docs/INSTALL.md)

### Planned beyond 1.0

- Calendars and contacts with sharing, CalDAV, and CardDAV
- Cloudflare DNS automation with scoped API tokens
- Passkeys/WebAuthn and optional OIDC/LDAP
- PWA and push notifications
- MTA-STS, TLS-RPT, DANE, and DMARC report viewing

## Architecture (planned)

```text
Mail clients ── SMTP / IMAP / POP3 ─────────────► Stalwart
Browser ── HTTPS ──► reverse proxy ──► Dmail ──► Stalwart (JMAP / management API)
GitHub Releases ── HTTPS ──► dmail-updater (host) ──► Docker Engine (verified updates only)
```

- **Stalwart Community Edition** runs unmodified as the mail engine, written in Rust.
- **Dmail** is a Rust/Axum application with a SvelteKit static frontend, SQLite for panel data, and SVG icons.
- **No ClamAV, no separate SQL/Redis containers, and no extra Nginx container** are required by the default stack.
- **`dmail-updater`** is a small host-side component that handles verified updates. The web container never receives access to the Docker socket.
- A long-term target is **≤500 MB RAM at idle** for the Dmail containers. Results will be published after benchmarking; they are not claimed yet.

## Getting started

Dmail is **not installable yet**. The English [installation guide](docs/INSTALL.md) describes the planned v1.0 installation flow and includes preflight checks that operators can already run on a target server.

For contributors, the Rust server and the SvelteKit web client can be built and tested locally:

```bash
# Rust API tests
cargo test --workspace --all-targets --locked

# Build the static web client
cd apps/web && npm ci && npm run check && npm run build && cd ../..

# Local development secrets (generate your own; never commit them)
export DMAIL_MASTER_KEY="$(openssl rand -hex 32)"   # 64 hex chars; keep the same value across restarts
export DMAIL_SETUP_TOKEN="$(openssl rand -hex 24)"  # required until the first admin exists
export DMAIL_COOKIE_SECURE=false                    # local HTTP only; HTTPS deployments must keep this true

# Serve the API and the built web client together
DMAIL_WEB_DIR=apps/web/build cargo run -p dmail-server
# Open http://127.0.0.1:8080  •  health check: /healthz
```

The web client uses `/healthz` and `/api` on the same origin. During frontend development, `npm run dev` proxies those paths to the Rust server on `127.0.0.1:8080`.

The server stores panel data in SQLite at `data/dmail.db` by default (`DMAIL_DATABASE_PATH` overrides it) and runs migrations on startup. `DMAIL_MASTER_KEY` is required and encrypts secrets at rest, including TOTP secrets; changing it makes existing encrypted secrets unreadable. `DMAIL_COOKIE_SECURE` defaults to `true` and should only be set to `false` for local HTTP development.

First-run admin setup is exposed at `/api/v1/setup` and requires `DMAIL_SETUP_TOKEN` (at least 16 characters) in the `X-Dmail-Setup-Token` header. Once the first superadmin is created, setup closes permanently.

Admin authentication endpoints live under `/api/v1/auth`:

- `POST /login` with email and password returns a partial session and `next`: `totp_setup` for a new account or `totp_verify` for an existing TOTP account.
- `POST /totp/setup`, `POST /totp/enable`, and `POST /totp/verify` enroll and verify TOTP. Enabling returns ten single-use recovery codes once.
- `GET /session` reports the current session; `POST /logout` and `POST /logout-all` revoke sessions.
- Authenticated state-changing requests must send the `dmail_csrf` cookie value in the `X-CSRF-Token` header. Sessions are valid for at most 12 hours and expire after 30 minutes of inactivity.

Verified administrators can use the admin API under `/api/v1/admin`: `GET /overview`, `GET`/`POST /audit-logs`, `GET`/`POST /domains`, `GET`/`POST /mailboxes`, `PATCH`/`DELETE /mailboxes/{id}`, and `GET`/`POST /admins` (superadmin only). Partial sessions that have not completed TOTP verification are rejected with `totp_required`.

Stalwart integration is configured with two optional environment variables that must be set together:

```bash
export DMAIL_STALWART_URL="http://127.0.0.1:8080"      # internal Stalwart base URL (no credentials in the URL)
export DMAIL_STALWART_TOKEN="<management API token>"  # sent as a bearer token to /jmap/
```

When both are present, the admin console can list and create domains and mailboxes through Stalwart's JMAP management API, display the DNS zone file Stalwart generates for each domain, and reset mailbox passwords, change quotas, suspend or reactivate mailboxes, and delete mailboxes. When they are absent, these endpoints return `503 stalwart_not_configured` and the rest of Dmail continues to work.

Domain and mailbox operations have been verified against a live **Stalwart v1.3.2** server running locally (bootstrapped from the official release binary, with an API key issued through the management API) as well as against an in-process JMAP stub in automated tests. Docker Compose packaging and the full CloudPanel deployment remain the next validation step.

The web client includes the first-run setup screen (`/setup`), password sign-in (`/login`), TOTP enrollment and verification with QR code and recovery codes (`/login/totp`), and the authenticated admin page (`/admin`) with system overview, recent security activity, administrator management for superadmins, and single-session/all-session sign-out. Setup → TOTP enrollment → sign-out → TOTP sign-in → admin creation → second-admin TOTP enrollment has been verified end-to-end in a headless Chrome browser against the local server.

### Run with Docker Compose (pre-alpha)

The repository includes a two-service Compose stack (`stalwartlabs/stalwart:v1.3.2` + `dmail-mail-server:local`), a multi-stage `Dockerfile`, and a first-run setup script. The stack has been built and exercised end-to-end on rootless Docker 29.1.3: setup, TOTP, login, domain DNS records, mailbox creation, password reset, quota update, suspend/activate, deletion, and a second administrator all worked against the containerized Stalwart engine.

```bash
# From a fresh clone, with access to a Docker daemon:
DMAIL_COOKIE_SECURE=false ./scripts/setup.sh   # local HTTP development only
# For production behind an HTTPS reverse proxy, omit DMAIL_COOKIE_SECURE=false (defaults to true).
```

`scripts/setup.sh`:

- creates `.env` with generated `DMAIL_MASTER_KEY`, `DMAIL_SETUP_TOKEN`, and port defaults (if `.env` does not exist),
- starts Stalwart, bootstraps it via its JMAP API, and restarts it into normal mode,
- creates a Stalwart management API key and stores it as `DMAIL_STALWART_TOKEN` in `.env`,
- builds and starts Dmail, waiting for its health check to pass.

Bootstrap defaults can be overridden with `DMAIL_MAIL_HOSTNAME` and `DMAIL_PRIMARY_DOMAIN` (defaults: `mail.example.test` and `example.test`). The generated Stalwart administrator credential is stored privately in `secrets/stalwart-admin.json` (mode 600, git-ignored); the Dmail setup token is in `.env`. Open `http://127.0.0.1:8080/setup` locally, or the corresponding HTTPS URL behind a reverse proxy.

Dmail is published on `127.0.0.1:${DMAIL_HTTP_PORT:-8080}` and Stalwart HTTP is published on `127.0.0.1:${STALWART_HTTP_PORT:-8081}` only for local administration. Public mail ports are configurable in `.env` (defaults: 25, 587, 465, 143, 993, 995, 4190).

Measured idle memory during the Compose validation on the development host: about **141–157 MiB for Stalwart** and **82 MiB for Dmail** (~223–239 MiB total). This is an initial development measurement, not a VPS benchmark.

Planned requirements for production: Docker Engine 24+, Docker Compose v2+, a Linux server with a public IPv4/IPv6 address, inbound ports 25/465/587/143/993, outbound port 25 or an SMTP relay, a PTR record, and control of your domain's DNS.

## Versioning and changelog

Dmail follows [Semantic Versioning](https://semver.org/). All notable changes — including small fixes — are recorded in [CHANGELOG.md](CHANGELOG.md) and every release is published as a GitHub Release.

Before `1.0.0`, minor versions may contain breaking changes. Starting with `1.0.0`, breaking changes require a new major version. Only stable GitHub releases can be installed automatically; pre-releases are never installed unattended.

## Contributing

Contributions are welcome once the initial scaffold settles. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening an issue or pull request. Every behaviour-changing pull request must add an entry to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).

Please do **not** report security vulnerabilities in a public issue. Follow [SECURITY.md](SECURITY.md) and use GitHub's private vulnerability reporting for this repository.

## License

Dmail's own source code and assets are licensed under the [MIT License](LICENSE).

Stalwart Community Edition is a separate project licensed under AGPL-3.0 and is used as an unmodified service. Dmail is not affiliated with or endorsed by the Stalwart project.

## Acknowledgements

- [Stalwart](https://stalw.art/) — mail server engine
- [Mailcow documentation](https://docs.mailcow.email/) — operational reference for requirements and DNS guidance
- [SvelteKit](https://svelte.dev/), [Tailwind CSS](https://tailwindcss.com/), and [Lucide](https://lucide.dev/) — planned frontend stack
