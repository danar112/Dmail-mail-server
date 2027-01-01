# Architecture

This document describes the implementation architecture of Dmail Mail Server
(`0.4.0-alpha.25`). It complements the product requirements and the
decision records in [`docs/adr/`](adr/README.md). Security threats and
mitigations are analyzed separately in [`docs/threat-model.md`](threat-model.md).

## Design goals

- Run Stalwart Community Edition **unmodified** as the mail engine and manage
  it only through its official JMAP management API.
- Keep the control plane small and self-contained: one Rust/Axum backend, one
  SQLite database, one static SvelteKit web client, and the upstream Stalwart
  container.
- Never expose the Docker Engine socket to the Dmail web container.
- Support generic Docker and CloudPanel deployments with the same image,
  configuration, and upgrade path.
- Make memory usage visible and measurable without sacrificing planned
  safety, backup, notification, or webmail features.

## Running components

```text
                         HTTPS (reverse proxy)
Browser ────────────────────────────► Dmail (Rust/Axum + static SvelteKit)
   │                                      │
   │ IMAP/SMTP/JMAP (mail clients)        │ JMAP management + mail API
   ▼                                      ▼
Stalwart Community (unmodified) ◄──────────┘
   │
   └── mail data, config, backups on Docker volumes

Host Linux
├── dmail-updater (systemd service, optional)
│     ├── Unix socket /run/dmail-updater/updater.sock (mounted read-only into Dmail)
│     ├── Docker Engine / Compose (pull, recreate, healthcheck, rollback)
│     └── /var/lib/dmail-updater/backups (SQLite snapshot, .env, Stalwart config)
└── Docker Compose project
      ├── stalwart  (stalwartlabs/stalwart:v1.3.2)
      └── dmail     (DMAIL_IMAGE or locally built image)
```

| Component | Responsibility | Persistent state |
|---|---|---|
| Stalwart Community | SMTP, IMAP, POP3, JMAP, Sieve, spam filter, DNS/DKIM, delivery, mail storage | `stalwart-etc`, `stalwart-data` volumes |
| Dmail server (`dmail-server`) | Admin and mailbox auth, Stalwart management, webmail BFF, backups, notifications, updates, diagnostics, static web serving | Dmail SQLite (`dmail-data` volume), shared backup volume |
| Dmail web (`apps/web`) | SvelteKit static SPA (admin, account, webmail) | Browser local state only |
| `dmail-updater` (host) | Independent release verification, Docker image update, backup, healthcheck, rollback | `/var/lib/dmail-updater` |
| GitHub Actions | CI, CodeQL, secret scan, signed release manifest, multi-arch GHCR publish | GitHub/GHCR |

Dmail deliberately does not include a separate SQL/Redis container, a bundled
reverse proxy, or an antivirus engine. The reverse proxy is supplied by the
operator (CloudPanel or Nginx/Caddy as described in `docs/INSTALL.md`).

## Backend modules

The Rust crate lives in `crates/dmail-server/`.

- `lib.rs` builds the Axum router, shared `AppState`, body limits, and static
  web fallback. `/healthz`, `/api/v1/meta`, `/api/v1/*`, and public client
  autoconfiguration endpoints (`/mail/config-v1.1.xml`,
  `/.well-known/autoconfig/mail/config-v1.1.xml`,
  `/autoconfig/{domain}/mail/config-v1.1.xml`, `/autodiscover/autodiscover.xml`)
  are the server routes.
- `autoconfig.rs` renders Thunderbird `config-v1.1.xml` and Outlook POX
  Autodiscover XML from `DMAIL_MAIL_HOSTNAME` (falling back to
  `mail.<email-domain>`), validates email/domain input, XML-escapes output, and
  bounds Autodiscover request bodies to 16 KiB.
- `main.rs` reads environment configuration (`DMAIL_MASTER_KEY`,
  `DMAIL_SETUP_TOKEN`, `DMAIL_COOKIE_SECURE`, Stalwart API settings, backup
  paths), runs SQLite migrations, starts background schedulers, and serves
  HTTP.
- `auth.rs`, `password.rs`, `totp.rs`, `crypto.rs`, `security.rs` implement
  admin authentication (Argon2id password hashes, mandatory TOTP, recovery
  codes, hashed session tokens, CSRF double-submit checks, lockout policy,
  audit entries). Secrets stored in SQLite (TOTP seeds, encrypted app
  passwords, relay/S3/webhook/notification secrets) use ChaCha20-Poly1305 with
  the 256-bit `DMAIL_MASTER_KEY` and a `v1:` version prefix.
- `admin.rs`, `outbound.rs`, `antispam.rs`, `antiabuse.rs`, `queue.rs`,
  `logs.rs`, `doctor.rs` manage domains, mailboxes, aliases, catch-all,
  mailing lists, outbound routing, antispam lists, limits, queue/logs, and
  health checks; Doctor also inspects SQLite `PRAGMA quick_check`, backup history/freshness, Stalwart queue depth, and update-check state. The per-domain DNS verification endpoint reuses Doctor's DNS
  client to check MX/SPF/DMARC/DKIM, host A/AAAA, IPv4/IPv6 PTR,
  autoconfig/autodiscover CNAMEs, and client SRV records.
- `stalwart.rs` is the client for Stalwart's JMAP management API. Dmail does
  not read or write Stalwart's database directly. DKIM rotation uses
  `x:DkimSignature` create/update/destroy calls, requests only non-secret
  signature properties, and reloads Stalwart settings through `ReloadSettings`.
- `mail.rs`, `mail_labels.rs`, `mail_rules.rs`, `webmail.rs` implement mailbox
  self-service and the webmail BFF. Mailbox passwords are verified against
  Stalwart and not stored; each Dmail web session gets a short-lived encrypted
  Stalwart app password, revoked on logout or password change. Webmail
  requests run as the mailbox user against Stalwart JMAP, so mailbox isolation
  remains enforced by Stalwart. Successful webmail sends update a per-account
  recipient history table in Dmail SQLite for compose suggestions; queries are
  scoped to the signed-in mailbox account and LIKE wildcards are escaped.
  Personal sender allow/deny entries live per account in SQLite and compile
  into the managed `dmail-filters` Sieve script alongside filters/vacation.
  The admin console is localised through a client-side catalog helper
  (`apps/web/src/lib/i18n.svelte.ts`, `i18n/en.json`, `i18n/id.json`) with a
  persistent English/Indonesian language switch, reactive translations, and
  locale-aware `Intl` date formatting on the static SvelteKit frontend.
- `admin.rs` also provides searchable/filterable audit logs (CSV/JSON export
  with formula-safe cells up to 10,000 rows), superadmin retention settings
  (`audit_settings`, default 90 days), and an hourly retention cleanup task.
  Audit exports and retention changes write audit entries.
- `backup.rs`, `backup_crypto.rs`, and `s3.rs` implement scheduled/manual Stalwart backups, SQLite
  `VACUUM INTO` snapshots, S3-compatible upload (aws-sigv4 via `reqwest`),
  retention pruning, and restore helpers.
- `notifications.rs` dispatches failure events to email (local Stalwart SMTP)
  and/or HTTP webhooks with bounded retries, cooldown, optional HMAC-SHA256
  signing, and delivery history.
- `updates.rs` checks official stable GitHub releases, verifies signed release
  manifests with a pinned Ed25519 key, manages update policy/history, and
  talks to the host updater over its Unix socket.
- `backup_crypto.rs` implements optional client-side `DMENC1` ChaCha20-Poly1305
  chunked encryption for backup files/directories; `backup.rs` also exposes
  `dmail backup snapshot-sqlite`, `verify`, `restore-sqlite`, and `decrypt-stalwart`;
  `recovery.rs` implements local break-glass admin recovery
  without calling Stalwart.
- `diagnostics.rs` builds a redacted support bundle with recent captured logs,
  Doctor output, and whitelisted environment flags.
- `logging.rs` configures text or JSON tracing output (`DMAIL_LOG_FORMAT`),
  generates/validates `X-Request-Id`, opens `http_request` tracing spans with
  request correlation, echoes the response header, and logs request completion
  fields without query strings or bodies. `lib.rs` installs it as the outer
  HTTP middleware together with global security headers (nosniff, frame deny,
  no-referrer, permissions policy, HSTS, and `frame-ancestors 'none'` CSP);
  Compose applies `json-file` log rotation.

SQL migrations live in `crates/dmail-server/migrations/` and are embedded into
the binary with `sqlx::migrate!`.

## Frontend

`apps/web` is a SvelteKit application using `@sveltejs/adapter-static` with a
`200.html` fallback. The production container contains only the built static
files (`/app/web`); there is no Node.js runtime in the runtime image. The
frontend calls `/api/v1/*` on the same origin. HTML email is rendered in a
sandboxed iframe with scripts disabled and same-origin access blocked; remote
images are blocked until the user opts to load them. The static build uses a
strict hash-based meta CSP (`script-src 'self'` plus the SvelteKit bootstrap
hash, no script `unsafe-inline`/`unsafe-eval`) and loads the theme bootstrap
from `/theme.js`.

## Data flows

### Admin request

1. Browser posts credentials to `/api/v1/auth/login`.
2. Dmail verifies Argon2id hash and lockout state, creates a partial session
   cookie (TOTP not yet verified), and if TOTP is not enrolled returns
   `next: totp_setup`.
3. TOTP enrollment/verification marks the session verified. Every state-changing
   request must also echo the `dmail_csrf` cookie in `X-CSRF-Token`.
4. Verified admins access `/api/v1/admin/*`. Superadmin-only routes (security
   policy, outbound, backups, notifications, anti-abuse, updates, admin
   management) reject ordinary admins.
5. Mutating admin operations that touch Stalwart call its JMAP management API
   and write an audit row in Dmail SQLite.

### Webmail request

1. Mailbox login verifies the mailbox password against Stalwart and issues a
   Dmail mailbox session.
2. The session creates a short-lived Stalwart app password encrypted in Dmail
   SQLite.
3. Browser requests to `/api/v1/mail/*` are proxied by the BFF to Stalwart
   JMAP with that app password. CORS is not widened, and Stalwart enforces
   account isolation.
4. Live updates use `/api/v1/mail/events` (Server-Sent Events driven by
   Stalwart `Email/changes` polling) with polling fallback in the UI.

### Backup and restore

- The backup scheduler runs every 60 seconds when enabled and due.
- A run takes a Stalwart native backup through its API/admin mechanism plus a
  Dmail SQLite `VACUUM INTO` snapshot, then writes locally (shared volume) or
  uploads to S3-compatible storage with retention pruning. When optional
  client-side encryption is enabled, the snapshot and every Stalwart backup
  file are wrapped in authenticated `DMENC1` ChaCha20-Poly1305 chunks before
  storage; S3 encrypted runs stage Stalwart output on the shared volume,
  encrypt, upload, and remove staging. The operator-held 64-hex key is stored
  encrypted under `DMAIL_MASTER_KEY` and never returned.
- Restore is documented as a CLI runbook: SQLite restore via
  `dmail backup restore-sqlite --from PATH --force [--key-file PATH]`, Stalwart
  directory decryption via `dmail backup decrypt-stalwart --from DIR --output
  DIR --key-file PATH`, pre-restore verification via `dmail backup verify --from
  PATH --key-file PATH [--json]`, Stalwart restore with its native backup flags, and
  optionally downloading artifacts from S3.

### Certificate deployment

- `scripts/deploy-stalwart-cert.sh` (backed by `scripts/deploy_stalwart_cert.py`)
  is a host-side renewal hook. It reads the certificate/key PEM files locally,
  validates them with OpenSSL and the configured `DMAIL_MAIL_HOSTNAME`, and calls
  Stalwart's management API over loopback to create/update an `x:Certificate`
  object, set `SystemSettings.defaultCertificateId`, and run the
  `ReloadTlsCertificates` action. No Docker socket is needed and the private key
  is never printed or stored in Dmail's database or audit log.
- `deploy/certbot-deploy-hook.sh`, `deploy/dmail-cert-deploy.service`, and
  `deploy/dmail-cert-deploy.timer` provide Certbot and timer/CloudPanel examples;
  `--if-changed` stores only a certificate SHA-256 fingerprint and verifies the
  matching certificate is still deployed/default in Stalwart before skipping.

### Update flow

1. Dmail's update scheduler (60 s tick, check interval default 6 h) asks the
   official GitHub API for releases, considering only stable `vX.Y.Z` tags
   newer than the running version.
2. It downloads `release.json`, `release.json.sha256`, and `release.json.sig`,
   checks SHA-256, verifies Ed25519 using the pinned production key, and
   validates schema/compatibility flags. Invalid or unsafe manifests become
   manual-only.
3. If the host updater is available, Dmail sends a protocol-1 request over
   `/run/dmail-updater/updater.sock`. The updater independently refetches and
   verifies the release, then performs backup → pinned digest pull → `.env`
   update → Dmail recreate → `/healthz` version check. Failure triggers one
   rollback to the previous image and SQLite snapshot.
4. Dmail polls `run_status` from its scheduler, updates run history/audit, and
   emits one completion notification. If the updater is missing or the release
   is manual-only, the UI shows manual steps and never attempts installation.

## Storage and configuration

| Data | Location | Protection |
|---|---|---|
| Dmail SQLite | `/data/dmail.db` (`dmail-data` volume) | Container filesystem permissions; secrets in columns encrypted with master key |
| Stalwart config/data | `/etc/stalwart`, `/var/lib/stalwart` | Stalwart volumes |
| Backups | shared `dmail-backups` volume and/or S3 | Volume/bucket access controls; updater pre-update backups are 0700/0600 |
| Runtime env | `.env` (operator managed) | Not committed; `DMAIL_MASTER_KEY`, setup token, Stalwart token, notification SMTP settings |
| Host updater state | `/var/lib/dmail-updater` | systemd `StateDirectory`, 0700/0600 files |

`scripts/setup.sh` generates/initializes `.env`, directories, and the Stalwart
management token without printing secrets, and starts the stack from the
versioned GHCR image by default (or from a pinned `DMAIL_IMAGE` without
rebuilding). Source builds require `--build`/`DMAIL_BUILD_FROM_SOURCE=1` and are
CPU-limited on hosts with 6 or fewer cores. `scripts/setup.sh` auto-selects free loopback ports when CloudPanel occupies 8080/8081, syncs Stalwart's default hostname with a restart when changed, and binds optional POP3S/ManageSieve to loopback by default; `scripts/preflight.sh` checks host
prerequisites before startup.

## Network and exposure

- Dmail HTTP is published on `127.0.0.1:${DMAIL_HTTP_PORT:-8080}` by Compose; a
  TLS reverse proxy exposes it publicly.
- Stalwart's HTTP admin/API port is published on `127.0.0.1` only. Public mail
  ports are SMTP 25, submission 587, submissions 465, IMAP 143, IMAPS 993,
  POP3S 995, and Sieve 4190.
- The Dmail container mounts only `./run/dmail-updater` read-only for the
  updater socket. It never mounts `/var/run/docker.sock`.
- The `dmail` runtime user is unprivileged UID 10001; mutating host/Docker
  operations belong exclusively to the host-side updater.

## Release and supply chain

- `.github/workflows/ci.yml`: Rust format/clippy/tests, script/ShellCheck/Python
  tests, web check/build, changelog enforcement on PRs.
- `.github/workflows/codeql.yml`: CodeQL analysis for Rust,
  JavaScript/TypeScript, and Python.
- `.github/workflows/security.yml`: dependency-free committed-secret and
  forbidden-key-file scan; complements GitHub secret scanning and push
  protection.
- `.github/workflows/release.yml`: on GitHub Release publication, validates
  tag/version/changelog, builds a multi-arch (`amd64`, `arm64`) image with
  Buildx to GHCR including SBOM and provenance attestations, generates
  `release.json`/checksum/Ed25519 signature with the `DMAIL_RELEASE_SIGNING_KEY`
  secret, and uploads them to the release.
- Dependabot monitors Cargo, npm, GitHub Actions, and Docker.

See [`docs/repository-security.md`](repository-security.md) for the GitHub
repository settings and verification commands, and
[`docs/updates.md`](updates.md) for the release manifest schema.

## Testing and validation map

- Rust unit tests cover crypto, validation, redaction, policy, and update
  verification helpers.
- Rust integration tests (`crates/dmail-server/tests/`) use fake Stalwart and
  GitHub/updater fixtures for full API flows.
- Python tests (`scripts/*_test.py`) cover the benchmark harness, host
  updater, release manifest generator, NOTICE generator, secret scanner, and
  repository trust checks.
- `scripts/benchmark.py` measures container memory under idle and paced
  webmail load and compares against budgets/baseline.
- Local validation runs against pinned Stalwart v1.3.2, rootless Docker, and
  headless Chrome; CloudPanel/full VPS validation is an explicit pre-1.0 gate.

## Related documents

- [ADR index](adr/README.md)
- [Threat model](threat-model.md)
- [Repository security](repository-security.md)
- [Installation guide](INSTALL.md)
- [Updates and release manifest](updates.md)
- [Benchmarks](benchmarks/README.md)
