<p align="center">
  <img src="assets/brand/dmail-mark.svg" width="112" alt="Dmail logo">
</p>

<h1 align="center">Dmail Mail Server</h1>

<p align="center">
  <strong>Free, open-source, self-hosted mail server — packaged as a simple, secure, memory-optimized web app.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/changelog-Keep%20a%20Changelog-orange.svg" alt="Changelog"></a>
  <a href="docs/INSTALL.md"><img src="https://img.shields.io/badge/docs-installation%20guide-informational.svg" alt="Installation guide"></a>
  <img src="https://img.shields.io/badge/status-pre--alpha-red.svg" alt="Status: pre-alpha">
</p>

> [!IMPORTANT]
> **Dmail is in active pre-alpha.** The current pre-release, **`0.4.0-alpha.17`**, includes the Docker Compose stack, automated setup script, admin authentication with configurable security policy and local break-glass recovery, domains, mailboxes, aliases, catch-all addresses, mailing lists, superadmin outbound relay settings with connectivity tests, global antispam thresholds/domain lists, a mail queue and log viewer, a searchable/filterable audit log with CSV/JSON export and configurable retention, per-domain public DNS verification, DKIM key rotation, an expanded Dmail Doctor, scheduled local/S3-compatible backups with retention, manual runs, connection tests, and a documented restore CLI, superadmin failure notifications by email and webhook for backup failures, low disk, certificate expiry, queue buildup, Stalwart availability, and once-per-version update availability with test delivery, retries, cooldown, and signed payloads, configurable anti-abuse limits for per-user/per-domain send rates, recipients, message size, attachments, and queue-spike warnings enforced in Stalwart and webmail, a redacted diagnostics bundle for bug reports, a reproducible RAM benchmark harness with per-container budgets and published reports, an Update Center with stable-release checks, signed release-manifest verification, policy/history, and manual fallback plus a host-side dmail-updater service for verified backups, updates, healthchecks, and rollback, a mailbox self-service portal with Dmail web TOTP, app passwords, preferences, Sieve filters and vacation auto-reply, and a webmail MVP with attachment upload, rich-text compose, autosaved drafts, archive, Junk/Not spam feedback, bulk message actions, custom labels, live refresh, optional browser notifications, conversation-thread panels, conversation grouping in message lists, quick filters, keyboard shortcuts, and compact density. It is **not production-ready yet**: a signed stable release, full 24h/VPS benchmark validation, and real-server CloudPanel validation are still in progress. Pre-releases are never installed by the updater.

## What is Dmail?

Dmail is an open-source web application that turns Docker into a complete mail server you can run yourself. It combines the Stalwart mail engine with a Rust/Axum control plane and a SvelteKit web client for administration, webmail, and — later — calendars and contacts.

Dmail is designed for anyone who wants to self-host email:

- Free to use, with no paid-only features in Dmail itself
- No telemetry, tracking, or advertising
- No artificial limits on domains or mailboxes
- Simple Docker installation, with CloudPanel and generic reverse-proxy guides
- Memory usage that is continuously optimized and measured, without dropping planned safety or operational features to chase an arbitrary RAM cap
- Standard, portable protocols: SMTP, IMAP, POP3, JMAP, CalDAV, and CardDAV

Real capacity depends on the CPU, RAM, disk, and bandwidth of the server you run it on.

## Project status

Dmail is currently **pre-alpha**. Product requirements, architecture, and the research plan are in place. Implementation follows a staged path: local proof of concept, research with REA, then admin, webmail, operations, and hardening before the first stable release.

| Version | Milestone | Status |
|---|---|---|
| `0.2.0-alpha.1` | F2 admin core: foundation, Docker Compose and setup, admin authentication, domains, mailboxes, aliases, catch-all, mailing lists, outbound relay, queue/logs, Dmail Doctor | Pre-release available |
| `0.3.0-alpha.1` | Mailbox user authentication, self-service account portal, Dmail web TOTP, app passwords | Pre-release available |
| `0.3.0-alpha.2` | Webmail MVP: folders, inbox, search, read, compose/send, actions, attachment download, sandboxed HTML | Pre-release available |
| `0.3.0-alpha.3` | User preferences (theme/timezone/signature) and webmail attachment upload | Pre-release available |
| `0.3.0-alpha.4` | Sieve mail filters and vacation auto-reply | Pre-release available |
| `0.3.0-alpha.5` | Rich-text compose, autosaved drafts with attachments, Reply all/Forward | Pre-release available |
| `0.3.0-alpha.6` | Bulk actions, Archive, spam/not-spam feedback, reader archive/Junk actions | Pre-release available |
| `0.3.0-alpha.7` | Custom labels: account management, reader/bulk apply, sidebar filtering | Pre-release available |
| `0.3.0-alpha.8` | Live SSE mail refresh, polling fallback, optional browser notifications | Pre-release available |
| `0.3.0-alpha.9` | Conversation-thread panel in the reader, thread switching | Pre-release available |
| `0.3.0-alpha.10` | Quick filters, keyboard shortcuts, compact density and preference toggles | Pre-release available |
| `0.4.0-alpha.1` | F4: global antispam settings, thresholds, trusted/blocked domain lists | Pre-release available |
| `0.4.0-alpha.2` | F4: local break-glass administrator recovery CLI (list/reset password/disable 2FA/unlock) | Pre-release available |
| `0.4.0-alpha.3` | F4: configurable security policy (sessions, idle timeout, lockout, password lengths) | Pre-release available |
| `0.4.0-alpha.4` | F4: local/S3-compatible scheduled backups, retention, manual backup, history, restore CLI | Pre-release available |
| `0.4.0-alpha.5` | F4: failure notifications via email/webhook (backup, disk, certificate, queue, Stalwart down) | Pre-release available |
| `0.4.0-alpha.6` | F4: anti-abuse send-rate, recipient, message, attachment, and queue-warning limits | Pre-release available |
| `0.4.0-alpha.7` | F4: redacted diagnostics bundle download for bug reports | Pre-release available |
| `0.4.0-alpha.8` | Webmail: conversation grouping in the message list, grouped badges/selection, and preference | Pre-release available |
| `0.4.0-alpha.9` | F4: RAM benchmark harness, per-container budgets, published reports, and >10% regression detection | Pre-release available |
| `0.4.0-alpha.10` | F4: Update Center — stable-release checks, signed manifest verification, policy/modes, banner/notifications, history, CLI, manual fallback | Pre-release available |
| `0.4.0-alpha.11` | F4: host-side `dmail-updater` service — independent verification, SQLite/config backups, pinned digest pull, restart, healthcheck, automatic rollback, run sync/notifications, CLI snapshot helper, systemd installer | Pre-release available |
| `0.4.0-alpha.12` | F4: signed release pipeline — Ed25519 manifest signing, multi-arch GHCR publish with SBOM/provenance, release asset upload, production pinned key, build commit metadata | Pre-release available |
| `0.4.0-alpha.13` | F4 OPS-12: repository trust and supply chain — architecture/ADR/threat model, third-party NOTICE, CodeQL, secret scanning, Dependabot Docker, branch protection | Pre-release available |
| `0.4.0-alpha.14` | Admin hardening: searchable/filterable paginated audit log and per-domain public DNS verification (MX/SPF/DMARC/DKIM) with audit trail | Pre-release available |
| `0.4.0-alpha.15` | Client autoconfiguration: Thunderbird `config-v1.1.xml` + Outlook Autodiscover endpoints, Nginx/Caddy reverse-proxy examples, auto-discovery docs | Pre-release available |
| `0.4.0-alpha.16` | DKIM key rotation: Ed25519/RSA key generation, active/retiring lifecycle, DNS overlap guidance, admin UI + audit | Pre-release available |
| `0.4.0-alpha.17` | Audit hardening: CSV/JSON export with filters/formula guard, configurable retention with hourly cleanup, superadmin UI + audit | Pre-release available |
| `1.0.0` | Stable release dry run, full 24h/VPS RAM benchmark reports, CloudPanel validation, documentation, first stable release | Planned |
| `1.1.0` | Calendars, contacts, sharing, CalDAV/CardDAV | Planned |

## Current features (`0.4.0-alpha.17`)

- **Admin security:** one-time setup token, Argon2id hashing, mandatory TOTP with encrypted secrets, single-use recovery codes, hashed sessions, CSRF protection, login lockout, audit logging, superadmin/admin roles.
- **Break-glass admin recovery:** local-only `dmail admin list [--json]`, `reset-password --email EMAIL [--password-stdin]`, `disable-2fa --email EMAIL`, and `unlock --email EMAIL` commands operate on Dmail SQLite without calling Stalwart. Password reset revokes active sessions, clears lockout, and prints a generated temporary password once (or accepts stdin); 2FA reset clears TOTP/recovery codes and forces re-enrollment; all actions write `break_glass` audit entries.
- **Configurable security policy:** superadmins can tune admin and mailbox session hours (1–168), idle timeout minutes (5–1440), failed-login thresholds (1–20), lockout minutes (1–1440), and minimum admin/mailbox password lengths (8–128) under `/admin` → **Security policy** or `GET`/`PUT /api/v1/admin/security`. Enforcement applies to sessions, cookies, lockouts, setup/admin creation, mailbox create/update, self-service password changes, and break-glass resets; changes are audited as `security.updated`.
- **Mail management through Stalwart:** domains with generated DNS records, mailboxes with quota and lifecycle controls, single-destination aliases, per-domain catch-all, and multi-recipient mailing lists/distribution groups.
- **Searchable audit log and DNS verification:** `/admin` → **Security audit log** supports text search across action/actor/target/result/metadata (with escaped SQL `LIKE` wildcards), result and actor filters, and pagination via `GET /api/v1/admin/audit-logs?limit=&offset=&search=&result=&actor_type=`. Each domain row has **Verify public DNS** (`POST /api/v1/admin/domains/{id}/dns-check`, admin + CSRF) which checks public MX, SPF, DMARC, and DKIM records through the configured Doctor resolver, returns structured per-record statuses and remediation hints, and records a `domain.dns_checked` audit entry. Break-glass and anonymous actors are labeled distinctly in the UI.
- **Audit export and retention:** `GET /api/v1/admin/audit-logs/export?format=csv|json&search=&result=&actor_type=` (verified admin) exports up to 10,000 filtered audit events as CSV or JSON attachments with `Cache-Control: no-store` and `nosniff`; CSV cells quote commas/quotes/newlines and prefix formula-leading characters (`= + - @`, tab, CR) with `'`, and each export writes an `audit.exported` audit entry. Larger result sets return `413 audit_export_too_large`. Superadmins can read/update **Audit retention** via `GET`/`PUT /api/v1/admin/audit-settings` (default 90 days, 1–3650): updates are CSRF-protected, prune expired events immediately inside the transaction, audit `audit.retention_updated` with deleted count, and an hourly background scheduler plus startup tick removes events older than the configured window.
- **DKIM key rotation:** `POST /api/v1/admin/domains/{id}/dkim/rotate` (admin + CSRF) generates fresh Ed25519/RSA DKIM key pairs with `openssl genpkey` inside the Dmail container, creates active signatures via Stalwart's `x:DkimSignature` API, moves previous active keys to `retiring`, deletes older `retiring`/`retired` keys, reloads Stalwart settings, and returns updated DNS records with new/retiring selectors. Dmail requests only non-secret signature properties and never returns/logs private keys; audit action `domain.dkim_rotated` stores only domain/selectors/key types/counts. `/admin` has a confirmation flow and result panel reminding operators to publish new TXT records and keep retiring selector records during the DNS overlap window; host/backup access to Stalwart remains sensitive.
- **Outbound delivery:** superadmin-only direct MX or authenticated SMTP relay settings (STARTTLS or implicit TLS), encrypted relay password storage, Stalwart route/strategy automation with immediate settings reload, and a real SMTP/TLS/AUTH connectivity test.
- **Operations:** mail queue inspection, search, immediate retry (including permanently failed recipients), two-step delivery cancellation, and Stalwart server/delivery log search with level filtering and a 100-entry cap.
- **Backups and restore:** superadmin-only **Backup & restore** in `/admin` (or `GET`/`PUT /api/v1/admin/backups`, `POST /api/v1/admin/backups/test`, `POST /api/v1/admin/backups/run`) configures scheduled or manual backups. Each run takes a Stalwart native data-store backup plus a consistent Dmail SQLite `VACUUM INTO` snapshot. Targets are the shared local `dmail-backups` Docker volume (`/backups/stalwart` and `/backups/dmail`) or any S3-compatible endpoint with custom region, bucket, and key prefix; S3 secrets are encrypted at rest and never returned. The scheduler defaults to every 6 hours with retention of the newest 28 successful runs, prunes older Stalwart and Dmail artifacts automatically, tracks history/status/size/duration, and runs single-flight with audit entries. `dmail backup restore-sqlite --from PATH --force` plus the documented Stalwart `--restore-backup` command cover the CLI restore runbook (including S3 download). Stalwart backups contain mail data and blobs; `.env`, `secrets/`, and Stalwart `config.json` must be kept separately.
- **Failure notifications:** superadmin-only **Failure notifications** in `/admin` (or `GET`/`PUT /api/v1/admin/notifications`, `POST /api/v1/admin/notifications/test`) sends alerts to an administrator email address (through Stalwart's local SMTP listener) and/or an HTTP(S) webhook. Monitors cover failed backup runs, low free disk space on `/data` (or `/`), TLS certificate expiry on the configured mail hostname port 993, mail queue count above threshold, and Stalwart management API unavailability; the Update Center also emits `update.available` once per version; the background monitor runs every 60 seconds with a configurable per-event cooldown. Deliveries retry up to three times with bounded backoff, record attempts/errors in history, and never include email content, passwords, tokens, or webhook secrets. Webhook URLs are validated (HTTP/HTTPS only, no embedded credentials, link-local/unspecified hosts rejected), redirects are not followed, optional HMAC-SHA256 signing is sent as `X-Dmail-Signature: sha256=...`, and signing secrets are encrypted at rest. Dmail cannot alert while its own container is down; use an external watchdog for that case.
- **Anti-abuse limits:** superadmin-only **Anti-abuse limits** in `/admin` (or `GET`/`PUT /api/v1/admin/antiabuse`) configures sends per hour per authenticated mailbox user (default 200), sends per hour per sender domain (default 1000), maximum recipients per message (default 50), maximum message size (default 50 MB), maximum attachment size (default 10 MB, capped 1–20 MB), and maximum attachments per message (default 10). Dmail syncs Stalwart `MtaInboundThrottle` objects (rejecting authenticated MAIL FROM over the limit with temporary `452 4.4.5`), `MtaStageRcpt.maxRecipients`, `MtaStageData.maxMessageSize`, `Email.maxMessageSize`/`maxAttachmentSize`, then calls `ReloadSettings`. Webmail enforces recipient/attachment/message caps before submission with clear HTTP 400 errors and maps Stalwart rate-limit/Mail-system-full rejections to HTTP 429 `send_rate_limited` or 400 limit errors. Public self-registration is disabled by design (only signed-in admins create accounts); queue spikes are surfaced in the card and sent through the existing `queue.high` failure notification. Changes are audited as `antiabuse.updated`.
- **Mailbox self-service:** `/account/login` and `/account` with mailbox password sign-in against Stalwart, separate secure session cookies and CSRF, profile display-name editing, quota usage, password change with web-session revocation, Dmail web TOTP with QR setup and single-use recovery codes, and labeled app passwords with optional expiry, one-time secret display, and individual revocation.
- **Webmail MVP (`/mail`):** folders with unread counts, message list with pagination and text search, message reading (plain text and sandboxed HTML with remote images blocked by default), read/unread, star, move across folders, Archive (auto-creating a role-`archive` `Archive` folder in Stalwart when missing), **Mark spam / Not spam** (moving to Junk/Inbox and setting `$junk`/`$notjunk` for Stalwart's native classifier when enabled), Trash/permanent delete, attachment exchanges (up to 10 files / 10 MB) with downloads and a no-antivirus warning.
- **Bulk message actions and reader controls:** select messages individually or with select-all on the current page, then mark read/unread, star/unstar, archive, move, mark spam/not spam, add/remove a label, or delete (moved to Trash, or permanently deleted with two-step confirmation when already in Trash); the reader exposes Archive, Mark spam/Not spam, and label toggle buttons.
- **Custom labels:** `/account` manages up to 30 case-insensitive labels per mailbox (create, two-step delete). Labels are stored as Stalwart email keyword atoms (`dmail-label-*`) with definitions in Dmail SQLite; `/mail` shows label chips on messages, filters messages by label across folders (`label_id` + JMAP `hasKeyword`), lets the reader toggle labels, and supports bulk add/remove. Deleting a label also cleans its keyword from matching messages.
- **Live refresh and browser notifications:** `/mail` keeps an authenticated Server-Sent Events stream (`/api/v1/mail/events`) driven by Stalwart JMAP `Email/changes` polling, refreshing folders and the active list automatically when mail changes. If the stream is unavailable, it falls back to 15-second polling. An optional **Enable notifications** control requests browser permission and shows sender/subject notifications when inbox unread mail increases; no notifications are sent without permission.
- **Conversation view:** the message reader loads thread messages from `GET /api/v1/mail/threads/{id}` (Stalwart `Thread/get`) and shows a **Conversation (N messages)** panel for multi-message threads with sender/date/subject, the current message highlighted, previews for other messages, and click-to-switch between them; single-message threads keep the compact single-message reader.
- **Conversation grouping in message lists:** webmail groups messages by Stalwart thread by default (`group_threads` mailbox preference, default true) using JMAP `Email/query` `collapseThreads: true`, showing one row per conversation with a `N msgs · U unread` badge, unread state derived from the thread, and a **Grouped / Ungrouped** toggle next to quick filters or in `/account` → **Preferences**. Selecting a grouped row selects all thread message IDs for bulk actions; opening it loads the existing Conversation panel. Grouped totals and pagination count conversations; ungrouped mode preserves the raw message list.
- **Quick filters, shortcuts, and density:** `/mail` offers All / Unread / Starred / Attachments quick filters (combinable with folder/label/search via JMAP filter conditions), keyboard shortcuts when enabled (`c` compose, `/` search, `j`/`k` navigate, `r`/`a`/`f` reply/reply all/forward, `u` read/unread, `s` star, `e` archive, `Esc` close/clear), a shortcut reference panel, and Comfortable/Compact message-list density. `/account` Preferences lets each mailbox choose density and enable or disable keyboard shortcuts.
- **Antispam settings:** `/admin` configures Stalwart's native spam filter (enable/disable, spam/reject/discard thresholds, trusted contacts/replies) and Dmail-managed blocked/trusted domain lists (exact domains or `*.domain` globs, up to 100 each) synced to Stalwart `SpamSettings` and `MemoryLookupKey` namespaces with immediate settings/lookup reloads. No antivirus engine is included; attachments are not scanned.
- **Rich compose and drafts:** `/mail` provides rich-text and plain-text compose modes with a formatting toolbar (bold, italic, underline, lists, links, clear formatting), Reply/Reply all/Forward prefills, and automatic saving to Stalwart's Drafts folder. Drafts can be reopened with recipients, Bcc, subject, body, and attachments intact, discarded with confirmation, and are removed automatically after a successful send; rich messages include both text and sanitized HTML alternatives.
- **User preferences:** `/account` stores theme (system/light/dark), language, timezone, email signature, message-list density, keyboard shortcuts, and conversation grouping; theme applies across Dmail pages, webmail dates follow the timezone, and new messages/replies include the signature.
- **Mail filters and vacation auto-reply:** `/account` lets mailbox users create simple Sieve filters (From/To/Subject/Body contains → move to folder, mark read, star, or delete; up to 20 rules) and configure vacation replies. Dmail compiles both into one active `dmail-filters` Sieve script in Stalwart with safe escaping and loop-guard headers; filters and vacation work together.
- **Update Center:** superadmin-settable **Updates** policy in `/admin` (`GET`/`PUT /api/v1/admin/updates`, `POST /api/v1/admin/updates/check|apply|dismiss`) checks only the official GitHub repository for newer non-draft, non-prerelease stable `vX.Y.Z` releases on a configurable interval (default 6 hours, 1–168, or disabled), with manual checks, ETag/304 caching, and rate-limit backoff (`Retry-After`/`X-RateLimit-Reset`). Before a release is eligible, Dmail downloads `release.json`, `release.json.sha256`, and `release.json.sig`, verifies SHA-256 plus a pinned Ed25519 signature over the exact manifest bytes, validates the schema/digest/commit/Stalwart/Compose compatibility/min-updater version, rejects major versions, `auto_update_safe: false`, irreversible migrations, Stalwart engine changes, and downgrades, and never executes release-asset scripts. The page shows running/latest versions, plain-text release notes (escaped, never HTML), verified manifest metadata, last-check status/error/backoff, updater availability/version, update history, a dismissible banner for admins, and one `update.available` notification per version. Modes are **notify-only** (default) and opt-in **auto-apply** inside a daily UTC maintenance window (which may cross midnight); auto-apply requests at most one attempt per eligible version. The host-side `dmail-updater` socket client (`/run/dmail-updater/updater.sock`, line-delimited JSON status/apply, 2s timeout) verifies updater protocol/version before requesting an update and records `update_runs`; when the updater is unavailable or a release is manual-only, the panel shows explicit manual update steps and never tries to install automatically. CLI: `dmail update status|check|apply [--json]`. Audit actions cover policy updates, checks, apply requests/blocks, and banner dismissals. The host-side `dmail-updater` executor is available separately in the same release; see below and [`docs/updates.md`](docs/updates.md) for the manifest schema and updater socket protocol.
- **Host-side `dmail-updater` service:** `scripts/dmail-updater.py` is the only updater component that talks to Docker Engine; the Dmail container only connects to its Unix socket bind-mounted read-only at `/run/dmail-updater` (never the Docker socket). It speaks protocol-1 line-delimited JSON (`status`, `apply`, `run_status`), independently re-fetches/verifies the official GitHub release manifest/checksum/Ed25519 signature/image digest/compatibility/no-downgrade rules, acquires a single-flight lock, and runs verify → backup (`dmail backup snapshot-sqlite` SQLite `VACUUM INTO`, `.env`, Stalwart `config.json` under `/var/lib/dmail-updater/backups/`, mode 0700/0600, retention default 10) → pull pinned `image@sha256:...` → set `DMAIL_IMAGE` in `.env` → recreate Dmail without rebuild → poll `/healthz` until the version matches. On failure after `.env` changes it restores the previous image, stops Dmail, restores the SQLite snapshot via the previous image, recreates it, and verifies health once, recording `rolled_back` or failed rollback details; updater state/results are persisted and interrupted runs become failed results. Dmail's scheduler polls pending runs via `run_status`, updates update history (`success`/`failed`/`rolled_back` with duration/rollback/error), writes audit `update.completed`/`update.rolled_back`/`update.failed`, sends `update.success`/`update.failed` notifications once per completed run, and stops showing the release once running. `scripts/install-updater.sh` renders/installs a systemd unit (example `deploy/dmail-updater.service`, `StateDirectory=dmail-updater`, socket default `<repo>/run/dmail-updater/updater.sock`, mode configurable for rootful/rootless UID mapping); `scripts/setup.sh` creates the runtime directory and respects a pinned `DMAIL_IMAGE` with `--no-build`. CLI adds `dmail backup snapshot-sqlite --output PATH [--database PATH]`. The production release pipeline (`.github/workflows/release.yml`) verifies tag/version/changelog, builds amd64+arm64 images to GHCR with OCI SBOM/provenance attestations, signs `release.json` with the Ed25519 key in the `DMAIL_RELEASE_SIGNING_KEY` Actions secret (production public key pinned in Dmail and the updater), and uploads manifest/checksum/signature assets to the GitHub Release. Pre-release tags publish manual-only manifests; stable tags publish eligible ones.
- **RAM benchmarks and budgets:** `scripts/benchmark.py` measures the Stalwart and Dmail containers' working-set memory from a running Compose stack during an idle warmup/sample window and a paced read-only load phase (authenticated webmail BFF requests against a dedicated non-TOTP mailbox, or public health/meta/SPA endpoints without credentials). It records environment/image/scenario metadata, request/latency/error statistics, raw samples, and summaries, writes JSON + Markdown reports, checks soft per-container/total mean and peak budgets from `docs/benchmarks/budgets.json`, and compares the run against `docs/benchmarks/baseline.json` to flag any >10% regression (or budget/load errors) with exit status `2`. `--phase`, durations, sample interval, concurrency, think time, budget/baseline paths, `--save-baseline`, and a `check` subcommand are supported; reports contain no secrets, cookies, or message content. Published reports and reproduction steps live in [`docs/benchmarks/`](docs/benchmarks/README.md). The latest published local report for `0.4.0-alpha.17` measured **152.34 MiB idle mean total** (Stalwart 125.59 + Dmail 26.76) and **150.38 MiB load mean total** (Stalwart 121.15 + Dmail 29.23, peak 154.88 MiB) with 120 requests / 0 errors; budgets and baseline checks passed. Stalwart's active file cache can make its working set vary (~112–162 MiB across fresh/restarted runs); the report uses the post-restart measurement and the variance is documented in [`docs/benchmarks/README.md`](docs/benchmarks/README.md). These are local lab numbers; 24-hour idle and real-VPS benchmark reports remain planned before `1.0.0`.
- **Dmail Doctor and diagnostics bundle:** web panel and `dmail doctor [--json]` CLI checking the Stalwart API, MX/SPF/DKIM/DMARC, hostname A/AAAA, IPv4/IPv6 PTR, mail ports, TLS expiry, clock skew, outbound relay connectivity, disk, and memory without exposing secrets. **Download diagnostics bundle** (or `GET /api/v1/admin/diagnostics`) returns a JSON attachment with version/build, whitelisted non-secret environment flags, host/OS/kernel/CPU/memory/disk info, the Doctor report, recent Dmail logs captured in a bounded in-memory buffer, recent Stalwart logs, audit-log summaries, and counts. Private-key blocks, passwords/secrets/tokens, Authorization/Cookie headers, Bearer/Basic tokens, URL credentials, encrypted `v1:` secrets, long hex keys, common access-key patterns, and email local parts are redacted; raw environment secrets and message content are never included.
- **Repository trust and supply chain:** [`SECURITY.md`](SECURITY.md) covers private vulnerability reporting; [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), issue templates, and the pull-request template define contribution/security expectations. [`docs/architecture.md`](docs/architecture.md), [`docs/adr/`](docs/adr/README.md), and [`docs/threat-model.md`](docs/threat-model.md) document design decisions and threats/mitigations. [`NOTICE`](NOTICE) lists third-party software (generated by `scripts/generate_notice.py`, including Stalwart's AGPL-3.0 notice). CI adds CodeQL analysis for Rust, JavaScript/TypeScript, and Python plus a dependency-free committed-secret/forbidden-key scanner (in addition to GitHub secret scanning and push protection). Dependabot monitors Cargo, npm, GitHub Actions, and Docker. [`docs/repository-security.md`](docs/repository-security.md) records branch protection, required checks, license notices, and release verification. The release workflow publishes multi-arch GHCR images with SBOM/provenance attestations and signed manifests.
- **Client autoconfiguration and reverse-proxy examples:** public `GET /mail/config-v1.1.xml?emailaddress=...`, `GET /.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=...`, `GET /autoconfig/{domain}/mail/config-v1.1.xml` (Thunderbird autoconfig) and `GET`/`POST /autodiscover/autodiscover.xml` + `/Autodiscover/Autodiscover.xml` (Outlook POX Autodiscover) serve XML settings for IMAP 993/143, POP3 995, SMTP 465/587 using `DMAIL_MAIL_HOSTNAME` (fallback `mail.<domain>`), with escaped output, bounded 16 KiB request bodies, and no authentication-required secrets. `deploy/nginx/dmail.conf`, `deploy/Caddyfile`, and `deploy/README.md` provide generic Docker reverse-proxy examples with SSE buffering disabled, 32 MB upload limit, and discovery paths forwarded; `docs/INSTALL.md` covers CNAME/SRV and certificate SAN requirements.
- **Deployment:** multi-stage Dockerfile, Compose stack with pinned `stalwartlabs/stalwart:v1.3.2`, automated first-run setup script (including Stalwart 587/143 listeners and persistent log configuration), environment template, preflight script, and Nginx/Caddy reverse-proxy examples under `deploy/`.

## Planned features for upcoming releases

- **Administration:** remaining domain/mailbox hardening and audit review refinements
- **Webmail polish:** remaining refinements beyond the current reader conversation panel and list grouping
- **Deliverability and security:** expanded DNS guidance, outbound abuse limits, and receiver-side trust/blocklist automation; no antivirus engine in the default stack
- **Dmail Doctor:** additional diagnostics on top of the current DNS, relay, port, TLS, clock, disk, memory, and redacted bundle checks
- **Backup hardening:** optional client-side backup encryption keys (the current release encrypts stored S3 credentials and relies on volume/bucket access controls and TLS)
- **Operations:** structured logs, remaining monitoring polish, and 24-hour/VPS benchmark reports before `1.0.0`
- **Safe updates:** stable-release dry run, rollback/update-channel polish, and remaining update hardening
- **Deployment:** CloudPanel real-server validation and automated Stalwart certificate deploy hooks; the generic Docker Nginx/Caddy examples and English [installation guide](docs/INSTALL.md) are available

### Planned beyond 1.0

- Calendars and contacts with sharing, CalDAV, and CardDAV
- Cloudflare DNS automation with scoped API tokens
- Passkeys/WebAuthn and optional OIDC/LDAP
- PWA and push notifications
- MTA-STS, TLS-RPT, DANE, and DMARC report viewing

## Architecture

```text
Mail clients ── SMTP / IMAP / POP3 ─────────────► Stalwart
Browser ── HTTPS ──► reverse proxy ──► Dmail ──► Stalwart (JMAP / management API)
GitHub Releases ── HTTPS ──► dmail-updater (host) ──► Docker Engine (verified updates only)
```

- **Stalwart Community Edition** runs unmodified as the mail engine, written in Rust.
- **Dmail** is a Rust/Axum application with a SvelteKit static frontend, SQLite for panel data, and SVG icons.
- **No ClamAV, no separate SQL/Redis containers, and no extra Nginx container** are required by the default stack.
- **Update Center** in Dmail checks official stable releases, verifies signed manifests, and shows manual fallback instructions. **`dmail-updater`** is the host-side service that performs the Docker update sequence with backup/healthcheck/rollback; the web container never receives access to the Docker socket.
- **Outbound delivery** is configured through Stalwart's MTA route/strategy API, and the web container still talks only to Stalwart's JMAP management API.
- RAM usage is continuously optimized and measured rather than enforced as a hard ≤500 MB idle or ≤1 GB under-load ceiling: every planned security, backup, notification, and webmail feature should work safely on the target VPS. The harness and soft budgets are documented in [`docs/benchmarks/README.md`](docs/benchmarks/README.md); the latest `0.4.0-alpha.17` local rootless report measured about **152 MiB idle mean total** and **150 MiB under paced load**, with >10% baseline regression detection and documented Stalwart active-file-cache variance. Full 24-hour idle and real-VPS benchmarks will be published before `1.0.0`.
- Design and security references: [`docs/architecture.md`](docs/architecture.md), [`docs/adr/`](docs/adr/README.md), [`docs/threat-model.md`](docs/threat-model.md), [`docs/repository-security.md`](docs/repository-security.md), and [`docs/updates.md`](docs/updates.md).

## Getting started

For local development and evaluation, use the Docker Compose quick start in [Run with Docker Compose](#run-with-docker-compose-pre-alpha) below. The English [installation guide](docs/INSTALL.md) describes the intended production path for CloudPanel and generic Docker; it is still being finalized and CloudPanel has not yet been validated on a real server.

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

Verified administrators can use the admin API under `/api/v1/admin`: `GET /overview`, `GET /audit-logs`, `GET /audit-logs/export`, `GET`/`PUT /audit-settings`, `GET`/`POST /domains`, `PATCH /domains/{id}/catch-all`, `POST /domains/{id}/dns-check`, `POST /domains/{id}/dkim/rotate`, `GET`/`POST /mailboxes`, `PATCH`/`DELETE /mailboxes/{id}`, `POST /mailboxes/{id}/aliases`, `DELETE /mailboxes/{id}/aliases/{key}`, `GET`/`POST /mailing-lists`, `PATCH`/`DELETE /mailing-lists/{id}`, `GET`/`PUT /antispam`, `GET`/`PUT /security`, `GET`/`PUT /backups`, `POST /backups/test`, `POST /backups/run`, `GET`/`PUT /notifications`, `POST /notifications/test`, `GET`/`PUT /antiabuse`, `GET`/`PUT /outbound`, `POST /outbound/test`, `GET /queue`, `POST /queue/{id}/retry`, `DELETE /queue/{id}`, `GET /logs`, `GET /doctor`, `GET /diagnostics`, and `GET`/`POST /admins` (superadmin only). Outbound settings/relay tests, security policy, backup settings/actions, notification settings/tests, and anti-abuse limits are also superadmin-only. Partial sessions that have not completed TOTP verification are rejected with `totp_required`.

Mailbox users use a separate API under `/api/v1/mail`: `POST /auth/login`, `POST /auth/totp`, `POST /auth/logout`, `GET /auth/session`, `GET`/`PATCH /account`, `POST /account/password`, `GET`/`PATCH /preferences`, `POST /totp/setup`, `POST /totp/enable`, `POST /totp/disable`, `GET`/`POST /app-passwords`, `DELETE /app-passwords/{id}`, `GET`/`POST /filters`, `PATCH`/`DELETE /filters/{id}`, `GET`/`PATCH /vacation`, `GET`/`POST /labels`, `DELETE /labels/{id}`, `GET /folders`, `GET`/`POST /messages` (with `label_id`, `quick_filter`, and `group_threads` filters), `POST /messages/bulk`, `GET`/`PATCH`/`DELETE /messages/{id}`, `GET /threads/{id}`, `POST /drafts`, `DELETE /drafts/{id}`, `GET /events` (SSE), and `GET /attachments/{blob_id}`. Mailbox passwords are verified once against Stalwart and never stored; each web session is backed by a short-lived, encrypted Stalwart app password that is revoked on logout and password change. Dmail web TOTP protects Dmail web sign-in; IMAP/SMTP clients continue to authenticate with mailbox passwords or app passwords until OAuth client support is added.

Webmail requests are proxied through Dmail's BFF to Stalwart's JMAP mail API using the mailbox session's app password; CORS is never opened wide and mailbox isolation is enforced by Stalwart. HTML messages render in a sandboxed iframe with no scripts and no same-origin access; remote images are blocked by CSP until the user chooses **Load remote images**. Attachments are not scanned for malware.

Stalwart integration is configured with two optional environment variables that must be set together:

```bash
export DMAIL_STALWART_URL="http://127.0.0.1:8080"      # internal Stalwart base URL (no credentials in the URL)
export DMAIL_STALWART_TOKEN="<management API token>"  # sent as a bearer token to /jmap/
```

When both are present, the admin console can manage domains, DNS zone records, mailboxes, aliases, catch-all addresses, mailing lists, outbound MTA routes/strategies, the outbound queue, and server/delivery logs through Stalwart's JMAP management API. Outbound changes call Stalwart's `ReloadSettings` action so they apply without a restart. When Stalwart is not configured, the Stalwart-backed endpoints return `503 stalwart_not_configured` and the rest of Dmail continues to work. Log viewing requires a Stalwart `Log` tracer with a readable directory; `scripts/setup.sh` configures one in the Stalwart data volume.

Optional Doctor settings: `DMAIL_MAIL_HOSTNAME` sets the public mail hostname checked by Dmail Doctor (when unset, `mail.<domain>` is checked for each domain), and `DMAIL_DOCTOR_DNS_SERVER` overrides the DNS resolver (`IP` or `IP:port`). `DMAIL_BACKUP_DIR` overrides the local backup root (default `data/backups` for local runs; `/backups` in the Docker image) and `DMAIL_STALWART_BACKUP_PATH` overrides the Stalwart-side path reported for local backups (default `<DMAIL_BACKUP_DIR>/stalwart`). `DMAIL_NOTIFICATION_SMTP_HOST` and `DMAIL_NOTIFICATION_SMTP_PORT` choose the local SMTP listener used for notification emails (default `127.0.0.1:25`; Compose sets `stalwart:25`). `DMAIL_UPDATER_SOCKET` selects the host-updater Unix socket (default `/run/dmail-updater/updater.sock`); `DMAIL_UPDATE_GITHUB_API_BASE` and `DMAIL_UPDATE_PUBLIC_KEY_HEX` exist only as local testing overrides. Install the systemd updater with `sudo ./scripts/install-updater.sh` after setup (see [`docs/updates.md`](docs/updates.md) for socket permissions, rootless options, state/backups, and rollback details). The CLI is available as `dmail doctor` / `dmail doctor --json`, `dmail backup restore-sqlite --from PATH [--database PATH] [--force]`, `dmail backup snapshot-sqlite --output PATH [--database PATH]`, and `dmail update status|check|apply [--json]` in the server image or from `cargo run --bin dmail -- ...`; `dmail backup restore-sqlite` restores a Dmail SQLite snapshot after stopping Dmail.

Public client autoconfig/autodiscover XML endpoints are served by Dmail itself and work without a Stalwart connection; the generic Nginx/Caddy proxy examples are documented in [`deploy/README.md`](deploy/README.md). Domain, mailbox, alias, catch-all, mailing list, outbound relay, queue, log, backup/restore, Doctor, and mailbox self-service workflows have been verified against a live **Stalwart v1.3.2** server in Docker (with an API key issued through the management API), against an in-process JMAP stub, fake DNS server, and real local TLS SMTP relay in automated/manual tests, and in a real browser against the running server. Real-server CloudPanel deployment remains a later validation step.

The web client includes the first-run setup screen (`/setup`), administrator sign-in (`/login`), TOTP enrollment and verification with QR code and recovery codes (`/login/totp`), the authenticated admin page (`/admin`) with system overview, searchable/filterable security audit log with pagination, CSV/JSON export and retention controls, domains with per-domain DNS verification, DKIM rotation, and catch-all controls, mailbox management, alias management, mailing lists, superadmin security policy, backup & restore, failure notifications, anti-abuse limits, outbound settings, mail queue, server/delivery logs, Dmail Doctor with redacted diagnostics bundle download, Updates (stable-release checks, policy, manifest details, host updater status, update history), administrator management for superadmins, and single-session/all-session sign-out. Mailbox users have `/account/login` (password, TOTP, and recovery-code sign-in), `/account` for profile, quota, password, TOTP, and app-password management, and `/mail` for webmail. Setup → TOTP enrollment → admin flows → mailbox login → profile update → app-password create/revoke → TOTP setup → TOTP login → password change → recovery-code login → TOTP disable → webmail folders/search/read/compose/send/Trash/delete/move/star/HTML sandbox/attachment download → preferences/theme/signature → attachment upload/download → filters/vacation delivery behavior (filter routing and auto-reply) → rich-text draft autosave/reopen with attachments → draft send/Sent copy/discard → Reply all/Forward → plain/rich mode switching → multi-select bulk actions (mark read/star/archive/move/spam/not spam/Trash/permanent delete) → auto-created Archive folder and Stalwart `$junk`/`$notjunk` state → label creation in `/account`, reader/bulk label apply/remove, cross-folder label filtering, deletion cleanup of message keywords, and zero stale label keywords → SSE live refresh, browser notification opt-in/payload, and fallback polling without SSE → conversation-thread panel with message switching and single-message fallback → quick filters, keyboard shortcuts, reply prefill/archive via keyboard, compact density, and disabled-shortcuts preference → admin antispam settings (thresholds, trust toggles, blocked/trusted domain sync to Stalwart `SpamSettings` and `MemoryLookupKey`, persistence, add/remove, conflict validation) → local break-glass recovery CLI (list, generated/stdin password reset, session revocation, lockout detect/unlock, 2FA reset forcing re-enrollment, audit records, in-container smoke) → configurable security policy UI/API (defaults, range validation, persistence, audit, admin/mailbox password minimums, reduced lockout thresholds, configured session expiry) → local and S3-compatible backups (scheduler default, manual backup, connection test, secret hiding, artifact upload, retention pruning, failure cleanup, SQLite + Stalwart restore to the live stack) → failure notifications (email/webhook test delivery, signature verification, bounded retries, redirect rejection, queue/service monitors with cooldown, backup-failure hook) → anti-abuse limits (Stalwart throttles and stage/email limits, webmail recipient/attachment/message validation, 429 rate-limit error mapping, SMTP 452 verification, queue warning, superadmin audit) → redacted diagnostics bundle (browser download, Dmail/Stalwart/audit logs, system/Doctor data, whitelisted env flags, secret/email/private-key redaction, download audit) → RAM benchmark harness (live idle/load measurement, environment/image metadata, webmail/public load profiles, JSON/Markdown reports, budget and baseline checks, live >10% regression detection, unit tests) → conversation grouping in message lists (real JMAP `collapseThreads`, grouped count/unread badges, selecting whole thread for bulk actions, Grouped/Ungrouped toggle persistence, account preference, reload persistence) → Update Center (automatic/manual stable checks with ETag/304, rate-limit backoff, signed Ed25519 manifest + checksum verification, tampered/manual-only/major/Stalwart/migration rejection, banner dismiss, once-per-version webhook notification, policy validation/persistence, fake host-updater status/apply protocol, run history/audit, CLI status/check/apply, escaped plain-text notes with no script execution) → host-side updater (real process Unix-socket status through the Dmail container with no Docker socket mount, Python orchestration tests for signed fake release verification, .env backup/update, snapshot CLI, pinned pull, healthcheck, rollback on failed start/wrong version, rollback failure reporting, pull/backup failure safety, state recovery, result sync/audit/success-failure notifications, systemd unit installer rendering, signed manifest asset generation/verification tests) have been verified end-to-end in headless Chrome/CLI and against live Stalwart v1.3.2.

### Run with Docker Compose (pre-alpha)

The repository includes a two-service Compose stack (`stalwartlabs/stalwart:v1.3.2` + `dmail-mail-server:local`), a multi-stage `Dockerfile`, and a first-run setup script. The stack has been built and exercised end-to-end on rootless Docker 29.1.3: setup from an empty state (including Stalwart 587/143 listeners and persistent log files), setup re-run idempotency, TOTP, login, domain DNS records, mailbox lifecycle, aliases, catch-all, mailing list lifecycle, outbound relay settings and test, mail queue retry/delete, server log search, Dmail Doctor (UI and `dmail doctor` CLI inside the container), and administrator roles all worked against the containerized Stalwart engine.

```bash
# From a fresh clone, with access to a Docker daemon:
DMAIL_COOKIE_SECURE=false ./scripts/setup.sh   # local HTTP development only
# For production behind an HTTPS reverse proxy, omit DMAIL_COOKIE_SECURE=false (defaults to true).
```

`scripts/setup.sh`:

- creates `.env` with generated `DMAIL_MASTER_KEY`, `DMAIL_SETUP_TOKEN`, hostname, and port defaults (if `.env` does not exist),
- starts Stalwart, bootstraps it via its JMAP API, and restarts it into normal mode,
- creates a Stalwart management API key and stores it as `DMAIL_STALWART_TOKEN` in `.env`,
- ensures the Stalwart `submission` (587) and `imap` (143) listeners exist, creates `/var/lib/stalwart/logs` in the Stalwart data volume, points Stalwart's `Log` tracer there, and restarts Stalwart when those settings changed,
- builds and starts Dmail, waiting for its health check to pass. Compose also mounts the shared `dmail-backups` volume at `/backups` in Stalwart and Dmail so local backups and retention work out of the box.

Bootstrap defaults can be overridden with `DMAIL_MAIL_HOSTNAME` and `DMAIL_PRIMARY_DOMAIN` (defaults: `mail.example.test` and `example.test`). The generated Stalwart administrator credential is stored privately in `secrets/stalwart-admin.json` (mode 600, git-ignored); the Dmail setup token is in `.env`. Open `http://127.0.0.1:8080/setup` locally, or the corresponding HTTPS URL behind a reverse proxy.

Dmail is published on `127.0.0.1:${DMAIL_HTTP_PORT:-8080}` and Stalwart HTTP is published on `127.0.0.1:${STALWART_HTTP_PORT:-8081}` only for local administration. Public mail ports are configurable in `.env` (defaults: 25, 587, 465, 143, 993, 995, 4190).

Run Dmail Doctor from the admin console, or from the host:

```bash
docker compose exec dmail dmail doctor
docker compose exec dmail dmail doctor --json
```

Doctor uses the container's `/etc/resolv.conf` by default; set `DMAIL_MAIL_HOSTNAME` in `.env` to the real mail hostname (for example `mail.example.com`) and restart the stack so checks target the public records. The compose Dmail container has `DMAIL_MASTER_KEY` in its environment, which Doctor uses to decrypt the stored relay password for the relay connectivity check.

Outbound relay settings, backup & restore, failure notifications, mail queue actions, and log viewing are available in the admin console. Outbound settings, backup settings/actions, and notification settings/tests are superadmin-only; relay passwords and S3 secret keys are encrypted in Dmail's SQLite database and never displayed again.

Run the reproducible RAM benchmark harness from the repository root against a running Compose stack (see [`docs/benchmarks/README.md`](docs/benchmarks/README.md) for setup, seeding, and options):

```bash
export DMAIL_BENCH_EMAIL="bench@example.test"
read -rsp 'Mailbox password: ' DMAIL_BENCH_PASSWORD && echo
export DMAIL_BENCH_PASSWORD
./scripts/benchmark.py run --project dmail --dmail-url http://127.0.0.1:8080 --label local-rootless
# Validate an existing report later:
./scripts/benchmark.py check --report docs/benchmarks/0.4.0-alpha.9-local-rootless.json
```

Measured idle memory in the published `0.4.0-alpha.17` local rootless Docker report: **152.34 MiB total** (Stalwart 125.59 + Dmail 26.76) at idle and **150.38 MiB total** under paced read-only webmail load (peak 154.88 MiB), all soft budgets and baseline checks passing; Stalwart's working set varies (~112–162 MiB) with active file cache across fresh/restarted runs (see `docs/benchmarks/README.md`). Earlier Compose validation measured about **130–157 MiB for Stalwart** and **44–82 MiB for Dmail** (~175–239 MiB total, depending on recent activity). These are local development measurements, not a VPS benchmark or a hard cap; future releases prioritize keeping memory use optimized while enabling all planned features safely.

Planned requirements for production: Docker Engine 24+, Docker Compose v2+, a Linux server with a public IPv4/IPv6 address, inbound ports 25/465/587/143/993, outbound port 25 or an SMTP relay, a PTR record, and control of your domain's DNS.

## Versioning and changelog

Dmail follows [Semantic Versioning](https://semver.org/). All notable changes — including small fixes — are recorded in [CHANGELOG.md](CHANGELOG.md) and every release is published as a GitHub Release.

Before `1.0.0`, minor versions may contain breaking changes. Starting with `1.0.0`, breaking changes require a new major version. Only stable GitHub releases can be installed automatically; pre-releases are never installed unattended.

## Contributing

Contributions are welcome once the initial scaffold settles. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening an issue or pull request. Every behaviour-changing pull request must add an entry to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).

Please do **not** report security vulnerabilities in a public issue. Follow [SECURITY.md](SECURITY.md) and use GitHub's private vulnerability reporting for this repository. The threat model, architecture decisions, and repository controls are documented in [`docs/threat-model.md`](docs/threat-model.md), [`docs/adr/`](docs/adr/README.md), and [`docs/repository-security.md`](docs/repository-security.md).

## License

Dmail's own source code and assets are licensed under the [MIT License](LICENSE).

Stalwart Community Edition is a separate project licensed under AGPL-3.0 and is used as an unmodified service. Dmail is not affiliated with or endorsed by the Stalwart project.

## Acknowledgements

- [Stalwart](https://stalw.art/) — mail server engine
- [Mailcow documentation](https://docs.mailcow.email/) — operational reference for requirements and DNS guidance
- [SvelteKit](https://svelte.dev/), [Tailwind CSS](https://tailwindcss.com/), and [Lucide](https://lucide.dev/) — planned frontend stack
