# Changelog

All notable changes to Dmail are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Add [`docs/quality-gate.md`](docs/quality-gate.md), the R1 §17.2 release checklist with current evidence/status for tests/CI, memory, restore, secrets, security sign-off, clean-machine documentation testing, and real-server U1–U6 blockers; link it from `CONTRIBUTING.md`.
- Record follow-up real-VPS checks in `docs/validation/u2-u6-vps.md`: ports 143/465/587/993 are publicly reachable with valid Let's Encrypt TLS, autoconfig/autodiscover XML works over HTTPS, DKIM/MX/SPF/DMARC records were published for the active test domains, and `dmail doctor` reports 21 ok / 2 warnings (PTR and port 25) / 0 errors. Update README/INSTALL notes accordingly.
- Record **7/7 public mail-client checks** on the test VPS: SMTPS 465, submission 587 STARTTLS, IMAPS 993, and IMAP 143 STARTTLS with valid Let's Encrypt TLS, authenticated send/fetch, DKIM-Signature present, anonymous relay rejected (503), and temporary accounts cleaned up.

### Changed


- Add **CI and release supply-chain hardening**:
  - Release checkpoints now require 7 commits since the previous release tag unless the release notes include `[hotfix]`; the release workflow waits for green required checks on the tagged commit, smoke-tests each platform image, and scans it with Trivy before publishing signed manifests.
  - CI/Security add `cargo-deny`, `npm audit`, full-history `scripts/secret_scan.py --history`, actionlint, pinned Rust 1.100.1 / Node 26 / Python 3.13 toolchains, SHA-pinned GitHub Actions, a tracked pre-push hook, and Dmail-only Compose hardening (`no-new-privileges`, `cap_drop: ALL`, read-only rootfs with `/tmp` tmpfs).
- Add **low-resource installation defaults**:
  - `scripts/setup.sh` now pulls the versioned GHCR image (`ghcr.io/danar112/dmail-mail-server:<version>`) by default instead of building Rust/Node on the VPS, persists `DMAIL_IMAGE` in `.env`, preserves pinned `image@sha256:...`/custom references, refreshes unpinned official tags to the checked-out version, and keeps existing local images usable without rebuilding.
  - Source builds are opt-in via `scripts/setup.sh --build` or `DMAIL_BUILD_FROM_SOURCE=1`. On hosts with 6 or fewer CPU cores, `DMAIL_BUILD_JOBS` is auto-limited (1 job on 1–2 cores or <2 GB RAM, 2 on 3–4 cores, 3 on 5–6 cores); hosts with more than 6 cores keep full Cargo parallelism. `DMAIL_BUILD_JOBS` overrides the automatic limit.
  - `Dockerfile` accepts `CARGO_BUILD_JOBS` and `NODE_MAX_OLD_SPACE_MB` build args (Node heap defaults to 1024 MB, 512 MB on <2 GB RAM); Compose passes them through. `scripts/preflight.sh` reports CPU cores, memory recommendations, and the 1 GB trial path (prebuilt image + 2 GB swap + lightweight proxy, no CloudPanel).
  - Update `README.md`, `docs/INSTALL.md`, `docs/updates.md`, `docs/architecture.md`, `.env.example`, and manual update instructions for prebuilt-image installs/updates.

## [0.4.0-alpha.36] - 2027-01-01

### Added

- Validate Dmail on a **fresh real Ubuntu 26.04 VPS** (AWS EC2, 2 vCPU, 3.9 GiB RAM, 48 GB disk; Docker 29.1.3, Compose 2.40.3, Nginx 1.28.3, Certbot 4.0.0, Let's Encrypt HTTPS, Cloudflare DNS-only test subdomain) with image `0.4.0-alpha.35`:
  - **U2 26/26**, **U3 local-flow 16/16**, **U4 23/23**, **U5 20/20**, and a **5-minute U6 real-VPS soak 15/15** (3 pilot mailboxes, 4 webmail workers, 1,185 requests / 0 errors, 10/10 pilot mail probes, stable containers, 135.80 MiB mean / 146.00 MiB peak total memory within soft budgets, -11.39% growth, host disk free 92.71%).
  - Record findings, metrics, and blockers in `docs/validation/u2-u6-vps.md` plus `docs/validation/u6-vps-soak.{md,json}`. Blockers documented: AWS Security Group only exposes 22/80/443 (mail ports closed), AWS outbound TCP 25 blocked, default AWS PTR/no public IPv6, and 24–72 hour soak/pilot/MX cutover pending.
  - Add `deploy/README.md` guidance and a regression test in `scripts/u4_validation_test.py` and updated repository trust assertions (Python suite now 108 tests) ensuring reverse-proxy examples do not duplicate Dmail's security headers.
  - Make `scripts/u6_validation.py` suitable for 24–72 hour runs: it raises the disposable test stack's admin/mailbox absolute session-hour policy only as needed (capped at 168 h) so static validation sessions do not expire after the default 12 hours, while leaving idle timeouts and other security settings unchanged. Added a unit test; Python suite is now 108 tests.

### Fixed

- Remove duplicate/conflicting security headers from `deploy/nginx/dmail.conf` and `deploy/Caddyfile` after U4 real-server testing found inherited proxy headers overriding Dmail's `Referrer-Policy: no-referrer` and duplicating HSTS/nosniff/frame-options. Dmail now remains the single source of its global headers.
- Fix `deploy-stalwart-cert.sh --if-changed` after real-server reset testing found a matching local fingerprint could skip deployment when Stalwart's data store had been recreated without the certificate. The hook now verifies the matching certificate is still deployed (and default) in Stalwart before skipping, re-deploys automatically after a reset/restore, and keeps the same secret-free `0600` fingerprint state; added reset/regression tests.
- Stabilize the backup-failure webhook integration test by waiting for the success delivery row to be recorded instead of racing the webhook response, preventing intermittent CI-only failures.

### Changed

- Bump the workspace version to `0.4.0-alpha.36`.

## [0.4.0-alpha.35] - 2026-12-31

### Added

- Complete **U6 local soak and limited-team pilot simulation**:
  - Add `scripts/u6_validation.py` (stdlib-only, reusing U2/U3/U4/U5 and benchmark helpers) for a fresh local Compose stack: creates a test domain and configurable pilot mailboxes (default 3), establishes concurrent webmail sessions, seeds and verifies local mail delivery, runs paced concurrent webmail workers (default 4) plus periodic real pilot send/delivery probes, and samples container memory/CPU/PIDs via `docker stats`, named-volume disk usage, and host free space. It verifies health/admin probes, unchanged container IDs, zero restarts/OOM, healthy containers, soft load RAM budgets, first/last-quarter memory growth, and disk-free thresholds. It writes JSON + Markdown reports, supports `--duration 120s|24h`, intervals/workers/mailboxes/thresholds, `--output`, and `--json`; reports contain no credentials, cookies, or mailbox content.
  - Add `scripts/u6_validation_test.py` (8 tests) covering duration units, percentage/Docker stats parsing, recursive directory sizing with symlink exclusion, quarter-growth analysis, container stability detection, soak pass/fail check evaluation, Markdown rendering without secrets, and missing-env CLI handling. Python suite is now 105 tests; Rust suite remains 167 tests.
  - Add `docs/validation/u6-local.md` and generated `docs/validation/u6-local-soak.{md,json}`: local 120.3 s soak against Dmail `0.4.0-alpha.35` + Stalwart `1.3.2` passed **15/15** checks (3 pilot mailboxes, 4 webmail workers, 466 requests / 0 errors, 18 resource samples, 4/4 periodic pilot mail probes, 18 health/admin probes / 0 errors, stable healthy containers, RAM mean/peak 176.31/196.41 MiB total within soft load budgets, total memory growth -14.00%, host free space minimum 35.58%). Document the U6 local command in `docs/INSTALL.md` and `README.md`, with explicit notes that a real 24–72 hour VPS soak, real team pilot, and MX cutover remain real-server steps. CPU/source-build limits remain unchanged.
- Publish the `0.4.0-alpha.35` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.35-local-rootless.{md,json}`): idle **120.69 MiB** mean total (Stalwart 115.04 + Dmail 5.65), load **116.34 MiB** mean total (Stalwart 108.59 + Dmail 7.75), peak **123.82 MiB**, 120 requests / 0 errors; all budgets, load, and baseline checks passed, and the report became the new baseline. Verification passed the 105-test Python suite, 167-test Rust suite, web check/build, secret scan working-tree + history, npm audit, actionlint, and ShellCheck.

### Changed

- Bump the workspace version to `0.4.0-alpha.35`.

## [0.4.0-alpha.34] - 2026-12-31

### Added

- Complete **U5 local backup, restore, update, and certificate validation**:
  - Add `scripts/u5_validation.py` (stdlib-only, reusing U2/U4 helpers) for a fresh local stack with `--project` (destructive only to the disposable test stack): verifies default local backup settings and schedule configuration, runs three manual backup cycles with retention=2 and confirms oldest artifact pruning, checks backup audit entries, runs `dmail backup verify --json` for SQLite and Stalwart artifacts, restores SQLite into a clean `/tmp` path and verifies the admin account, launches the real host-side `dmail-updater.py` service to verify Unix socket status, Update Center detection, in-container `dmail update status --json`, and unavailable fallback after stop, tests `deploy-stalwart-cert.sh` create/default/reload with `--if-changed` 0600 state and the Certbot deploy hook renewal against live IMAPS TLS fingerprints, and performs a clean full restore from the latest backup into fresh Stalwart/Dmail data volumes with recovery-code admin login and domain/mailbox verification.
  - Add `scripts/u5_validation_test.py` (4 tests) covering Docker mount extraction, certificate DER/SHA-256 fingerprinting, updater JSON response parsing, and missing-env CLI handling. Python suite is now 97 tests; Rust suite remains 167 tests.
  - Add `docs/validation/u5-local.md` with the U5 local run (20/20 checks on Dmail `0.4.0-alpha.34` + Stalwart `1.3.2`) and notes about non-destructive/S3/encrypted/update-rollback coverage. Document the local U5 command in `docs/INSTALL.md` and `README.md`. CPU/source-build limits remain unchanged.
- Live validation: on the built `0.4.0-alpha.34` image, `scripts/u5_validation.py` passed **20/20** checks (admin setup + Stalwart readiness, backup defaults/schedule config, three manual backups + retention pruning/audit, CLI verify, clean SQLite restore, real updater socket/Update Center/CLI status + unavailable fallback, certificate deploy/if-changed/Certbot renewal hook against live IMAPS TLS, and clean full restore into fresh Stalwart/Dmail volumes with recovery-code login and marker domain/mailbox).
- Publish the `0.4.0-alpha.34` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.34-local-rootless.{md,json}`): idle **119.68 MiB** mean total (Stalwart 113.94 + Dmail 5.74), load **129.24 MiB** mean total (Stalwart 120.89 + Dmail 8.35), peak 131.50 MiB, 120 requests / 0 errors; fresh/restarted runs stayed within the documented Stalwart active-cache envelope without server runtime changes, all budgets/load checks passed, and the report became the new baseline after review. Verification passed the 97-test Python suite, 167-test Rust suite, web check/build, secret scan working-tree + history, npm audit, actionlint, and ShellCheck. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.34`.

## [0.4.0-alpha.33] - 2026-12-31

### Added

- Complete **U4 local security and resilience validation**:
  - Add global HTTP security-header middleware in `lib.rs`: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and `Content-Security-Policy: frame-ancestors 'none'` on all API, autoconfig, and static responses. Add an HTTP integration test (Rust suite now 167 tests) covering `/healthz`, `/api/v1/meta`, API 404, and `/`.
  - Enable SvelteKit strict hash CSP metadata (`default-src 'self'`, `script-src 'self'` + build hash, `style-src 'self' 'unsafe-inline'`, `img-src 'self' data:`, `connect-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, no script `unsafe-inline`/`unsafe-eval`). Move the theme bootstrap from an inline script to `/theme.js` and replace the app root inline style with a CSS class.
  - Add `scripts/u4_validation.py` (stdlib-only) against a fresh local Compose stack + `--project`: checks security headers and strict hash CSP meta on `/`, `/admin`, `/healthz`, `/api/v1/meta`; validates Dmail container hardening (read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, `/tmp` tmpfs, no Docker socket); verifies loopback bindings for Dmail/Stalwart HTTP and optional POP3S/ManageSieve, public mail port bindings, TLS 1.2+ on IMAPS/SMTPS/submission STARTTLS; verifies anonymous admin rejection (401), CSRF rejection (403), admin/mailbox brute-force lockout (5 failures → 429 `too_many_attempts`), Dmail restart session/data persistence, and Stalwart outage clear error (`502 stalwart_unavailable`) plus recovery. Generated secrets stay in memory and are never printed.
  - Add `scripts/u4_validation_test.py` (5 tests) covering CSP meta extraction/hash validation, security header checking, Docker port binding extraction, CSP directive parsing, and missing-env CLI handling. Python suite is now 93 tests.
  - Add `docs/validation/u4-local.md` with the local U4 run report and limits (no destructive disk-fill/S3 outage, external port scan/TLS certificate, or public-network checks; HSTS applies over HTTPS). Update `README.md`, `docs/INSTALL.md` Verification, `docs/architecture.md`, and `docs/threat-model.md` (T4/T10/T14). CPU/source-build limits remain unchanged.
- Live validation: on the built `0.4.0-alpha.33` image, `scripts/u4_validation.py` passed **23/23** checks (security headers/CSP on `/healthz`, `/api/v1/meta`, `/`, `/admin`; read-only rootfs/cap_drop ALL/no-new-privileges/tmpfs/no Docker socket; loopback bindings for admin and optional POP3S/ManageSieve ports; public mail port bindings; TLS 1.3 on IMAPS/SMTPS/submission STARTTLS; 401/403 auth/CSRF gates; admin and mailbox lockout; Dmail restart persistence; Stalwart outage `502 stalwart_unavailable` and recovery). Headless Chrome rendered `/` with the strict CSP without violations.
- Publish the `0.4.0-alpha.33` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.33-local-rootless.{md,json}`): idle **113.57 MiB** mean total (Stalwart 107.88 + Dmail 5.70), load **104.18 MiB** mean total (Stalwart 96.52 + Dmail 7.66), peak 105.11 MiB, 120 requests / 0 errors; budgets and baseline checks passed and baseline updated. Verification also passed the 93-test Python suite, 167-test Rust suite, web check/build, secret scan history, npm audit, actionlint, and ShellCheck. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.33`.

## [0.4.0-alpha.32] - 2026-12-31

### Added

- Finish the **CloudPanel U1 findings follow-up** in docs and regression coverage:
  - Add [`docs/cloudpanel-tutorial.md`](docs/cloudpanel-tutorial.md): a step-by-step CloudPanel installation tutorial using only angle-bracket placeholders (`<mail-host>`, `<domain>`, `<IPv4>`, `<IPv6>`, `<admin-email>`, `<site-user>`, `<strong-password>`, loopback ports). Covers PTR-aligned hostname selection, preserving/stopping Postfix queue, preflight, prebuilt-image setup with automatic port selection, vhost SSE/upload directives, certificate deployment/renewal, DNS records/DNS-only Cloudflare, negative-cache flush + Dmail restart, UFW + `DOCKER-USER` optional-port rules, first-run setup, verification, safe `clpctl site:delete`-before-cert uninstall order, and all U1 troubleshooting items.
  - Synchronize `docs/INSTALL.md`: fix the stale current-pre-release banner, link the placeholder tutorial, add `postqueue -p` queue preservation and local-`sendmail` relay warning, explicit UFW and `DOCKER-USER` (`995,4190`) example, CloudPanel site deletion order, and tutorial link in troubleshooting/uninstall.
  - Link the tutorial from `README.md` and `deploy/cloudpanel/README.md`; note that current `setup.sh`, vhost template, and docs include all U1 follow-up fixes.
  - Add `scripts/u1_findings_test.py` with 4 regression tests covering placeholder-only tutorial content, no private/non-loopback addresses, U1 finding coverage, INSTALL/runbook synchronization, and workspace version banner consistency across `Cargo.toml`, README, INSTALL, threat model, and updates docs. Python suite is now 88 tests; Rust suite remains 166 tests. CPU/source-build limits remain unchanged.
- Live validation: built the `0.4.0-alpha.32` image and ran a fresh local stack under the hardened Compose settings (`read_only`, `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges`); setup succeeded, `/healthz` reported the version, benchmark seeding worked, and 120 read-only requests completed with 0 errors. The benchmark report (`docs/benchmarks/0.4.0-alpha.32-local-rootless.{md,json}`) measured idle **116.20 MiB** (Stalwart 110.60 + Dmail 5.60), load **120.63 MiB** (Stalwart 112.22 + Dmail 8.41), peak **121.24 MiB**; all soft budgets/load checks passed and the report became the new baseline after review of documented Stalwart/Dmail active-cache variance.
- Verification also passed `python3 scripts/secret_scan.py` and `--history`, `npm audit --audit-level=high`, actionlint, ShellCheck, and the 88 Python tests. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.32`.

## [0.4.0-alpha.31] - 2026-12-31

### Added

- Complete **U3 local mail-flow validation**:
  - Add `scripts/u3_validation.py` (stdlib-only CLI, reusing U2 helpers) for a fresh loopback stack: sets up superadmin + TOTP, creates `u3.<primary-domain>`, validates SPF/DMARC/DKIM zone records, creates Alice/Bob mailboxes, creates a labeled/expiring app password, sends authenticated SMTP submission (STARTTLS) from Bob to Alice and verifies delivery in Alice's webmail (From/To/body), sends via the webmail API from Alice to Bob and verifies the Sent copy and IMAP fetch (`BODY.PEEK[]`) including `DKIM-Signature`, rejects an unauthenticated external relay attempt on port 25 (`RCPT TO 550 5.7.1`), revokes the app password, and checks mail audit entries. Supports `--json`, host/port/domain overrides, and loopback safety (`--allow-non-loopback` required otherwise); generated secrets are never printed.
  - Add `docs/validation/u3-local.md` recording the local run (16/16 checks on Dmail `0.4.0-alpha.31` + Stalwart `1.3.2`) and limiting notes: PTR/public propagation and external-provider SPF/DKIM/DMARC deliverability remain real-server checks.
  - Add 4 Python tests in `scripts/u3_validation_test.py` covering plain/multipart RFC 822 parsing, DKIM-header detection, encoded subjects, address matching, empty-message safety, and missing-env CLI handling. Python suite is now 74 tests; Rust suite remains 166 tests.
  - Document the repeatable U3 local command in `docs/INSTALL.md` Verification and link it from `README.md`. CPU/source-build limits remain unchanged.
- Live validation: on the built `0.4.0-alpha.31` image, `scripts/u3_validation.py` passed **16/16** checks (SPF/DMARC/DKIM zone records, two mailboxes, app-password client auth, SMTP submission → webmail, webmail → IMAP with DKIM-Signature, open-relay rejection `550 5.7.1`, app-password revocation, and audit entries).
- Publish the `0.4.0-alpha.31` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.31-local-rootless.{md,json}`): idle **103.47 MiB** mean total (Stalwart 97.76 + Dmail 5.71), load **101.44 MiB** mean total (Stalwart 93.54 + Dmail 7.91), peak 102.84 MiB, 120 requests / 0 errors; two runs on an initial stack landed above the 10% delta from alpha.30's low baseline due to documented Stalwart active-cache variance without server runtime changes, then a fresh stack settled within range, passed, and became the new baseline. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.31`.

## [0.4.0-alpha.30] - 2026-12-31

### Added

- Complete **U2 local validation** for admin setup and mailbox provisioning:
  - Add `scripts/u2_validation.py` (stdlib-only CLI) for a fresh loopback Compose stack: loads the Dmail env file, verifies `/healthz` and fresh setup state, creates a superadmin through the one-time setup token, logs in and enrolls TOTP using an in-script SHA-1 TOTP implementation (10 recovery codes), creates the `u2.<primary-domain>` test domain, rotates DKIM keys, validates the generated DNS zone (MX, SPF, DMARC, DKIM selectors, autoconfig/autodiscover CNAMEs, secure SRV records), creates a test mailbox + alias, verifies webmail login/session/account/folders/logout, authenticates to Stalwart IMAP and SMTP submission with STARTTLS (checking the SMTP banner hostname), and confirms the admin/domain/mailbox audit trail. Generated passwords, TOTP secrets, cookies, and recovery codes stay in memory and are never printed; non-loopback targets require explicit `--allow-non-loopback`. Supports `--json`, port/host/domain overrides.
  - Add `docs/validation/u2-local.md` with the recorded local U2 run (26/26 checks on Dmail `0.4.0-alpha.30` + Stalwart `1.3.2`) and findings, including that Stalwart's zone provides implicit-TLS/JMAP SRV records while STARTTLS/autodiscover SRV names remain a public-DNS operator addition.
  - Add 4 Python tests in `scripts/u2_validation_test.py` covering env parsing, RFC 6238 TOTP vectors/base32 decoding, complete/incomplete DNS zone validation, and missing-env CLI handling. Python suite is now 70 tests; Rust suite remains 166 tests.
  - Document the repeatable local validation command in `docs/INSTALL.md` Verification and link it from `README.md`. CPU/source-build limits remain unchanged.
- Live validation: on the built `0.4.0-alpha.30` image, `scripts/u2_validation.py` passed **26/26** checks against a fresh local stack (superadmin + TOTP, domain `u2.example.test`, DKIM rotation, DNS zone records, mailbox, alias, webmail login/session/logout, IMAP/SMTP STARTTLS login with expected banner, and audit entries).
- Publish the `0.4.0-alpha.30` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.30-local-rootless.{md,json}`): idle **106.95 MiB** mean total (Stalwart 101.25 + Dmail 5.70), load **105.47 MiB** mean total (Stalwart 97.50 + Dmail 7.97), peak 109.41 MiB, 120 requests / 0 errors; an initial run landed above the documented Stalwart active-cache variance range without server runtime changes, and a clean restart settled within range; budgets and checks passed and baseline updated. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.30`.

## [0.4.0-alpha.29] - 2026-12-31

### Added

- Polish the **admin dashboard UX** and add **English / Bahasa Indonesia i18n**:
  - Add `apps/web/src/lib/i18n.svelte.ts` with reactive `t(key, vars)` interpolation, persisted locale selection (`localStorage` `dmail.locale`), browser-language detection, `document.documentElement.lang` updates, and `Intl.DateTimeFormat` locale-aware dates; add complete `en.json`/`id.json` catalogs covering admin navigation, forms, tables, badges, dialogs, statuses, audit action labels, notification events, validation/success feedback, empty/error/loading states, and accessibility labels.
  - Add a language selector in the sticky admin header (English / Bahasa Indonesia) and localize validation/success messages, audit action/actor labels, Doctor/queue/update statuses, and date formatting while keeping server/API messages intact.
  - Rework the `/admin` shell with a skip link, sticky header, horizontally scrollable section navigator with `IntersectionObserver` active-section state, consistent section IDs/scroll offsets, and role/configuration-aware links; replace the stale "Coming next" card with actionable quick links.
  - Standardize cards, buttons, focus rings, status badges, alert/empty-state styling, loading/refresh spinners with `aria-busy`/live status, and keyboard-scrollable tables with captions, region labels, and sticky-visible table headers.
  - Update `README.md`, `docs/INSTALL.md`, `docs/architecture.md`, `docs/threat-model.md`, and version references; add 4 Python tests in `scripts/i18n_test.py` covering catalog parity, placeholder validation, admin-page catalog key coverage, locale controls, accessibility hooks, and helper behavior (Python suite is now 66 tests; Rust suite remains 166 tests). CPU/source-build limits remain unchanged.
- Publish the `0.4.0-alpha.29` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.29-local-rootless.{md,json}`): idle **97.70 MiB** mean total (Stalwart 92.21 + Dmail 5.50), load **104.22 MiB** mean total (Stalwart 95.97 + Dmail 8.25), peak 105.13 MiB, 120 requests / 0 errors; an initial run landed above the documented Stalwart/Dmail active-cache variance range without server runtime changes, and a clean restart settled within range; budgets and checks passed and baseline updated.
- Live validation: on the built `0.4.0-alpha.29` image, `/healthz` reported the new version, `/admin` served the new SPA bundle, and the served admin route chunk contained the English/Indonesian language selector, catalog copy (`Bahasa Indonesia`, `Selamat datang`), sticky section navigation (`Admin navigation`), skip link, quick actions, and `IntersectionObserver` active-section logic. Web check/build, Rust 166 tests, Python 66 tests, secret scan, NOTICE, and CJK scan passed. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.29`.

## [0.4.0-alpha.28] - 2026-12-31

### Added

- Add **personal sender allow/deny lists** (USR-06):
  - Migration `20261231000005_sender_lists.sql` adds `mailbox_sender_lists(id, account_id, list, entry, created_at)` with uniqueness per mailbox/list/entry and account/list index.
  - New authenticated endpoints: `GET /api/v1/mail/sender-lists`, `POST /api/v1/mail/sender-lists` (`{list:"allow"|"deny", entry}`), `DELETE /api/v1/mail/sender-lists/{id}`. Entries are trimmed/lowercased and validated as an exact email address or domain (max 100 per list, duplicate `409 sender_list_entry_exists`, limit `409 sender_list_limit_reached`); all mutations require CSRF and audit `mail.sender_list_added`/`mail.sender_list_removed`.
  - Sieve compiler extends the managed `dmail-filters` script: deny entries run first as `address :is`/`address :domain :is` tests that `addflag "$junk"`, `fileinto` the mailbox's Junk role folder, and `stop`; allow entries run next marking `$notjunk`, `keep`, and `stop`. Filter/vacation updates preserve sender lists, and list changes resync the script immediately.
  - `/account` adds a **Sender allow / deny lists** card with allow and deny columns, entry form, remove buttons, validation/error/success states, and mobile-friendly layout.
- Add unit test for allow/deny Sieve generation/order/validation and extend the mailbox labels/filters integration test for list CRUD, CSRF/validation/duplicate handling, script contents, deletion, and audit actions. Rust suite is now 166 tests (101 unit, 52 auth, 8 HTTP/SPA, 5 setup); Python suite remains 62 tests.
- Publish the `0.4.0-alpha.28` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.28-local-rootless.{md,json}`): idle **114.29 MiB** mean total (Stalwart 108.70 + Dmail 5.59), load **116.01 MiB** mean total (Stalwart 108.42 + Dmail 7.58), peak 119.37 MiB, 120 requests / 0 errors; all budgets and checks passed and baseline updated.
- Live validation: on the built image, sender-list CRUD created `spam.example` (deny) and `boss@example.com` (allow), returned normalized entries, persisted them through real Stalwart Sieve sync, and deleted the deny entry (allow remained). CPU/source-build limits remain unchanged.
- Update README, `docs/INSTALL.md`, architecture, threat model version, and CHANGELOG. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.28`.

## [0.4.0-alpha.27] - 2026-12-31

### Added

- Add **webmail compose recent-recipient autocomplete** (MAIL-08):
  - Migration `20261231000004_recipient_history.sql` adds `mailbox_recipient_history(account_id, email, name, last_used_at, use_count)` with a recent-use index. History is updated only after a successful webmail send, skips the mailbox's own address, deduplicates per message, keeps latest non-empty display name, and increments `use_count`.
  - New authenticated endpoint `GET /api/v1/mail/recipients?q=&limit=` returns up to 20 (default 10) suggestions scoped to the signed-in Stalwart account, ordered by recent use/count; search is case-insensitive over email/display name, trims to 100 characters, and escapes SQL LIKE wildcards so `%`/`_` are literal. Includes `name`, `last_used_at`, and `use_count`.
  - Webmail compose To/Cc/Bcc inputs show a debounced suggestion dropdown (180 ms, request de-dup) with display name/email/use count; selecting inserts a properly formatted recipient into the current comma-separated field. Suggestions are per mailbox and never shared across accounts.
  - Extend the existing webmail integration test with history recording, ordering/name/use-count assertions, case-insensitive filtering, literal `%` wildcard handling, 100-character query validation, and cross-account isolation. Rust suite remains 165 tests (100 unit, 52 auth, 8 HTTP/SPA, 5 setup); Python suite remains 62 tests.
- Publish the `0.4.0-alpha.27` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.27-local-rootless.{md,json}`): idle **125.37 MiB** mean total (Stalwart 119.64 + Dmail 5.73), load **119.64 MiB** mean total (Stalwart 111.22 + Dmail 8.42), peak 121.75 MiB, 120 requests / 0 errors; all budgets and checks passed and baseline updated.
- Live validation: on the built image, a real webmail send to `Friend Person <friend@example.test>, other@example.test` recorded both recipients with shared send timestamp, ordered suggestions email-stably with display name/use_count, case-insensitive filter worked, and `%` was treated literally (plus nonexistent path rejected in prior tests). Web build and svelte-check passed.
- Update README, `docs/INSTALL.md`, architecture, threat model version, and CHANGELOG. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.27`.

## [0.4.0-alpha.26] - 2026-12-31

### Added

- Add **read-only stable-release dry run verifier** `scripts/verify_release.py` (UPD hardening):
  - `--tag vX.Y.Z` fetches the official GitHub release and signed manifest assets, validates SHA-256 and Ed25519 signature with the pinned production key (building/manifest helpers shared with `dmail-updater`), validates manifest shape/version/tag, and by default enforces non-draft/non-prerelease, `auto_update_safe`, `migration_reversible`, supported Stalwart version, and `min_updater_version` against the updater version.
  - Checks GHCR tag resolution: requests a pull token, fetches the OCI image index with the manifest digest, requires `Docker-Content-Digest == manifest.image_digest`, and requires both `linux/amd64` and `linux/arm64` platforms. It never pulls images or touches `.env`/containers. `--allow-prerelease` supports manual-only prerelease artifact checks; `--json` prints structured output.
- Harden release manifest validation in both Rust (`updates.rs`) and `scripts/dmail-updater.py`: manifest `image` must equal `ghcr.io/danar112/dmail-mail-server` and `stalwart.image` must equal `stalwartlabs/stalwart:v1.3.2`, rejecting manifests that point at different repositories even before digest checks.
- Add 3 Python tests in `verify_release_test.py` covering successful stable dry run, prerelease gating/`--allow-prerelease`, tampered checksum, stale updater version, registry digest mismatch, and missing arm64 platform; extend updater manifest validation tests with non-official image cases. Python suite is now 62 tests; Rust suite remains 165 tests (100 unit, 52 auth, 8 HTTP/SPA, 5 setup).
- Publish the `0.4.0-alpha.26` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.26-local-rootless.{md,json}`): idle **118.99 MiB** mean total (Stalwart 110.87 + Dmail 8.13), load **123.30 MiB** mean total (Stalwart 114.17 + Dmail 9.12), peak 124.13 MiB, 120 requests / 0 errors; all budgets and checks passed after review of documented active-cache variance; baseline updated.
- Live validation: `./scripts/verify_release.py --tag v0.4.0-alpha.25 --allow-prerelease --json` verified the published signed manifest, checksum, GHCR digest, and amd64/arm64 platforms; default stable mode correctly rejected the pre-release.
- Document the dry-run commands and guarantees in `docs/updates.md`, README, and threat model T8. CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.26`.

## [0.4.0-alpha.25] - 2026-12-31

### Added

- Add **`dmail backup verify`** restore-drill command:
  - `verify_backup_path` auto-detects a Dmail SQLite snapshot file or a Stalwart backup directory. SQLite snapshots run `PRAGMA integrity_check` and verify the Dmail `instance_state` schema via the shared validator used by restore; Stalwart directories validate `manifest.json` JSON/shape, reject unsafe or missing manifest-listed files, and report referenced file count/bytes.
  - Encrypted `DMENC1` snapshots and `.enc` Stalwart directories are decrypted/authenticated into temporary files/directories (requiring `--key-file PATH` or `DMAIL_BACKUP_ENCRYPTION_KEY`), validated, and cleaned up; wrong/missing keys, mixed encrypted/plain trees, malformed manifests, and invalid databases fail with non-zero exit. Source artifacts are never modified.
  - CLI adds `dmail backup verify --from PATH [--key-file PATH] [--json]` with human-readable or JSON output; existing `restore-sqlite` / `decrypt-stalwart` / `snapshot-sqlite` behavior is unchanged.
- Add unit test covering plain/encrypted SQLite verification, wrong/missing keys, invalid SQLite, plain/encrypted Stalwart trees, missing/unsafe manifests, and missing manifest files. Rust suite is now 165 tests (100 unit, 52 auth integration, 8 HTTP/SPA, 5 setup); Python suite remains 59 tests.
- Publish the `0.4.0-alpha.25` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.25-local-rootless.{md,json}`): idle **98.27 MiB** mean total (Stalwart 90.05 + Dmail 8.22), load **99.65 MiB** mean total (Stalwart 90.71 + Dmail 8.94), peak 100.68 MiB, 120 requests / 0 errors; all budgets and checks passed after reviewing documented Docker active-cache variance; baseline updated.
- Live validation: `dmail backup verify` inside the built container verified a real Stalwart backup (`manifest.json`, 21 referenced files), a Dmail SQLite snapshot (`instance_state` schema/integrity), and rejected a nonexistent path. CPU/source-build limits remain unchanged.
- Document backup verification drills, clean-host drill guidance, and backup encryption key rotation (`docs/INSTALL.md`, README, architecture, threat model T9). CPU/source-build limits remain unchanged.

### Changed

- Bump the workspace version to `0.4.0-alpha.25`.

## [0.4.0-alpha.24] - 2026-12-31

### Added

- Expand **Dmail Doctor** with operational diagnostics (ADM-15):
  - `backup.health`: reports scheduled backup toggle/target/interval, latest failed run with sanitized error (Error when scheduled backups are enabled, Warning when disabled), last successful backup age against the schedule (+1 hour grace), missing successful backups, and currently running runs, with actionable remediation.
  - `dmail.database.integrity`: runs SQLite `PRAGMA quick_check` and reports corruption issues or query failures without touching data.
  - `stalwart.queue`: reports queued outbound message count using the configured notification queue warning threshold (default 100), WARN at/above threshold, OK below, and readable errors when the API fails.
  - `dmail.updates`: reports the last update check time/status, available release, and WARN on failed/rate-limited or unexpected states without making network calls.
  - All checks are non-destructive, respect optional database/Stalwart context (skip cleanly in CLI contexts without them), and never include secrets. The existing web Doctor table displays the new checks automatically.
- Add 2 unit tests in `doctor` covering backup freshness/failure/disabled/grace behaviors, SQLite integrity, and update status outcomes, plus integration assertions for the new checks in the Doctor report. Rust suite is now 164 tests (99 unit, 52 auth integration, 8 HTTP/SPA, 5 setup); Python suite remains 59 tests.
- Publish the `0.4.0-alpha.24` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.24-local-rootless.{md,json}`): idle **94.69 MiB** mean total (Stalwart 89.34 + Dmail 5.34), load **99.33 MiB** mean total (Stalwart 91.42 + Dmail 7.91), peak 101.44 MiB, 120 requests / 0 errors; all budgets and checks passed and baseline updated.
- Live validation: `docker compose exec dmail dmail doctor --json` on the built image returned the new `backup.health` (Ok after first backup), `dmail.database.integrity` (Ok), `stalwart.queue` (Ok, empty), and `dmail.updates` (Ok/up_to_date) checks with no secrets. CPU/source-build limits remain unchanged.
- Update README, `docs/INSTALL.md` verification guidance, architecture, threat model version, and CHANGELOG.

### Changed

- Bump the workspace version to `0.4.0-alpha.24`.

## [0.4.0-alpha.23] - 2026-12-31

### Added

- Harden CloudPanel installation rules based on real-server U1 findings (without changing CPU/source-build limits):
  - Add `scripts/select_ports.py` + tests to check loopback port availability and select free ports. Fresh `scripts/setup.sh` runs auto-select a free `18080+` Dmail port and/or `18081+` Stalwart HTTP port when defaults `8080`/`8081` are occupied (common with CloudPanel Nginx), persist them to `.env`, and print the chosen ports; explicit shell overrides that are busy fail with a clear message, and running stacks skip re-selection on re-runs.
  - Sync Stalwart `SystemSettings.defaultHostname` to `DMAIL_MAIL_HOSTNAME` in setup and restart Stalwart when the hostname changes so generated DNS zone records use the new name immediately.
  - Bind optional POP3S (995) and ManageSieve (4190) host ports to `127.0.0.1` by default via `STALWART_POP3S_BIND`/`STALWART_SIEVE_BIND` (both default `127.0.0.1`); expose them with `0.0.0.0` only with explicit firewall rules. Compose, `.env.example`, setup persistence/validation, and preflight report loopback port conflicts.
  - Add `deploy/cloudpanel/README.md` and `deploy/cloudpanel/nginx.conf` documenting and templating the validated CloudPanel flow: `clpctl` reverse proxy/TLS, required SSE/upload vhost directives, Stalwart certificate deploy/renewal, DNS/PTR + `resolvectl flush-caches`/Dmail restart, UFW direct 80/443 rules, `DOCKER-USER` protection for optional ports, Postfix queue/service stop, first-run verification, and `clpctl site:delete`-before-cert removal uninstall order.
  - Update `docs/INSTALL.md` CloudPanel status/runbook/troubleshooting, `deploy/README.md`, `README.md`, `docs/architecture.md`, and `docs/threat-model.md` (T10). Source-build CPU limits (Cargo jobs by core count/RAM, Node heap limit) are intentionally unchanged and now guarded by `scripts/install_rules_test.py`.
- Add `scripts/select_ports_test.py` (4 tests) and `scripts/install_rules_test.py` (3 tests covering CPU-limit unchanged rules, loopback/optional-port/hostname-sync setup behavior, and CloudPanel guide/template requirements). Python test suite is now 59 tests; Rust suite remains 162 tests.
- Fix Dockerfile source-build handling of an unset `CARGO_BUILD_JOBS` so the default source build uses Cargo's default parallelism without an empty `--jobs` argument; CPU job limits from `scripts/setup.sh` and Node heap defaults are unchanged.
- Publish the `0.4.0-alpha.23` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.23-local-rootless.{md,json}`): idle **114.23 MiB** mean total (Stalwart 108.96 + Dmail 5.27), load **115.15 MiB** mean total (Stalwart 106.84 + Dmail 8.32), peak 117.80 MiB, 120 requests / 0 errors; all budgets and checks passed and baseline updated.
- Live validation: local fresh setup with 8080/8081 occupied selects 18080/18081 and persists them; optional ports bind loopback; hostname sync updates Stalwart `defaultHostname` and restarts; CloudPanel server inspected read-only to confirm current hostname/ports/TLS/vhost findings. (U2–U6 real-server validation still pending.)

### Changed

- Bump the workspace version to `0.4.0-alpha.23`.

## [0.4.0-alpha.22] - 2026-12-31

### Added

- Add **structured operational logs, request correlation, and log rotation** (NFR-11):
  - New `crates/dmail-server/src/logging.rs` adds `DMAIL_LOG_FORMAT=json|text` parsing (JSON default) and installs newline-delimited JSON logs via `tracing-subscriber`'s `json` feature (new `tracing-serde` dependency added to `Cargo.lock`/`NOTICE`) with flattened event fields, or the existing text format when `text` is selected. Invalid format values fail startup clearly.
  - Add request correlation middleware replacing the default `TraceLayer`: validates client `X-Request-Id` (1–64 ASCII letters/digits/`.`/`_`/`-`), generates a secure ID when missing/invalid, stores it in request extensions, creates an `http_request` tracing span, echoes `X-Request-Id` on every response, and records structured completion events with `request_id`, `method`, path-only (no query string), `status`, and `latency_ms`. Completion logs never include request bodies, headers, cookies, or email content; reads/health checks log at DEBUG, mutating API calls and slow requests (≥1 s) at INFO, 4xx at WARN, and 5xx at ERROR.
  - Compose configures Docker `json-file` log rotation for both `stalwart` and `dmail` (`DMAIL_LOG_MAX_SIZE=10m`, `DMAIL_LOG_MAX_FILES=5` defaults), passes `DMAIL_LOG_FORMAT` to Dmail, and `.env.example`/`scripts/setup.sh` persist and validate `DMAIL_LOG_FORMAT`, `DMAIL_LOG_MAX_SIZE`, and `DMAIL_LOG_MAX_FILES` for new and existing env files.
  - Diagnostics capture continues to record redacted structured events (including request IDs on completion events) without changing bundle schema.
- Add 5 unit tests in `logging` (format parsing, request-ID validation/generation, JSON event field structure, layer compilation) and an HTTP integration test covering generated IDs, valid header echo, invalid/oversized replacement, and API 404 responses. Rust suite is now 162 tests (97 unit, 52 auth integration, 8 HTTP/SPA, 5 setup); Python suite remains 52 tests.
- Publish the `0.4.0-alpha.22` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.22-local-rootless.md` + `.json`): idle **124.75 MiB** mean total (Stalwart 119.52 + Dmail 5.23), load **128.52 MiB** mean total (Stalwart 120.66 + Dmail 7.86), peak 131.22 MiB, 111 requests / 0 errors; all budgets and checks passed and baseline updated.
- Live validation on real Stalwart v1.3.2: verified JSON logs from the built container, generated/echoed/invalid `X-Request-Id` behavior, 404 request log with path only and no leaked query string, and Docker log rotation config (`10m`/`5`) for both containers.
- Update `README.md`, `docs/INSTALL.md` (structured logs/request IDs section), `docs/architecture.md`, `docs/threat-model.md` (T17), landing page, `.env.example`, Compose, setup script, NOTICE, and CHANGELOG.

### Changed

- Bump the workspace version to `0.4.0-alpha.22`.
- Remove the unused `trace` feature from the `tower-http` dependency now that request logging uses Dmail's own correlation middleware.

## [0.4.0-alpha.21] - 2026-12-31

### Added

- Add automated **Stalwart TLS certificate deployment hook** (OPS-03):
  - `scripts/deploy-stalwart-cert.sh` wrapper and `scripts/deploy_stalwart_cert.py` helper validate the supplied certificate/key pair locally with OpenSSL: PEM blocks only, exactly one unencrypted private key, public-key match, expiry, hostname coverage via SAN/CN including one-label wildcards, and the 256 KiB management API limit. Errors never include key material or tokens.
  - Deploy finds an existing Stalwart `x:Certificate` object covering `DMAIL_MAIL_HOSTNAME` (or creates one), updates only `certificate`/`privateKey`, sets `SystemSettings.defaultCertificateId` (disable with `--no-set-default`), and triggers the `ReloadTlsCertificates` action over the loopback management API so SMTP/IMAP pick up renewals without restarting containers. Existing wildcard certificates are updated rather than duplicated.
  - Credentials come from `DMAIL_STALWART_TOKEN` in the env file with automatic fallback to `secrets/stalwart-admin.json` when the token is missing or rejected; `--env-file`, `--hostname`, `--stalwart-url`, `--admin-credentials`, and `--json` are supported. `--if-changed --state-file PATH` stores only a SHA-256 certificate fingerprint (mode `0600`) so periodic timers skip unchanged certificates without API calls.
  - Add `deploy/certbot-deploy-hook.sh` (Certbot `RENEWED_LINEAGE`/`RENEWED_DOMAINS` deploy hook) and `deploy/dmail-cert-deploy.service`/`.timer` examples for generic ACME or CloudPanel renewal paths, plus verification instructions in `deploy/README.md`.
  - Update `docs/INSTALL.md` CloudPanel step 7 and generic Docker path with concrete deploy commands, renewal hooks, and OpenSSL/Doctor verification; update README, architecture, threat model (T18), and deployment docs. CloudPanel real-server validation remains pending.
- Publish the `0.4.0-alpha.21` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.21-local-rootless.md` + `.json`): idle **123.61 MiB** mean total (Stalwart 115.67 + Dmail 7.93), load **121.82 MiB** mean total (Stalwart 112.10 + Dmail 9.72), peak 127.65 MiB, 120 requests / 0 errors; all budgets and checks passed. Baseline review noted that alpha.21 changed no server runtime code and that alpha.20's 99.87 MiB Stalwart / 5.25 MiB Dmail were at the low end of documented Docker active-cache variance (observed alpha.21 range ~100–117 MiB Stalwart, ~5–9 MiB idle Dmail); final report accepted as baseline and variance documented.
- Add 7 Python tests in `deploy_stalwart_cert_test.py` covering create/update/default/reload behavior, wildcard matching, `--if-changed` state permissions and network skip, hostname/key-match/encrypted-key/input validation, admin-credential fallback, reload failure handling, env parsing, and shell wrapper. Python suite is now 52 tests; Rust suite remains 156 tests.

### Changed

- Bump the workspace version to `0.4.0-alpha.21`.

## [0.4.0-alpha.20] - 2026-12-31

### Added

- Add optional **client-side backup encryption** (`DMENC1`):
  - New `backup_crypto.rs` implements authenticated ChaCha20-Poly1305 encryption with a 24-byte header (magic, original size, chunk size, random 4-byte nonce prefix) and independently authenticated 1 MiB chunks (per-chunk nonce + AAD binding header and chunk index); 64-hex keys are parsed/validated, files get mode `0600`, tampering/truncation/trailing data/wrong keys are rejected, and directory helpers encrypt files in place (`.enc`) and decrypt into a clean output tree with path-traversal/symlink guards.
  - Migration `20261231000003_backup_encryption.sql` adds `encryption_enabled` and `encryption_key_encrypted` to `backup_settings`.
  - `GET`/`PUT /api/v1/admin/backups` returns `encryption_enabled`/`encryption_key_set`; PUT validates that enabling requires a stored/provided 64-hex key, stores the key encrypted under `DMAIL_MASTER_KEY`, never returns/logs it, and records only key-set booleans in `backup.settings_updated` audit metadata.
  - Local runs encrypt the Dmail SQLite snapshot (`.db.enc`) and each Stalwart backup file (`.enc`) before completion; S3 encrypted runs stage Stalwart output on the shared volume, encrypt, upload all files under `<prefix>stalwart/<name>/`, and remove the staging directory (with S3/local cleanup on failure). Unencrypted runs remain unchanged.
  - `/admin` → **Backup & restore** adds the **Client-side backup encryption** fieldset with enable checkbox, 64-hex key input (leave blank to keep stored key), and browser-side **Generate key** button with clear warnings to store the key outside the server.
  - CLI: `dmail backup restore-sqlite ... [--key-file PATH]` transparently decrypts `DMENC1` snapshots (or `DMAIL_BACKUP_ENCRYPTION_KEY`), new `dmail backup decrypt-stalwart --from DIR --output DIR [--key-file PATH]` decrypts Stalwart backup directories, and `DMAIL_BACKUP_ENCRYPTION_KEY` is documented. Help text/usage updated.
- Publish the `0.4.0-alpha.20` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.20-local-rootless.md` + `.json`): idle **105.13 MiB** mean total (Stalwart 99.87 + Dmail 5.25), load **111.47 MiB** mean total (Stalwart 102.99 + Dmail 8.49), peak 114.34 MiB, 112 requests / 0 errors; all budgets and baseline checks passed and baseline updated. Live validation also confirmed real Stalwart encrypted local backup artifacts, encrypted SQLite restore/decrypt via CLI, and rejection of a wrong key.
- Add 4 unit tests in `backup_crypto` (key parsing, multi-chunk/empty round-trip, tamper/truncation/trailing-data/magic rejection, directory tree round-trip) and 2 integration tests covering settings validation/key secrecy, local encrypted artifacts + decrypt/restore (wrong/missing key rejection), and encrypted S3 staging/upload without plaintext objects. Rust suite is now 156 tests (92 unit, 52 auth integration, 7 HTTP/SPA, 5 setup); Python suite remains 45 tests.
- Update `README.md`, `docs/INSTALL.md` (encryption setup, encrypted restore/decrypt runbooks, key-loss warnings), `docs/architecture.md`, `docs/threat-model.md` (T9), landing page, and `CHANGELOG.md`.

### Changed

- Bump the workspace version to `0.4.0-alpha.20`.

## [0.4.0-alpha.19] - 2026-12-31

### Added

- Add **Add label** action to per-mailbox Sieve filters (USR-05):
  - Migration `20261231000002_mail_filter_labels.sql` rebuilds `mailbox_filters` with `action` allowed to be `label` and adds `target_label_id` plus an `(account_id, target_label_id)` index while preserving existing rows.
  - Create/update filter APIs accept `target_label_id` for `action=label`, validate that the label exists and belongs to the mailbox (`400` for missing/unknown labels), clear target labels for non-label actions, and return `target_label_id` in filter items. Label keywords are loaded through a mailbox-scoped join and never serialized in API responses.
  - Sieve compiler emits `addflag "<dmail-label-keyword>";` for label filters (plus `stop;` only when a valid action applies), so incoming mail receives the same Stalwart keyword used by webmail label filtering.
  - Deleting a label referenced by any mailbox filter returns `409 label_in_use` and asks the user to update/delete those filters first, preventing stale filter references.
  - `/account` filter form adds an **Add label** action with label selector (created labels only; prompts to create one below if none), validation, human-readable filter summary, and submit enablement rules; `mail.ts` types accept `label`/`target_label_id`.
- Extend filter unit tests for label action validation and Sieve output with escaped keyword, and integration coverage for missing/unknown label target rejection, creating a label filter, Sieve keyword output, label-in-use deletion protection, filter deletion, and subsequent label deletion. Rust suite remains 150 tests (88 unit, 50 auth integration, 7 HTTP/SPA, 5 setup); Python suite remains 45 tests.
- Publish the `0.4.0-alpha.19` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.19-local-rootless.md` + `.json`): idle **130.35 MiB** mean total (Stalwart 122.11 + Dmail 8.24), load **127.18 MiB** mean total (Stalwart 117.74 + Dmail 9.44), peak 130.72 MiB, 110 requests / 0 errors; all budgets and baseline checks passed and baseline updated. Note Stalwart active-cache variance required a post-restart settling window before measurement.
- Update `README.md`, `docs/INSTALL.md`, and landing page for label filter actions and label deletion constraints.

### Changed

- Bump the workspace version to `0.4.0-alpha.19`.

## [0.4.0-alpha.18] - 2026-12-31

### Added

- Complete the per-domain ADM-04 DNS checklist in `POST /api/v1/admin/domains/{id}/dns-check`:
  - Added DNS record parsing/query support for CNAME and SRV records in Doctor's UDP DNS client (`TYPE_CNAME`, `TYPE_SRV`, `DnsRecord::Srv` with priority/weight/port/target, and CNAME matching/return).
  - New checklist checks after MX/SPF/DMARC/DKIM: mail-host A/AAAA; IPv4 and IPv6 PTR (reusing extracted host-address/PTR helpers without changing Doctor's global report behavior); `autoconfig.<domain>` and `autodiscover.<domain>` CNAMEs pointing to the expected mail host; and SRV records for `_imap._tcp` (143), `_imaps._tcp` (993), `_submission._tcp` (587), `_submissions._tcp` (465), `_smtps._tcp` (465), and `_autodiscover._tcp` (443). Missing/mismatched records produce warnings with remediation hints; absent IPv6 yields skipped PTR, and the response summary includes skipped counts.
  - `domain.dns_checked` audit metadata now includes `skipped` as well as status/ok/warning/error counts.
  - Fake DNS server in tests now answers CNAME/SRV records; integration assertions cover 14 ok checks + 1 skipped IPv6 PTR check, plus audit metadata. Add unit test parsing CNAME/SRV wire records and checking type matching. Rust suite is now 150 tests (88 unit, 50 auth integration, 7 HTTP/SPA, 5 setup); Python suite remains 45 tests.
- Publish the `0.4.0-alpha.18` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.18-local-rootless.md` + `.json`): idle **156.37 MiB** mean total (Stalwart 129.55 + Dmail 26.82), load **152.72 MiB** mean total (Stalwart 123.23 + Dmail 29.50), peak 158.77 MiB, 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated.
- Update `README.md`, `docs/INSTALL.md`, `docs/architecture.md`, and landing page for the full DNS checklist.

### Changed

- Bump the workspace version to `0.4.0-alpha.18`.

## [0.4.0-alpha.17] - 2026-12-31

### Added

- Add filtered audit log export (`GET /api/v1/admin/audit-logs/export`):
  - Supports `format=csv|json` (default CSV), reusing the same `search`, `result`, and `actor_type` filters as the audit log listing; bounded to 10,000 matching events (`413 audit_export_too_large` above that).
  - Returns attachment responses with `Content-Disposition: attachment; filename="dmail-audit-<epoch>.<format>"`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `text/csv` or `application/json` content types; JSON includes `generated_at`, `total`, `count`, and `items`.
  - CSV headers cover id/timestamp/actor/action/target/result/metadata; cells quote commas/quotes/newlines and prefix formula-leading characters (`=`, `+`, `-`, `@`, tab, CR) with `'` to mitigate spreadsheet injection. Each export writes `audit.exported` with format/count/filtered metadata.
- Add configurable audit retention:
  - Migration `20261231000001_audit_retention.sql` creates singleton `audit_settings` with default 90 days (validated 1–3650).
  - Superadmin-only `GET`/`PUT /api/v1/admin/audit-settings` (PUT CSRF-protected) validates retention, immediately prunes expired audit rows in the same transaction, records `audit.retention_updated` with `deleted_events`, and returns updated settings.
  - Add hourly background cleanup scheduler (also runs at startup) `spawn_audit_retention_scheduler` / `run_audit_retention_tick`, wired into `main.rs` and exported from the library; expired rows older than `strftime('-N days')` are deleted.
  - `/admin` Security audit log adds Export CSV / Export JSON links using current filters, superadmin retention form with current/updated timestamp and success/error feedback, and labels for `audit.exported`/`audit.retention_updated`.
- Add unit tests for CSV cell escaping/formula guards and integration tests covering CSV/JSON exports, filter application, headers/filename, formula guard, audit events, invalid format, 10,001-row limit, retention defaults/validation/CSRF/permissions, immediate pruning, hourly tick cleanup, and superadmin-only settings. Rust suite is now 149 tests (87 unit, 50 auth integration, 7 HTTP/SPA, 5 setup); Python suite remains 45 tests.
- Publish the `0.4.0-alpha.17` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.17-local-rootless.md` + `.json`): idle **152.34 MiB** mean total (Stalwart 125.59 + Dmail 26.76), load **150.38 MiB** mean total (Stalwart 121.15 + Dmail 29.23), peak 154.88 MiB, 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated.
- Update `README.md`, `docs/INSTALL.md`, `docs/architecture.md`, `docs/threat-model.md` (T13), and landing page for audit export/retention.

### Changed

- Bump the workspace version to `0.4.0-alpha.17`.
- Split the release workflow's multi-architecture image build across native runners (`ubuntu-latest` for `linux/amd64`, `ubuntu-24.04-arm` for `linux/arm64`) running in parallel, then merge both platform digests into one multi-architecture index before signing the release manifest. Removes QEMU emulation from release builds; signing key and release-asset upload remain isolated in the publish job.

## [0.4.0-alpha.16] - 2026-12-31

### Added

- Add DKIM key rotation for domains:
  - New admin endpoint `POST /api/v1/admin/domains/{id}/dkim/rotate` (verified admin + CSRF) loads the domain and its DKIM signatures from Stalwart, generates fresh Ed25519 and/or RSA-2048 PKCS#8 keys with `openssl genpkey` using the algorithms currently active (defaulting to both when none exist), creates new active `DkimSignature` objects through Stalwart's JMAP management API, moves previous active keys to `retiring`, deletes older `retiring`/`retired` keys, and calls `ReloadSettings`. Failures during key creation/stage update/reload clean up newly created keys and restore previous active stages where possible.
  - Rotation is rollback-aware and secret-safe: Stalwart `x:DkimSignature/get` is called with a `properties` projection that never requests private keys, Dmail API responses/logs/audit metadata contain only selectors, key types, stages, and counts, and the API returns the refreshed domain DNS zone plus new/retiring key lists. Unsupported active key types return `409 dkim_rotation_blocked`; unknown domains return `404 domain_not_found`.
  - Audit action `domain.dkim_rotated` records domain/new selectors/key types/retiring count/removed count without private material; UI action label/confirmation/result panel in `/admin` warns that new DNS TXT records must be published and retiring selector records kept during the overlap window.
  - Add `StalwartClient::{list_dkim_signatures, create_dkim_signature, update_dkim_stage, destroy_dkim_signatures}`, `DkimSignatureInfo`, and fake-Stalwart JMAP support for `x:DkimSignature` including projected property responses and zone-file regeneration in tests.
- Add unit tests for rotation key-type selection (defaults, active-only, deduplication, unsupported types) and selector generation, plus an integration test covering CSRF, rotating active keys, retiring old keys, deleting older retiring/retired keys, updated zone file, fake-stored key validity, reload count, audit metadata, secret-free responses/audit, and unknown domains. Rust suite is now 146 tests (86 unit, 48 auth integration, 7 HTTP/SPA, 5 setup); Python suite remains 45 tests.
- Publish the `0.4.0-alpha.16` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.16-local-rootless.md` + `.json`): idle **162.36 MiB** mean total (Stalwart 136.09 + Dmail 26.27), load **155.72 MiB** mean total (Stalwart 127.21 + Dmail 28.51), peak 162.83 MiB, 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated.
- Update `README.md`, `docs/INSTALL.md`, `docs/architecture.md`, `docs/threat-model.md` (T8b DKIM key handling), and the landing page for DKIM key rotation and remaining key-material risks.

### Changed

- Bump the workspace version to `0.4.0-alpha.16`.

## [0.4.0-alpha.15] - 2026-12-31

### Added

- Add public client autoconfiguration endpoints in `crates/dmail-server/src/autoconfig.rs`:
  - Thunderbird autoconfig XML (`config-v1.1.xml`) served at `GET /mail/config-v1.1.xml?emailaddress=...`, `GET /.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=...`, and `GET /autoconfig/{domain}/mail/config-v1.1.xml`, advertising IMAP 993 SSL/TLS, IMAP 143 STARTTLS, POP3 995 SSL/TLS, SMTP 465 SSL/TLS, and SMTP 587 STARTTLS with `%EMAILADDRESS%` username and `DMAIL_MAIL_HOSTNAME` (fallback `mail.<email-domain>`). Query forms fall back to the request Host header (`autoconfig.`/`autoconfiguration.` prefix stripped), while invalid emails/domains return `400`.
  - Outlook POX Autodiscover XML served by `GET`/`POST /autodiscover/autodiscover.xml` and `/Autodiscover/Autodiscover.xml`: POST extracts and XML-decodes `EMailAddress` from the request, GET accepts `emailaddress`/`email` query parameters, and success returns IMAP 993 and SMTP 465 settings with user/login/display fields. Invalid or missing addresses return structured Autodiscover error XML; request bodies are bounded to 16 KiB (413 above limit).
  - Both endpoint families XML-escape all emitted values, validate ASCII email/domain input, expose only public connection settings with no authentication or secrets, and set `Content-Type: application/xml; charset=utf-8`, `X-Content-Type-Options: nosniff`, and appropriate `Cache-Control`.
- Add generic Docker reverse-proxy examples (OPS-08): `deploy/nginx/dmail.conf` (HTTP→HTTPS redirect, ACME webroot, TLS, HSTS/security headers, 32 MB body limit, SSE proxy buffering disabled, Host/X-Forwarded headers, long read/send timeouts), `deploy/Caddyfile` (automatic HTTPS, encode, 32 MB request body, security headers, `flush_interval -1`), and `deploy/README.md` with installation steps and autoconfig/autodiscover endpoint table plus CNAME/SAN certificate guidance.
- Add 7 unit tests for XML rendering/escaping, email/domain parsing, Host fallback, element extraction, and error responses, plus 2 HTTP integration tests for Thunderbird autoconfig paths/headers/400s and Outlook Autodiscover POST/GET/alias/error/413 behavior. Rust suite is now 143 tests (84 unit, 47 auth integration, 7 HTTP/SPA, 5 setup); extend repository trust tests for the new deploy examples.
- Publish the `0.4.0-alpha.15` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.15-local-rootless.md` + `.json`): idle **155.28 MiB** mean total (Stalwart 129.06 + Dmail 26.22), load **157.92 MiB** mean total (Stalwart 129.61 + Dmail 28.31), peak 166.10 MiB, 113 requests / 0 errors; all budgets and baseline checks passed and baseline updated.
- Update `docs/INSTALL.md` (CNAME/SAN note, generic Docker Nginx/Caddy steps, new automatic configuration section with endpoints), `docs/architecture.md`, `README.md`, and the landing page for client auto-discovery and reverse-proxy examples.

### Changed

- Bump the workspace version to `0.4.0-alpha.15`.

## [0.4.0-alpha.14] - 2026-12-30

### Added

- Add searchable and filterable audit log support:
  - `GET /api/v1/admin/audit-logs` now accepts `search` (case-insensitive match across action, actor type, target type/id, result, and metadata with SQL `LIKE` wildcard escaping), `result` (`success`, `failed` matching both `failed`/`failure`, `failure`, or validated short values), and `actor_type` (validated identifier) alongside existing bounded pagination.
  - `/admin` → **Security audit log** adds a search form, result/actor selects, Apply/Clear controls, Previous/Next pagination showing the visible range and total, filtered totals, and target type/id display. Audit actor labels now distinguish `break_glass`, `anonymous`, and other actor types.
  - Add `domain.dns_checked` audit action label and unit tests for LIKE escaping, filter identifier validation, and filter normalization/bounds.
- Add per-domain public DNS verification:
  - New admin endpoint `POST /api/v1/admin/domains/{id}/dns-check` (verified admin + CSRF, `503 stalwart_not_configured` without Stalwart) loads the domain from Stalwart, reuses Doctor's resolver configuration and MX/SPF/DMARC/DKIM checks, returns structured check results with summary and `generated_at`, writes a `domain.dns_checked` audit entry with status/count metadata, and returns `404 domain_not_found` for unknown ids.
  - Extract `doctor::summarize_checks` and `doctor::check_domain_dns` for reuse without changing Doctor behavior; add `StalwartClient::get_domain`.
  - Each domain row in `/admin` adds **Verify public DNS** with inline per-record status/result/remediation details and a note about `DMAIL_DOCTOR_DNS_SERVER`/`/etc/resolv.conf`.
- Add integration tests for audit search/result/actor filters, literal `%` wildcard escaping, empty matches, invalid/long filters, and for DNS check CSRF enforcement, ok/warning statuses, audit metadata, unconfigured Stalwart, and unknown domains. Rust test suite is now 134 tests (77 unit, 47 integration, 5 HTTP/SPA, 5 setup); Python suite remains 44.
- Update `README.md`, `docs/INSTALL.md`, and the landing feature list for audit log filters and per-domain DNS verification.
- Publish the `0.4.0-alpha.14` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.14-local-rootless.md` + `.json`): idle **155.62 MiB** mean total (Stalwart 129.11 + Dmail 26.51), load **155.29 MiB** mean total (Stalwart 126.11 + Dmail 29.18), peak 159.72 MiB, 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated.

### Changed

- Bump the workspace version to `0.4.0-alpha.14`.

## [0.4.0-alpha.13] - 2026-12-29

### Added

- Complete the OPS-12 public repository trust and supply-chain package:
  - Add `docs/architecture.md` describing components, data flows, storage, network exposure, background tasks, release pipeline, and testing map.
  - Add `docs/adr/README.md` and five decision records: Stalwart unmodified via JMAP, Rust/Axum + SQLite + SvelteKit, host-side updater with signed releases, soft RAM policy/benchmark harness, and backup/secret-encryption/restore design.
  - Add `docs/threat-model.md` with assets, actors, trust boundaries, threats T1–T17 and mitigations, residual risks, release-pipeline notes, scope exclusions, and review triggers.
  - Add `docs/repository-security.md` documenting GitHub secret scanning/push protection, CodeQL, Dependabot, branch protection/required checks, release verification, local security commands, and vulnerability reporting.
  - Generate and commit `NOTICE` listing third-party software from Cargo metadata (276 packages) and `apps/web/package-lock.json` (138 packages), including Stalwart Community Edition's AGPL-3.0 notice and container base-image notes; add `scripts/generate_notice.py` with deterministic `--check` mode.
- Add `.github/workflows/codeql.yml` running CodeQL analysis for Rust, JavaScript/TypeScript, and Python (`build-mode: none`) on pushes to `main`, pull requests, and a weekly schedule with least-privilege permissions.
- Add `.github/workflows/security.yml` running a dependency-free committed-secret scanner (`scripts/secret_scan.py`) on pushes, pull requests, and a weekly schedule. It detects common provider tokens, private-key blocks, and forbidden key/database/`.env` paths, supports an inline `secret-scan: allow` marker for synthetic fixtures, and reports findings without printing secret values.
- Add Dependabot Docker ecosystem monitoring alongside existing Cargo, npm, and GitHub Actions updates. Enable Dependabot security updates, confirm GitHub secret scanning + push protection remain enabled (GitHub reports non-provider patterns/validity checks disabled for this public repository, covered in part by the local scanner), and configure documented `main` branch protection requiring CI/CodeQL/secret-scan checks while keeping an owner bypass for direct release pushes.
- Add Python tests for the secret scanner (6), NOTICE generator (4), and repository trust invariants/markdown links/workflow coverage (6); total Python tests now 44.
- Update `README.md`, `SECURITY.md`, and `CONTRIBUTING.md` with links to the architecture, ADRs, threat model, repository security, NOTICE, local security checks, and current development commands (including web/Python tests and NOTICE regeneration).
- Publish the `0.4.0-alpha.13` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.13-local-rootless.md` + `.json`): idle **148.13 MiB** mean total (Stalwart 121.73 + Dmail 26.41), load **144.33 MiB** mean total (Stalwart 115.34 + Dmail 28.99), peak 149.98 MiB, 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated.

### Changed

- Bump the workspace version to `0.4.0-alpha.13`.

## [0.4.0-alpha.12] - 2026-12-29

### Added

- Add the signed release publishing pipeline and production release key:
  - `.github/workflows/release.yml` runs on GitHub Release publication; checks out the tag, validates `vMAJOR.MINOR.PATCH[-prerelease]`, `Cargo.toml` version, and matching `CHANGELOG.md` entry, then builds `linux/amd64` + `linux/arm64` with Buildx and pushes to `ghcr.io/danar112/dmail-mail-server` using the repository `GITHUB_TOKEN` (`contents: write`, `packages: write`, `id-token: write`). Pre-release tags publish only the exact version tag; stable tags also publish `<major>.<minor>` and `latest`.
  - Buildx publishes OCI SBOM and provenance attestations (`sbom: true`, `provenance: mode=max`), OCI labels for source/version/revision, and passes the release commit as `DMAIL_BUILD_COMMIT`; `Dockerfile` now propagates that build argument into `/api/v1/meta` commit metadata.
  - Production Ed25519 keypair generated for release signing: private key stored only in the GitHub Actions repository secret `DMAIL_RELEASE_SIGNING_KEY` (sealed via the Actions secrets API; never committed/logged), public key `aacef9351e16cb937435fb0789908013960ce4b740fca2afdab3182ba900dd64` pinned in both Dmail (`updates.rs`) and `scripts/dmail-updater.py`.
  - New `scripts/release_manifest.py` generates `release.json` (schema 1 product/stalwart/compose/version/tag/commit/image/digest/min_updater/flag fields), `release.json.sha256`, and base64 Ed25519 `release.json.sig` via OpenSSL from a temporary key file; stable releases set `auto_update_safe=true` and pre-release tags set `false`, with `migration_reversible=true` and Stalwart 1.3.2 pinned image/digest. Workflow uploads the three assets to the GitHub Release via `gh release upload --clobber` from the temporary secret file removed by trap.
  - Allow release manifest schema validation (Rust + Python updater) to accept valid prerelease version/tag pairs for pre-release manifest assets while candidate selection/update eligibility still requires stable `vX.Y.Z` releases; updater still rejects non-stable/downgrade targets.
  - Support both 40- and 64-character hex commit SHAs in Dmail/updater/release-manifest validation so releases work with SHA-1 and SHA-256 Git object-format repositories (this repository uses SHA-256 commits).
  - Document the release pipeline, pinned production key, GitHub Actions secret, GHCR tags, SBOM/provenance attestations, and asset upload flow in `docs/updates.md`; update README/INSTALL/landing/changelog current release and pending items.
- Add `scripts/release_manifest_test.py` (3 tests) covering signed stable manifest assets with OpenSSL/updater verification, prerelease manual-only manifest shape, and rejection of prerelease auto-update/bad inputs; total Python tests now 28 including updater/benchmark suites.
- Publish the `0.4.0-alpha.12` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.12-local-rootless.md` + `.json`): idle **151.82 MiB** mean total (Stalwart 125.27 + Dmail 26.54), load **149.50 MiB** mean total (Stalwart 120.54 + Dmail 28.96), peak 153.26 MiB, 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated.
- Update `README.md`, `docs/INSTALL.md`, and docs for the production release pipeline and pinned key.

### Changed

- Bump the workspace version to `0.4.0-alpha.12`.

## [0.4.0-alpha.11] - 2026-12-29

### Added

- Add the host-side **`dmail-updater` service** (`scripts/dmail-updater.py`, protocol version 1, `0.4.0-alpha.11`):
  - Narrow Unix-socket API (`DMAIL_UPDATER_SOCKET`, default `/run/dmail-updater/updater.sock`): `status` (service/protocol/version/busy/active_run), `apply` (validated request with `run_id`, version/tag/image/digest/commit/trigger), and `run_status` (pending/final result lookup). Single-flight lock allows one update at a time; state/results persist in `/var/lib/dmail-updater/state.json`; interrupted active runs become failed results on restart.
  - Independent release verification: the updater refetches the official `danar112/Dmail-mail-server` release by tag from the configured GitHub API base (does not trust request URLs), requires non-draft/non-prerelease stable `vX.Y.Z` strictly newer than the health-reported running version and same major, downloads bounded manifest/checksum/signature assets, verifies SHA-256 and Ed25519 signatures using OpenSSL with the pinned key, and validates manifest schema/fields, image/digest/commit consistency, `min_updater_version`, Compose schema `1`, Stalwart `1.3.2`, `auto_update_safe`, and `migration_reversible`.
  - Safe update execution: Dmail SQLite `VACUUM INTO` snapshot via new CLI `dmail backup snapshot-sqlite --output PATH [--database PATH]`, `.env` copy, Stalwart `config.json` copy under `/var/lib/dmail-updater/backups/` (dirs 0700, files 0600, retention default 10), pinned `image@sha256:...` pull, atomic `DMAIL_IMAGE` update in `.env` preserving mode/ownership, Dmail container recreate with `--no-build --no-deps --force-recreate`, and `/healthz` polling until the target version matches.
  - Automatic rollback once on startup/healthcheck failure after `.env` change: restores previous `DMAIL_IMAGE` (or removes it), stops Dmail, restores the SQLite snapshot through the previous image (`dmail backup restore-sqlite --force`), recreates Dmail, and verifies previous-version health; records `success`, `failed`, or `rolled_back` with duration, rollback flags, and sanitized error. Backup methods include `VACUUM INTO` snapshot creation restricted to 0600 and refused on existing output.
  - Dmail result synchronization: `updates` scheduler now calls `sync_pending_update_runs` on each 60 s tick/startup, queries updater `run_status` for pending runs, updates `update_runs` status/finished_at/duration/rollback/error, writes audit `update.completed`/`update.rolled_back`/`update.failed`, emits one `update.success`/`update.failed` notification per completed run (bypassing per-event cooldown), and hides a stored release once the running version catches up. Apply requests now insert the run row before sending and include `run_id`; failed sends mark the row `rejected` with error details.
  - Compose support: `dmail` image follows `${DMAIL_IMAGE:-dmail-mail-server:local}`, `DMAIL_UPDATER_SOCKET=/run/dmail-updater/updater.sock`, and `./run/dmail-updater` is bind-mounted read-only at `/run/dmail-updater` (never the Docker socket). `scripts/setup.sh` creates `./run/dmail-updater` and starts a configured pinned `DMAIL_IMAGE` with `--no-build` instead of rebuilding; `.env.example` documents optional vars and `.gitignore` ignores `/run/`.
  - Add `scripts/install-updater.sh` and `deploy/dmail-updater.service`: installer renders/installs a systemd unit with `StateDirectory=dmail-updater`, configurable project/env/user/socket/mode/UID/GID/unit dir, optional `--no-start`/`--no-enable`, and starts/enables it when installed in `/etc/systemd/system`.
  - Add `update.success`/`update.failed` notification events/labels, update-run status labels (`rolled_back`, `rejected`, etc.), and UI handling for Dmail-run result updates.
- Add 13 Python tests in `scripts/dmail_updater_test.py` covering SemVer/stable-tag rules, `.env` updates/permissions, manifest/request validation, OpenSSL Ed25519 verification, fake release-server verification/tamper rejection, fake Docker orchestration (backup, pinned pull, success, failed startup rollback, wrong-version healthcheck rollback, failed rollback reporting, pull failure safety), state recovery, and protocol/status responses; CI runs them with the existing Python tests.
- Expand Rust integration tests with run-result sync (`update_runs` statuses/duration/rollback/error, audit `update.completed`/`update.rolled_back`, `update.success`/`update.failed` webhook payloads, `run_id` in apply payload, rejected-run history).
- Publish the `0.4.0-alpha.11` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.11-local-rootless.md` + `.json`): idle **146.86 MiB** mean total (Stalwart 118.23 + Dmail 28.64), load **142.47 MiB** mean total (Stalwart 112.61 + Dmail 29.85, peak 150.13 MiB), 120 requests / 0 errors; all budgets and baseline checks passed and baseline updated. Document Stalwart active file-cache variance (warm-cache observation ~161 MiB vs post-restart ~112–118 MiB; Dmail ~26–30 MiB) in `docs/benchmarks/README.md`.
- Update `docs/updates.md` (host updater installation/security/rollback/result sync, protocol `run_id`/`run_status`, updater env vars), `README.md`, `docs/INSTALL.md` (updater installation, events, troubleshooting, verification), and the landing page; document that production CI signing key/pipeline and registry image publishing remain pending.
- Validate live on rootless Docker 29.1.3 + Stalwart v1.3.2 + Dmail `0.4.0-alpha.11`: started the real host updater process and verified the Dmail container reaches its socket through the read-only `/run/dmail-updater` mount (compose mount inspection confirms no Docker socket), `dmail update status` inside the container reports updater available `0.4.0-alpha.11`, and `dmail backup snapshot-sqlite`/`restore-sqlite` inside the container create and restore a valid snapshot; rendered/verified the systemd unit with `scripts/install-updater.sh --unit-dir ...` and `systemd-analyze verify`; rebuilt and smoke-tested the Docker image (`/healthz` 200, `/api/v1/meta` version `0.4.0-alpha.11`, landing 200, unauthenticated updates API 401).

### Changed

- Bump the workspace version to `0.4.0-alpha.11`.

## [0.4.0-alpha.10] - 2026-12-28

### Added

- Add the **Update Center** backend, storage, scheduler, CLI, and admin UI:
  - New migration `20261229000001_updates.sql` with `update_policy`, `update_state`, and `update_runs` tables (defaults: checks enabled every 6 hours, `notify_only` mode, maintenance window 03:00–05:00 UTC; run history stores from/to versions, trigger, status, image digest, manifest, signature/rollback flags, duration, error).
  - APIs: `GET /api/v1/admin/updates` (any verified admin), `PUT /api/v1/admin/updates` (superadmin + CSRF), `POST /api/v1/admin/updates/check`, `POST /api/v1/admin/updates/apply`, and `POST /api/v1/admin/updates/dismiss` (superadmin + CSRF). Policy ranges/defaults are validated (interval 1–168h; maintenance hours 0–23 UTC with distinct start/end; wrap-around windows supported).
  - Stable-release checking against only the official `danar112/Dmail-mail-server` repository: non-draft/non-prerelease releases with strict stable `vMAJOR.MINOR.PATCH` SemVer tags newer than the running version; ETag/`If-None-Match` caching with `304 Not Modified`; `403`/`429` rate-limit backoff from `Retry-After` or `X-RateLimit-Reset` (default 15 minutes, capped 24 hours, manual checks during backoff return HTTP 429 `update_rate_limited`); bounded JSON/asset reads, timeouts, and non-fatal network errors that preserve mail and the panel.
  - Signed release-manifest verification: downloads `release.json`, `release.json.sha256`, and `release.json.sig`, verifies SHA-256 and Ed25519 signature over exact manifest bytes with a pinned public key, validates strict manifest schema/fields, and checks compatibility (version/tag match, no downgrade, Compose schema 1, Stalwart version 1.3.2, `auto_update_safe` and `migration_reversible` true, same major version). Release notes are stored as control-character-cleaned, truncated plain text and rendered escaped; no release-asset scripts are executed. Missing/tampered/invalid manifests mark the release manual-only with a specific reason.
  - Policy modes: **notify-only** (default) and opt-in **auto-apply** inside the configured daily UTC maintenance window. Background scheduler ticks every 60 seconds, checks when due (respecting interval/disable/backoff), emits notifications once per version, and makes at most one auto-apply request per eligible release version when an updater is available.
  - Banner and notification: newer versions show a dismissible banner to admins (stored in `update_state.banner_dismissed_version`) and emit one `update.available` failure-notification event per version (tracked in `notified_version`; bypasses per-event cooldown so two releases in a row still notify once each; payload contains version/release URL/eligibility only).
  - Update history and audit: `update_runs` records accepted updater requests (from/to version, trigger manual/auto, status requested, image digest, manifest, signature verified, rollback fields); audit actions `update.policy_updated`, `update.checked`, `update.apply_requested`, `update.apply_blocked`, and `update.banner_dismissed` record results/metadata without secrets.
  - Host-updater client: narrow line-delimited JSON Unix socket client (`DMAIL_UPDATER_SOCKET`, default `/run/dmail-updater/updater.sock`, protocol version 1, 2-second timeout) for `status` (available/version/busy) and `apply` (version/tag/image/digest/commit/manifest/checksum/signature/release URLs and `requested_by`). Protocol/version validation and minimum `min_updater_version` checks gate Apply; missing/unreachable updater returns HTTP 503 `updater_unavailable` and never touches Docker. Dmail still never mounts the Docker socket.
  - Manual fallback: whenever the updater is unavailable, a release is manual-only (major version, `auto_update_safe: false`, irreversible migrations, Stalwart change, invalid signature/checksum/manifest, downgrade), or GitHub cannot be reached, the Updates panel shows explicit manual update instructions (backup, preserve `.env`/secrets/config, checkout tag + `./scripts/setup.sh`, verify `/healthz`/Doctor) and does not attempt installation.
  - Admin UI: new **Updates** card in `/admin` for all verified admins (actions/policy controls restricted to superadmins) with banner, current/latest versions, last check/error/backoff, updater status, policy summary/form, sanitized plain-text release notes, verified manifest fields (image digest, commit, tested Stalwart/Compose schema, minimum updater, safety flags), install button (enabled only when install-ready), manual instructions, and update history. Notification/audit labels and `Update` API types/functions added in the web client.
  - CLI: `dmail update status|check|apply [--json]` with text/JSON output and non-zero exit codes for failed/blocked checks/applies; `dmail update apply` uses the same updater socket/audit flow.
  - Add `docs/updates.md` with release manifest schema, verification rules, updater socket protocol, policy/mode behavior, CLI/environment reference, and current pre-release limitations; update `README.md`, `docs/INSTALL.md` section 11/14, notification events, troubleshooting rows, and the landing page.
- Add unit tests for stable tag parsing, policy range validation, maintenance-window wrap-around, manifest schema/compatibility rules, release evaluation (draft/prerelease/malformed/downgrade), rate-limit backoff parsing, note sanitization/truncation, and settings overrides; add seven integration tests covering defaults/permissions/audit, ETag/304 + signed manifest + banner dismiss + manual fallback, tampered checksum/signature + manual-only/migration/major rejection, rate-limit backoff and non-fatal network failures, updater status/apply protocol + run history + old/rejecting updater handling, scheduler interval/disable/backoff behavior, and once-per-version webhook notification + auto-apply deduplication.
- Publish the `0.4.0-alpha.10` local rootless RAM benchmark report (`docs/benchmarks/0.4.0-alpha.10-local-rootless.md` + `.json`): idle **138.35 MiB** mean total (Stalwart 112.00 + Dmail 26.35), paced webmail load **141.35 MiB** mean total (Stalwart 112.12 + Dmail 29.22, peak 142.33 MiB), 120 requests / 0 errors, all budgets and baseline checks passing; compared against the `0.4.0-alpha.9` baseline (most metrics improved) and updated `docs/benchmarks/baseline.json` to the accepted alpha.10 metrics.
- Validate live against a local Dmail `0.4.0-alpha.10` server + fake GitHub release server (Ed25519 signing) + fake updater Unix socket in headless Chrome: automatic startup check, manual recheck with ETag/304, banner + dismiss, escaped release notes containing a `<script>` literal with no execution, manifest digest display, manual fallback/disabled Install without updater, updater availability with version, install request/history, policy validation/persistence after reload, and clean browser console; verify CLI `status`, `check` (fake 404/up-to-date), and `apply` without updater.

### Changed

- Bump the workspace version to `0.4.0-alpha.10`.

## [0.4.0-alpha.9] - 2026-12-28

### Added

- Add a host-side RAM benchmark harness (`scripts/benchmark.py`, standard library only) for a running Dmail Docker Compose stack:
  - Discovers the `stalwart` and `dmail` containers from Compose labels, checks `/healthz` and `/api/v1/meta`, and records reproducible environment metadata (Docker/Compose versions, rootless flag, OS, kernel, architecture, CPU count/model, host memory, cgroup version, Stalwart/Dmail image names and IDs) without hostnames, container names, credentials, or message content.
  - Samples container working-set memory with `docker stats --no-stream --format '{{json .}}'` `MemUsage` during an idle phase (configurable warmup and sample window, e.g. `--phase idle --idle-seconds 86400` for a 24-hour soak) and a paced read-only load phase; computes Stalwart, Dmail, and total mean/min/median/peak summaries plus raw samples.
  - Adds an authenticated read-only webmail load profile (folders, grouped/ungrouped `collapseThreads` lists, search, message detail, thread detail, preferences, account, health) against a dedicated non-TOTP mailbox supplied via `--mailbox-email`/`--mailbox-password` or `DMAIL_BENCH_EMAIL`/`DMAIL_BENCH_PASSWORD`, with session logout afterwards. Without credentials it uses public `/healthz`, `/api/v1/meta`, `/`, `/account/login`, and `/api/v1/setup/status` endpoints. Reports request counts, errors, requests/s, p50/p95/p99/max latency, and per-endpoint latency; load errors fail checks.
  - Writes both JSON and Markdown reports (default under `docs/benchmarks/`) with environment, scenario, memory summaries/samples, load profile, checks, and methodology; `--output` chooses the report base path.
- Add soft per-container and total benchmark budgets in `docs/benchmarks/budgets.json` for idle/load mean and peak memory (Stalwart idle 384/448 MiB mean/peak, Dmail 192/224 MiB, total 512/640 MiB; load Stalwart 448/512 MiB, Dmail 224/256 MiB, total 640/768 MiB) with explicit policy notes that these are investigation thresholds, not hard runtime caps, and all planned features stay enabled.
- Add >10% baseline regression detection against `docs/benchmarks/baseline.json`, a `check` subcommand for re-validating reports, `--save-baseline` (only written when checks pass), and exit code `2` for budget, load-error, or regression failures (reports still written for investigation).
- Publish the initial `0.4.0-alpha.9` local rootless Docker benchmark report (`docs/benchmarks/0.4.0-alpha.9-local-rootless.md` + `.json`): idle **184.00 MiB** mean total (Stalwart 155.26 + Dmail 28.74), paced webmail load **185.95 MiB** mean total (Stalwart 156.12 + Dmail 29.83, peak 186.61 MiB), 120 requests / 0 errors, all budgets and baseline checks passing. Add `docs/benchmarks/README.md` with methodology, budget table, reproduction steps, pacing/rate-limit notes, baseline policy, and the note that this is a local lab result rather than a 24-hour/VPS soak.
- Add `scripts/benchmark_test.py` (12 unit tests) covering Docker memory parsing, sample statistics, budget flattening, budget and >10% regression detection, exact-threshold behavior, load-error failure, baseline extraction, repository benchmark asset consistency, and Markdown rendering; run them in the CI script job and ignore Python bytecode in `.gitignore`.
- Update README, `docs/INSTALL.md`, and the landing page with the benchmark harness, published local results, 24-hour/VPS follow-up, and troubleshooting for overly aggressive load pacing (default 4 workers × 1000 ms think time avoids Stalwart's HTTP listener request limit; throttle-induced HTTP 429/502 responses fail the load check).

### Changed

- Bump the workspace version to `0.4.0-alpha.9`.

## [0.4.0-alpha.8] - 2026-12-28

### Added

- Add per-mailbox `group_threads` preference (default enabled) in `mailbox_preferences` via migration, exposed by `GET`/`PATCH /api/v1/mail/preferences` and editable in `/account` → **Preferences**.
- Add conversation grouping in the webmail message list:
  - `GET /api/v1/mail/messages?group_threads=true` sends JMAP `Email/query` `collapseThreads: true` so Stalwart paginates and totals by conversation; ungrouped requests remain raw message lists.
  - Enrich grouped summaries with exact `thread_count` from Stalwart `Thread/get`, thread unread count from chunked `Email/get` keyword reads (newest up to 100 thread messages), and `thread_message_ids` for bulk actions.
  - `/mail` shows grouped conversation rows with a `N msgs · U unread` badge, unread styling derived from the thread, **Grouped / Ungrouped** toggle next to quick filters, conversation counts in the header/pagination, and thread-wide selection checkboxes so bulk mark-read/star/archive/move/spam/label/delete actions apply to all selected thread messages. The existing reader Conversation panel works unchanged when a grouped row is opened.
  - Account Preferences UI adds a **Group messages by conversation in webmail lists** checkbox; toggling from the message list persists through the same API and reloads the current page.
- Update README/INSTALL/landing documentation, including a troubleshooting row for grouped/ungrouped list behaviour and notes on thread headers.
- Extend automated tests for preferences default/update and grouped listing (deduplication, `thread_count`, `thread_unread`, `thread_message_ids`, total/pagination, ungrouped parity); verify real Stalwart `collapseThreads`, imported same-thread messages with mixed read state, grouped badge/select-all, toggle/reload persistence, and account preference sync live in Docker and headless Chrome.

## [0.4.0-alpha.7] - 2026-12-28

### Added

- Add administrator diagnostics bundle download `GET /api/v1/admin/diagnostics` returning `dmail-diagnostics-<timestamp>.json` with `Content-Disposition: attachment`, `Cache-Control: no-store`, and `X-Content-Type-Options: nosniff`.
- Bundle contents: Dmail version/build/setup state, whitelisted non-secret environment values plus `*_SET` booleans (never raw master/setup/Stalwart tokens), host/container OS/kernel/hostname/CPU/uptime/memory/disk information, latest Dmail Doctor report, recent Dmail logs captured by a bounded 500-entry in-memory tracing layer, newest 200 Stalwart log entries when available, newest 100 audit-log summaries, domain/mailbox/queue counts, collection notes, and a redaction-rules list.
- Add pattern-based redaction for private-key blocks, sensitive key/value assignments (`password`, `secret`, `token`, `authorization`, `cookie`, API/access keys, webhook/relay/S3/TOTP secrets, etc.), Bearer/Basic token values, URL userinfo, encrypted `v1:` secrets, long hex keys, common access-key prefixes, and email local parts (`***@domain`). Raw environment secrets and message/file contents are never included.
- Record each download in the audit log as `diagnostics.downloaded`.
- Add **Download diagnostics bundle** link in the `/admin` Dmail Doctor card, update the bug-report issue template to request attaching the redacted bundle, and document bundle contents/redaction in `docs/INSTALL.md` and `README.md`.
- Add unit tests for redaction, private-key blocks, JSON recursive redaction, and log capture; integration coverage for unauthenticated rejection, bundle contents, redaction of Stalwart/audit logs, raw-secret absence, environment whitelist flags, and download audit; verify the browser download, captured Dmail/Stalwart/audit logs, system/Doctor data, and absence of master/setup/Stalwart tokens live against Stalwart v1.3.2 in Docker and headless Chrome.

## [0.4.0-alpha.6] - 2026-12-28

### Added

- Add superadmin anti-abuse settings API `GET`/`PUT /api/v1/admin/antiabuse` backed by a new `antiabuse_settings` migration (defaults: 200 sends/hour/user, 1000 sends/hour/sender-domain, 50 recipients, 50 MB message, 10 MB attachment, 10 attachments) with validation, queue total/warning status, `public_registration: false`, and audit action `antiabuse.updated`.
- Apply limits to Stalwart through its management API on save:
  - Two Dmail-managed `MtaInboundThrottle` objects (`authenticatedAs` and `senderDomain`, hourly period, authenticated-only match expression), created or updated by description without duplicating on repeat saves.
  - `MtaStageRcpt.maxRecipients`, `MtaStageData.maxMessageSize`, and `Email.maxMessageSize`/`Email.maxAttachmentSize`, followed by `ReloadSettings`.
- Enforce configured limits in webmail: dynamic recipient caps, attachment count, per-attachment/total attachment bytes, and final MIME/message size; drafts and sends use current settings. Enhanced JMAP error mapping returns HTTP `429 send_rate_limited` for Stalwart 452 rate-limit errors and clear 400 errors for too-many-recipients, oversized messages, or system-full conditions.
- Raise the webmail send/draft JSON body limit to 32 MB to accommodate attachments up to the configurable 20 MB maximum.
- Add an **Anti-abuse limits** card in `/admin` for superadmins with all six numeric controls, client-side range/relation validation, queue warning display, public-registration status note, and explanatory notes mapping SMTP/JMAP/Webmail enforcement and Stalwart's temporary 452 deferral behaviour.
- Add Stalwart capability mapping and gap notes in `docs/INSTALL.md`: Stalwart throttles defer authenticated senders with temporary `452 4.4.5` instead of permanent rejection, attachment-count limits are enforced by webmail only, no public self-registration exists by design, and queue/send-volume warnings use the existing `queue.high` notification threshold.
- Add unit/integration coverage for anti-abuse validation, Stalwart throttle upsert/no-duplication, stage/email limits, queue warning, superadmin-only access, webmail recipient/attachment/message limits, and 429/400 error mapping; verify the UI/API, real Stalwart objects, webmail enforcement, JMAP rate-limit mapping, and SMTP `452 4.4.5` reply live against Stalwart v1.3.2 in Docker and headless Chrome.

## [0.4.0-alpha.5] - 2026-12-28

### Added

- Add superadmin failure notification APIs backed by new `notification_settings`, `notification_states`, and `notification_deliveries` migrations:
  - `GET`/`PUT /api/v1/admin/notifications` for channel settings, thresholds, cooldown, last-delivery history, and per-event cooldown state.
  - `POST /api/v1/admin/notifications/test` to deliver a test notification through the saved email/webhook channels and record results.
  - Audit actions `notification.settings_updated` and `notification.tested`; stored channel secret is encrypted with `DMAIL_MASTER_KEY` and never returned.
- Add failure notification delivery:
  - Email via a minimal local SMTP client using Stalwart's SMTP listener (`DMAIL_NOTIFICATION_SMTP_HOST`/`DMAIL_NOTIFICATION_SMTP_PORT`, Compose defaults to `stalwart:25`), with configurable recipient and optional sender (defaults to `dmail-notifications@$DMAIL_MAIL_HOSTNAME`).
  - Webhook HTTP POST JSON payloads with event metadata only, optional HMAC-SHA256 signing (`X-Dmail-Signature: sha256=...`), strict URL validation (HTTP/HTTPS only, no URL credentials/fragments/control chars, rejects link-local/unspecified/broadcast/multicast literal hosts), 10-second timeout, no redirect following, and bounded retries (3 attempts with 0.3 s/0.9 s backoff; permanent 4xx/redirect errors are not retried).
  - Per-event cooldown (default 60 minutes) to prevent alert storms, delivery attempt history (last 25), and per-event status tracking.
- Add background monitor (runs every 60 seconds when enabled) for:
  - `backup.failed` (queued from backup run failure handling, with sanitized error and run metadata),
  - `disk.low` using free-space percentage on `/data` or `/`,
  - `certificate.expiring` on the configured mail hostname port 993 (`DMAIL_MAIL_HOSTNAME`, using OpenSSL),
  - `queue.high` when Stalwart `QueuedMessage` total reaches the threshold,
  - `service.down` when the Stalwart management API stops responding,
  - plus manual `test` events.
- Add a **Failure notifications** card in `/admin` for superadmins with enable/channel toggles, administrator email and sender, webhook URL and encrypted signing secret, disk/TLS/queue/cooldown controls, client-side validation, saved-configuration test delivery results with per-channel attempts/errors, and recent delivery history. Explain that Dmail cannot alert while its own container is down.
- Add Compose environment defaults `DMAIL_NOTIFICATION_SMTP_HOST=stalwart` and `DMAIL_NOTIFICATION_SMTP_PORT=25`, plus `docs/INSTALL.md` failure-notification settings, events, payload/security behavior, and troubleshooting guidance.
- Add unit/integration coverage for webhook URL/email/range validation, HMAC payload signing, redirect rejection, bounded retries, email SMTP delivery, queue monitor with cooldown suppression, service-down detection, backup-failure hook, secret encryption/hiding, superadmin-only access, and audit records; verify the UI/API and background monitor live against Stalwart v1.3.2 in Docker and headless Chrome.

## [0.4.0-alpha.4] - 2026-12-28

### Added

- Add superadmin-only backup APIs backed by new `backup_settings` and `backup_runs` migrations:
  - `GET`/`PUT /api/v1/admin/backups` for backup settings, run history, running state, last success, and next scheduled run.
  - `POST /api/v1/admin/backups/test` for an S3-compatible connection test using the edited form values or the stored encrypted secret.
  - `POST /api/v1/admin/backups/run` to start an immediate manual run and return the queued run record.
  - Audit actions `backup.settings_updated`, `backup.tested`, `backup.completed`, and `backup.failed`; S3 secret keys are encrypted with `DMAIL_MASTER_KEY` and never returned or written to logs/audit metadata.
- Implement backup execution:
  - Each run creates a consistent Dmail SQLite snapshot using `VACUUM INTO` with private permissions and trims the in-progress run row from the snapshot.
  - Each run configures Stalwart's native `DataRetention` backup target temporarily, creates a `StoreMaintenance` `backup` task, polls status, handles `Retry`/`Stalled`/`Failed` reasons, destroys failed tasks, and always returns the target to `Disabled`.
  - Local target uses the shared `dmail-backups` Docker volume (`/backups/stalwart` for Stalwart, `/backups/dmail` for Dmail snapshots); S3-compatible target uses custom region/endpoint, path-style addressing, bucket, and prefix (`<prefix>stalwart/`, `<prefix>dmail/`).
  - Implement a minimal AWS Signature Version 4 S3 client for bucket connection tests, streaming SQLite snapshot uploads, object listing, single deletes, and concurrent prefix deletion.
- Add a built-in backup scheduler (checks every 60 seconds, default enabled, every 6 hours, single-flight semaphore) with stale `running` runs marked failed after a restart, plus successful-run retention pruning (default 28) that removes older Stalwart folders/objects and Dmail snapshots across targets; failed runs clean up temporary snapshots.
- Add `dmail backup restore-sqlite --from PATH [--database PATH] [--force]` CLI with SQLite integrity and Dmail-schema validation, stale WAL/SHM cleanup, atomic temp-file replacement, and overwrite protection.
- Add a **Backup & restore** card in `/admin` for superadmins with destination selector, enabled toggle, schedule/retention controls, local-volume explanation, S3 endpoint/region/bucket/prefix/access/secret fields, save/test/backup-now actions, secret placeholders without re-display, live polling while runs execute, retention/pruned labels, and detailed run history.
- Extend Compose and image permissions with the shared `dmail-backups` volume mounted at `/backups` in Stalwart and Dmail, a dedicated Stalwart group plus `umask 0002` so Dmail can clean old local Stalwart backups, and `DMAIL_BACKUP_DIR=/backups` in the Dmail image.
- Document backup configuration, target layout, what is included/excluded, local and S3 restore runbooks, restore verification drills, and known encryption limitations in `docs/INSTALL.md`, `README.md`, and the landing page.
- Add unit/integration coverage for S3 SigV4/path encoding/list XML parsing, backup settings validation and superadmin-only access, local Stalwart + SQLite runs with artifact pruning and failure cleanup, S3 settings/test/run/retention with encrypted secret checks, scheduler due/interrupted-run handling, SQLite snapshot creation/restore validation, and CLI restore flow; validate local and S3 backup UI/API flows, secret hiding, retention pruning, and restore of both Stalwart and Dmail data end-to-end against live Stalwart v1.3.2 in Docker and headless Chrome.

## [0.4.0-alpha.3] - 2026-12-28

### Added

- Add superadmin-only security policy API `GET`/`PUT /api/v1/admin/security` backed by a new `security_policy` singleton migration with validated ranges and audit action `security.updated`:
  - `admin_session_hours` (1–168, default 12), `admin_idle_minutes` (5–1440, default 30), `admin_max_failed_attempts` (1–20, default 5), `admin_lockout_minutes` (1–1440, default 15).
  - `mailbox_session_hours` (1–168, default 12), `mailbox_idle_minutes` (5–1440, default 30), `mailbox_max_failed_attempts` (1–20, default 5), `mailbox_lockout_minutes` (1–1440, default 15).
  - `min_admin_password_length` and `min_mailbox_password_length` (8–128, defaults 12).
- Apply the policy dynamically to admin/mailbox sessions, cookie lifetime, idle timeouts, login/TOTP failure lockouts, password validation in setup/admin creation/mailbox create/update/self-service password change, and local break-glass password resets.
- Add a **Security policy** card in `/admin` for superadmins with all ten numeric controls, client-side range validation, saved values reloaded from the server, and explanatory notes about when changes take effect.
- Add unit/integration tests for policy validation, superadmin-only access, default values, persistence, audit logging, elevated password minimums for admin and mailbox creation/reset, reduced lockout thresholds for admin and mailbox logins, and configured absolute admin session expiry; validate the UI save/reload/validation flow and lockout effect end-to-end in headless Chrome.

## [0.4.0-alpha.2] - 2026-12-28

### Added

- Add local break-glass administrator recovery commands to the `dmail` CLI:
  - `dmail admin list [--json]` lists administrator accounts with role, active/TOTP/lockout status (never password hashes, TOTP secrets, or session tokens).
  - `dmail admin reset-password --email EMAIL [--password-stdin]` validates the new password (or generates a 24-character temporary password shown once), re-hashes it with Argon2id, reactivates the account, clears login lockout, revokes all active admin sessions, and writes audit action `admin.password_reset` with actor type `break_glass`.
  - `dmail admin disable-2fa --email EMAIL` clears TOTP secret/enablement/last-step fields, deletes recovery codes, clears login lockout, revokes active sessions, and writes `admin.totp_reset`; the next sign-in requires TOTP enrollment again.
  - `dmail admin unlock --email EMAIL` clears failed-login counters and lockout without changing the password or TOTP, and writes `admin.unlocked`.
- Add `recovery` library module operating only on Dmail SQLite with no Stalwart API dependency, plus admin audit labels for break-glass actions.
- Add unit tests for password reset (explicit and generated), session revocation, lockout clearing, TOTP/recovery-code reset, unlock, listing, audit entries, password validation, and unknown-admin errors.
- Validate the CLI end-to-end against a live Dmail server and SQLite database: setup/TOTP enrollment, `admin list --json`, generated temporary password login with old session revocation, `--password-stdin`, lockout detection/reset via `admin unlock`, `disable-2fa` forcing TOTP re-enrollment, error exit codes, and break-glass audit records; verify in-container CLI smoke test.

### Changed

- Revise the memory policy (PRD 1.2): RAM usage remains a continuously optimized and measured design goal, but there is no hard ≤500 MB idle or ≤1 GB under-load ceiling. Planned security, backup, notification, webmail, and operational features should remain enabled and safe on the target VPS; significant regressions or OOM risk are still investigated and reported. Update README, installation verification guidance, and landing-page wording accordingly.

## [0.4.0-alpha.1] - 2026-12-28

### Added

- Add admin Antispam API `GET`/`PUT /api/v1/admin/antispam` for Stalwart's native global spam settings (`enabled`, `score_spam`, `score_reject`, `score_discard`, `trust_contacts`, `trust_replies`) and Dmail-managed blocked/trusted domain lists, with CSRF protection, validation, audit logging (`antispam.updated`), and Stalwart `ReloadSettings`/`ReloadLookupStores` application.
- Add `antispam_domains` migration storing Dmail-managed domain entries together with their Stalwart `MemoryLookupKey` IDs for reconciliation and cleanup.
- Add Stalwart client support for `x:SpamSettings/get`/`set`, `x:MemoryLookupKey/create`/delete, and the `ReloadLookupStores` action; blocked and trusted domains sync to the `blocked-domains` and `trusted-domains` namespaces (with glob support for `*.domain` entries).
- Add an **Antispam settings** card in `/admin` for all signed-in administrators: enable/disable the spam filter, spam/reject/discard score thresholds, trust contacts/replies toggles, and blocked/trusted domain textareas, with client/server validation and plain-language guidance that no antivirus is included.
- Add unit tests for threshold/domain validation and integration tests for defaults, invalid thresholds/domains/conflicts, Stalwart setting and lookup-key synchronization, lookup reload behavior on changes, duplicate-free unchanged lists, persistence, audit logging, and unauthenticated rejection.
- Validate antispam settings end-to-end in headless Chrome against live Stalwart v1.3.2: load defaults, reject an invalid reject threshold client-side, save thresholds/trust toggles/domain lists, verify Stalwart's `SpamSettings` and `MemoryLookupKey` entries directly, reload the admin page and confirm persisted values, add/remove domain entries, and verify conflicting domain validation.

## [0.3.0-alpha.10] - 2026-12-28

### Added

- Extend mailbox preferences (`mailbox_preferences` migration + `GET`/`PATCH /api/v1/mail/preferences`) with `density` (`comfortable` default or `compact`) and `keyboard_shortcuts` (boolean, default true), with validation, persistence, and audit behavior.
- Add `/account` preference controls for message-list density and enabling/disabling webmail keyboard shortcuts.
- Add webmail **quick filters** (`quick_filter=all|unread|flagged|attachments`) to `GET /api/v1/mail/messages`, using standard JMAP filter conditions (`notKeyword: "$seen"`, `hasKeyword: "$flagged"`, `hasAttachment: true`) combined with mailbox/label/search filters through a JMAP `AND` filter operator; invalid quick filters return `400`.
- Add All / Unread / Starred / Attachments quick-filter buttons in `/mail`, with active-state styling, empty-state text, and selection/detail cleanup on change.
- Add webmail keyboard shortcuts when enabled: `c` compose, `/` focus search, `j`/`k` next/previous message, `r` reply, `a` reply all, `f` forward, `u` read/unread, `s` star/unstar, `e` archive, and `Escape` close compose/detail or clear search; shortcuts ignore editable targets and Ctrl/Meta/Alt modifiers, and a collapsible **Keyboard shortcuts** reference appears in the sidebar.
- Add compact message-list density styling that reduces row padding and hides previews; density is applied through a `data-density` attribute on the webmail root and CSS in `layout.css`.
- Add integration coverage for density/shortcut preference defaults, validation, persistence, and quick-filter behavior (`unread`, `flagged`, `attachments`, `all`, combined search+flag, invalid filter).
- Validate keyboard shortcuts, quick filters, compact density, and disabled-shortcuts preferences end-to-end in headless Chrome against live Stalwart v1.3.2: filter each category and return to All, use `c`/Escape, `/` focus, `j`/`k` navigation, `s`/`u` actions, `r` reply prefill + Escape, `e` archive, save compact density + disabled shortcuts in `/account`, then verify hidden previews, `data-density=compact`, no shortcut help, and that `c`/`/` no longer trigger; clean browser console.

## [0.3.0-alpha.9] - 2026-12-28

### Added

- Add conversation endpoint `GET /api/v1/mail/threads/{id}`: validates the thread ID, retrieves message IDs with Stalwart JMAP `Thread/get`, fetches summaries in one `Email/get`, sorts oldest-to-newest by `receivedAt`/`sentAt`, caps very large conversations to the latest 100 messages, and returns `404 thread_not_found` for unknown threads.
- Add thread/conversation panel to the `/mail` reader: when a message belongs to a thread with more than one message, the reader shows a **Conversation (N messages)** list with sender/date/subject, highlights the currently open message, shows previews for other messages, and lets the user switch between thread messages by clicking them.
- Add loading/error states for the thread panel and clear thread state when closing the reader or switching folders/labels/pages; single-message threads do not render the conversation panel.
- Keep local thread rows in sync when opening unread messages or toggling read/star state in the reader.
- Add integration coverage for thread sorting, single-message threads, missing threads, and unauthenticated access.
- Validate conversation view end-to-end in headless Chrome against live Stalwart v1.3.2: seed a two-message thread with `Message-ID`/`In-Reply-To`/`References` plus a separate single message, open the thread root, verify the conversation panel lists both messages with the root highlighted, switch to the reply and verify the reader preview/body updates and the highlight moves, then open the separate message and verify no conversation panel appears; clean browser console.

## [0.3.0-alpha.8] - 2026-12-28

### Added

- Add authenticated mail event stream `GET /api/v1/mail/events` (Server-Sent Events): reads the mailbox's initial JMAP `Email/get` state, polls `Email/changes` every 5 seconds, emits `mail_changed` events when messages are created/updated/destroyed, sends keepalives, and stops its background task when the client disconnects or the mail session becomes unauthorized.
- Add live webmail refresh using `EventSource` for the event stream, automatically reloading folders and the current message list when mail changes; clean up the stream on page unmount.
- Add polling fallback in `/mail`: if `EventSource` is unavailable or errors, Dmail polls for changes every 15 seconds and stops polling once the stream reconnects.
- Add optional browser notifications in `/mail`: an **Enable notifications** control requests browser permission, reflects `default`/`granted`/`denied`/unsupported state, and shows a browser notification with sender and subject when inbox unread mail increases after a live refresh; notifications are never sent without permission and use a stable `dmail-new-mail` tag.
- Add `tokio-stream` for the SSE receiver stream and keep-alive response.
- Validate real-time behavior end-to-end in headless Chrome against live Stalwart v1.3.2: open the SSE stream, opt in to notifications, deliver a new SMTP message from a second mailbox and observe it appear automatically with the expected notification title/body, then block `/api/v1/mail/events` and verify the 15-second fallback polling still delivers another new message without reload; verify clean browser console.

### Changed

- Add `sync` to Tokio features for the SSE channel alongside the existing runtime features.

## [0.3.0-alpha.7] - 2026-12-28

### Added

- Add per-mailbox custom labels backed by `mailbox_labels` SQLite migration and Stalwart email keyword atoms (`dmail-label-<random hex>`): `GET`/`POST /api/v1/mail/labels` and `DELETE /api/v1/mail/labels/{id}` with CSRF enforcement, case-insensitive duplicate protection, 1–40 character names (no control characters or leading `$`), a 30-label limit, and audit entries (`mail.label_created`, `mail.label_deleted`).
- Add label filtering to `GET /api/v1/mail/messages` via `label_id`: resolves the account's label keyword and queries Stalwart with the standard JMAP `hasKeyword` filter across folders, including search and pagination.
- Add `label_keywords` to message summaries/details and support `add_label` / `remove_label` bulk actions with `label_id` in `POST /api/v1/mail/messages/bulk`.
- Delete labels clean up their Stalwart keyword from matching messages through `Email/query` (`hasKeyword`) and chunked `Email/set` updates on a best-effort basis after removing the Dmail definition.
- Add **Mail labels** management to `/account`: create labeled entries and delete them with two-step confirmation.
- Add label controls to `/mail`: sidebar label filters, label chips on message rows, reader label toggles (apply/remove), and bulk label add/remove controls in the multi-select toolbar.
- Add unit tests for label name validation and label keyword extraction; integration tests for label creation/listing/duplicate/validation, bulk add/remove, label-filtered listing, missing labels, CSRF, unauthenticated access, deletion cleanup of message keywords, and audit logging.
- Validate labels end-to-end in headless Chrome against live Stalwart v1.3.2: create labels in `/account`, apply/remove them from the reader, bulk add/remove labels, filter by label across folders, delete a label and verify it disappears from webmail and is removed from message keywords with no stale `dmail-label-*` keywords left, and a clean browser console.

## [0.3.0-alpha.6] - 2026-12-28

### Added

- Add webmail bulk message actions through `POST /api/v1/mail/messages/bulk` with up to 100 unique IDs per request and actions `mark_read`, `mark_unread`, `star`, `unstar`, `move`, `archive`, `spam`, `not_spam`, and `delete`, with CSRF enforcement, message-existence checks, validation, and a clear update count.
- Add **Archive** support that reuses an archive-role or existing `Archive` folder in Stalwart and creates a role-`archive` mailbox via `Mailbox/set` on first use.
- Add **Spam / Not spam** actions:
  - **Mark spam** moves the message to Stalwart's Junk mailbox and sets `$junk` while clearing `$notjunk`.
  - **Not spam** moves the message to Inbox and sets `$notjunk` while clearing `$junk`.
  - These folder moves and keywords feed Stalwart's native spam/ham classification when its spam classifier is enabled; Dmail does not maintain a separate model.
- Add webmail multi-select controls: per-message checkboxes, select-all on the current page, selected count, clear selection, and a bulk action toolbar for mark read/unread, star/unstar, archive, move, spam/not spam, and delete; permanent deletion is used automatically for messages already in Trash, with two-step confirmation for bulk delete.
- Add reader actions for **Archive** and **Mark spam / Not spam** alongside Reply/Reply all/Forward.
- Add unit tests for bulk ID normalization/keyword patches and integration tests for all bulk actions, CSRF, invalid/oversized/unknown IDs, move/archive target validation, Archive auto-creation without duplicates, spam/not-spam keywords and folders, mixed Trash/permanent delete, and unauthenticated rejection.
- Validate bulk webmail actions end-to-end in headless Chrome against live Stalwart v1.3.2: select all/clear, mark read, star, archive (creating the Archive folder), reader Mark spam, bulk move, reader Not spam, bulk Mark spam, move to Trash, permanent delete from Trash, and bulk Not spam; verify final folder contents, read/star flags, `$junk`/`$notjunk` keywords, and clean browser console.

## [0.3.0-alpha.5] - 2026-12-28

### Added

- Add rich-text and plain-text compose modes in `/mail`: a contenteditable editor with a formatting toolbar (bold, italic, underline, bulleted/numbered lists, links, clear formatting), mode switching that carries the message text between rich and plain views, and plain-text fallback generation on the server.
- Add automatic draft saving backed by Stalwart's Drafts mailbox: `POST /api/v1/mail/drafts` creates or replaces a draft as a raw MIME message imported into Drafts with `$draft`/`$seen`, and `DELETE /api/v1/mail/drafts/{id}` removes a draft; the compose form debounces saves, shows saving/saved/error status, flushes pending changes on close, and supports discard with two-step confirmation.
- Add draft reopening from the Drafts folder: message summaries expose `is_draft`, the list shows a **Draft** badge, and selecting a draft loads its recipients (including Bcc), subject, text/HTML body, and attachments back into the composer.
- Add attachment reuse for drafts and sends through `blob_id` references in addition to inline base64 uploads, so saved draft attachments survive reloads and later autosaves without re-uploading file bytes from the browser.
- Add `html_body` and `draft_id` support to `POST /api/v1/mail/messages`: rich messages are uploaded as `multipart/alternative` (with `multipart/mixed` when attachments are present), HTML is sanitized with `ammonia` before storage/sending, Bcc recipients stay in the submission envelope instead of message headers, and a successfully sent draft is destroyed.
- Add **Reply all** and **Forward** compose prefills with recipient deduplication and self-exclusion for Reply all, forwarded-message headers, and quoted text.
- Add unit tests for HTML sanitization, plain-text fallback extraction, alternative MIME generation, Bcc draft headers, and draft flags; integration tests for rich draft create/update/delete, attachment blob reuse, draft validation, CSRF, send cleanup, envelope recipients, and HTML sanitization.
- Validate the rich compose and draft workflow end-to-end in headless Chrome against live Stalwart v1.3.2: formatted draft autosave, reload/reopen with attachment, draft send and removal from Drafts, Sent copy, discard flow, Reply all/Forward prefills, and plain/rich mode switching; verify the recipient receives both text and HTML alternatives plus the attachment.

### Changed

- Update webmail compose to save drafts automatically to Stalwart instead of keeping compose state only in the browser, and render HTML alternatives in the recipient mailbox for rich messages.
- Sanitize draft HTML bodies returned for composing before inserting them into the editor.
- Add the `ammonia` crate for HTML sanitization.

## [0.3.0-alpha.4] - 2026-12-27

### Added

- Add per-mailbox simple Sieve filters (`mailbox_filters` table and `GET`/`POST /api/v1/mail/filters`, `PATCH`/`DELETE /api/v1/mail/filters/{id}`): optional name, enabled toggle, From/To/Subject/Body `contains` conditions, actions `move` (validated destination folder), `mark_read`, `star`, and `delete`; up to 20 filters per mailbox with input validation and audit entries (`mail.filter_created/updated/deleted`).
- Add backend Sieve compiler that escapes strings, generates valid `require` declarations, combines conditions with `allof`, applies actions and `stop`, and syncs the result to Stalwart by uploading an `application/sieve` blob and creating/updating and activating the `dmail-filters` script via `SieveScript/set`.
- Add per-mailbox vacation auto-reply settings (`mailbox_vacation` table and `GET`/`PATCH /api/v1/mail/vacation`) stored in Dmail and compiled into the same active `dmail-filters` script using the Sieve `vacation` action with `Precedence` and `Auto-Submitted` guards. This keeps filters and vacation working together without competing active scripts or Stalwart's managed vacation script.
- Add account UI cards for **Vacation auto-reply** (enable toggle, subject, message, save) and **Mail filters** (name, field, contains value, action, destination folder, filter list with enable/disable and two-step delete, and a note that Dmail manages and activates the `dmail-filters` Sieve script).
- Add unit tests for Sieve generation/escaping/action mapping/validation and integration tests for filter CRUD, target folder validation, script activation/content updates, vacation persistence/validation, transaction rollback behavior, audit logging, and CSRF enforcement.
- Validate filters and vacation end-to-end against live Stalwart v1.3.2: save vacation + filter in the browser, confirm `dmail-filters` is active and compiles, send mail from a second mailbox and verify it is moved to Junk Mail by the filter while the sender receives the vacation auto-reply.

### Changed

- Mailbox vacation settings are compiled by Dmail into the active Sieve script instead of using Stalwart's `VacationResponse` managed script, which otherwise deactivates custom filters when enabled.

## [0.3.0-alpha.3] - 2026-12-27

### Added

- Add per-mailbox preferences (`mailbox_preferences` table and `GET`/`PATCH /api/v1/mail/preferences`): theme (`system`, `light`, `dark`), language (`en`), optional IANA timezone, and optional email signature, with validation, audit logging (`mail.preferences_updated`), and defaults.
- Add preferences UI in `/account` with theme, timezone, and signature controls; theme applies across Dmail pages via a class-based dark mode variant and localStorage initialization; webmail dates use the selected timezone, and new messages/replies include the saved signature.
- Add webmail attachment upload in compose: up to 10 files and 10 MB total, client-side size/type checks, base64 upload in the send request, remove-before-send chips, and a no-antivirus warning.
- Add backend attachment pipeline: base64 decoding and validation, safe MIME `multipart/mixed` generation with RFC 2047 headers and RFC 2231 filenames, text body and attachments base64-encoded, Bcc recipients carried in the explicit submission envelope without a Bcc header, blob upload via JMAP `/jmap/upload/`, `Email/import` into Drafts, submission, Sent move, and draft cleanup on failure.
- Add a dedicated 20 MB body limit for `POST /api/v1/mail/messages` while keeping the 16 KB default for other API routes.
- Add unit tests for MIME generation, RFC 2047 subject encoding, attachment filename/content-type sanitization; integration tests for preferences validation/defaults/persistence/audit, attachment validation, and the larger send-route body limit.
- Validate preferences and attachments end-to-end in headless Chrome against live Stalwart v1.3.2: saving dark theme/timezone/signature, dark class persistence, signature prefill, file attachment upload, Sent/Inbox delivery, attachment download content, and clean browser console.

### Changed

- Update Tailwind dark-mode handling to a class variant with early theme initialization in `app.html`; existing pages now respect the saved `system`/`light`/`dark` theme preference.
- Extend webmail compose and API types with attachment upload payloads and add preferences types/helpers to the web client.

## [0.3.0-alpha.2] - 2026-12-27

### Added

- Add per-user JMAP mail client (`UserJmap`) authenticated with each mailbox session's short-lived Stalwart app password, supporting mailbox folders, email queries, message retrieval, sending, actions, and attachment downloads.
- Add webmail BFF endpoints under `/api/v1/mail`: `GET /folders`, `GET /messages` (mailbox filter, text search, pagination and total), `POST /messages` (compose/send through JMAP `Email/set` + `EmailSubmission/set` with Drafts-to-Sent handling and cleanup on submission failure), `GET`/`PATCH`/`DELETE /messages/{id}` (detail, read/flag/move, move-to-Trash then permanent delete), and `GET /attachments/{blob_id}` with a 25 MB download limit and sanitized filenames.
- Add webmail UI at `/mail`: folder navigation with unread counts, message list with sender/subject/preview/date/unread/star/attachment indicators, pagination, search, message reader, Reply prefill, Compose form with To/Cc/Bcc/Subject/body validation, read/unread, star, move across folders, Trash and permanent delete with confirmation, and attachment download links with a no-antivirus warning.
- Render HTML email in a sandboxed iframe without script or same-origin permissions and with a CSP that blocks remote images by default; add an explicit "Load remote images" control.
- Add webmail links from the mailbox account portal and update the landing page with mailbox sign-in and webmail status.
- Add integration tests for webmail folders, message listing/search/pagination validation, message detail (plain text, HTML, attachments), read/flag/move actions, compose/send validation and Drafts-to-Sent handling, Trash/permanent delete, CSRF enforcement, and unauthenticated rejection, plus unit tests for recipient parsing, address parsing, attachment filename sanitization, message summaries, and body part extraction.
- Validate webmail end-to-end in headless Chrome against live Stalwart v1.3.2: open webmail from the account portal, folder/list display, search, read message, compose and send to self, verify arrival in Inbox and Sent, move to Trash, permanent delete, move across folders, star/unstar, HTML message rendering in a sandboxed iframe, blocked remote tracker image, blocked script, and attachment download.

### Changed

- Extend the mailbox session context with the encrypted app-password credential required by the per-user JMAP client.

## [0.3.0-alpha.1] - 2026-12-27

### Added

- Add mailbox user authentication under `/api/v1/mail/auth`: password verification against Stalwart's authenticated `/jmap/session` endpoint, separate `dmail_mail_session`/`dmail_mail_csrf` cookies, CSRF enforcement, 12-hour sessions with 30-minute idle timeout, and per-email login lockout (5 failures / 15 minutes) with audit logging.
- Add app-password-backed web sessions: each verified mailbox session receives a short-lived Stalwart `AppPassword` via `x:AppPassword/set` with the request-level `accountId`, stored encrypted in Dmail SQLite using `DMAIL_MASTER_KEY`; raw mailbox passwords are never stored, and app passwords are revoked on logout and password change.
- Add Dmail web TOTP for mailbox sign-ins: encrypted TOTP secret storage, QR/manual setup, replay-protected verification, ten single-use hashed recovery codes, recovery-code login, disable with current code or recovery code, and separate `/api/v1/mail/auth/totp` verification step.
- Add mailbox self-service account API: `GET`/`PATCH /api/v1/mail/account` (profile, display name, quota usage, TOTP status), `POST /api/v1/mail/account/password` (current-password verification, new password policy, Stalwart password update, web-session revocation), TOTP setup/enable/disable endpoints, and app-password list/create/revoke endpoints with password labels, optional 1–365 day expiry, one-time secret display, reserved internal labels, and protection against revoking the current web-session credential.
- Add Stalwart client support for user password verification, mailbox lookup/update by account id, app-password create/list/delete, `get_mailbox`, and mailbox app-password quota maintenance; new mailboxes now receive a high `maxAppPasswords` quota and existing mailboxes are raised on demand.
- Add self-service UI at `/account/login` and `/account`: mailbox sign-in and TOTP/recovery-code verification, display-name editing, quota usage, password change with re-login, TOTP setup with QR and recovery-code handoff, enable/disable controls, app-password creation with one-time secret and copy, expiry selection, and two-step revocation.
- Add mailbox sign-in entry point and admin sign-in button on the landing page, plus mailbox audit event labels and actor classification in the admin audit view.
- Add integration tests for mailbox login, sessions, profile, app passwords (including internal credential filtering and current-session protection), TOTP setup/enable/replay/recovery/disable, password change and session revocation, audit logging without secret leakage, and login rate limiting.
- Validate the mailbox account portal end-to-end in headless Chrome against live Stalwart v1.3.2: login, quota display, display-name update, app-password creation (verified against Stalwart Basic auth) and revocation, TOTP setup, TOTP login, password change with forced re-login, recovery-code login, TOTP disable, and clean browser console.

### Changed

- Update API helper to support a configurable CSRF cookie name so mailbox and administrator sessions remain isolated in the same browser.
- Mailbox login/logout endpoints are separate from administrator authentication and use different cookie names.

## [0.2.0-alpha.1] - 2026-12-26

### Added

- Add superadmin-only outbound delivery settings (`GET`/`PUT /api/v1/admin/outbound`) with direct MX delivery or an authenticated SMTP relay, TLS mode selection (STARTTLS or implicit TLS), validation, CSRF enforcement, encrypted relay passwords in SQLite, audit logging, and automatic Stalwart route/strategy updates.
- Add `POST /api/v1/admin/outbound/test`: a real SMTP relay connectivity test that resolves the relay, verifies the TLS certificate chain against system CAs, optionally authenticates with AUTH PLAIN or AUTH LOGIN, returns actionable failures, and never exposes the relay password or auth payloads.
- Add Stalwart outbound management through `x:MtaRoute/set` (`dmail-relay` route), `x:MtaOutboundStrategy/set` (local delivery stays local, remote mail uses `dmail-relay` or `mx`), and `x:Action/set` `ReloadSettings` so changes apply immediately without restarting Stalwart.
- Add outbound relay UI for superadmins in the admin console with delivery mode selection, relay host/port/TLS/username/password fields, stored-password indicator, test result feedback, and saved-state refresh.
- Add mail queue API under `/api/v1/admin/queue`: paginated listing with search, safe recipient status and delivery-error summaries, retry (`POST /api/v1/admin/queue/{id}/retry`) including permanent-failure reset, and delete (`DELETE /api/v1/admin/queue/{id}`), with CSRF enforcement and audit entries (`queue.message_retried`, `queue.message_deleted`).
- Add mail queue UI with refresh, sender/recipient search, recipient status badges, attempt counts, next-attempt times, safe error details, retry, and two-step delete confirmation.
- Add log search (`GET /api/v1/admin/logs`) backed by Stalwart's `x:Log/query`/`x:Log/get` with text search, level filtering, a 100-entry cap, input validation, sanitized details, and an explicit `logs_unavailable` error when no readable Log tracer is configured.
- Add server and delivery logs UI with text search, level filter, level badges, event names, timestamps, and safe details.
- Upgrade Dmail Doctor's `relay.connectivity` check to decrypt the stored relay password (when needed) and run the real relay connectivity test, with secret-free errors and remediation; update `dmail doctor` output accordingly.
- Extend the Docker Compose setup script to create the missing Stalwart `submission` (587) and `imap` (143) listeners, create the `/var/lib/stalwart/logs` directory, configure a persistent `Log` tracer inside the Stalwart data volume, and restart Stalwart when listener or logging settings change.
- Add automated tests for outbound settings (validation, encryption/preservation, Stalwart route/strategy updates, reload action, audit, superadmin restriction, CSRF), relay failure reporting, queue search/retry/delete, log search/filtering/validation, and Doctor relay failure without secret leakage.
- Validate outbound settings and a real TLS/AUTH relay test (STARTTLS and implicit modes), immediate Stalwart `ReloadSettings`, SMTP submission queueing, queue retry/delete, log search/level filtering, Doctor relay checks, and the `dmail doctor` CLI end-to-end in a browser against live Stalwart v1.3.2 and in the Docker Compose stack; verify `scripts/setup.sh` from an empty state creates working 587/143 listeners and persistent log files and remains idempotent on re-run.

### Changed

- `scripts/setup.sh` now persists `DMAIL_MAIL_HOSTNAME`, `DMAIL_PRIMARY_DOMAIN`, and `DMAIL_DOCTOR_DNS_SERVER`, and configures Stalwart listeners and logging so ports 587/143 and the log viewer work out of the box on the Docker Compose stack.
- Dmail Doctor and the admin console now report real relay connectivity instead of a skipped placeholder.

## [0.1.0-alpha.2] - 2026-12-25

### Added

- Add the Dmail brand mark (`assets/brand/dmail-mark.svg`), combining the letter "D" with an envelope.
- Add an English README describing the project, planned scope, architecture, and status.
- Add the English installation guide (`docs/INSTALL.md`) with preflight checks, DNS requirements, CloudPanel and generic Docker paths, and update guidance.
- Add this English changelog and the changelog policy.
- Add the initial Rust/Axum server foundation with `/healthz` and `/api/v1/meta` endpoints, SPA static-file serving via `DMAIL_WEB_DIR`, and HTTP tests.
- Add the initial SvelteKit, TypeScript, and Tailwind CSS web client with a Dmail landing page, live control-plane status, and static SPA build output.
- Add SQLite persistence with embedded migrations for panel state, admins, and audit logs.
- Add the first-run setup API (`GET /api/v1/setup/status`, `POST /api/v1/setup`) with one-time setup-token enforcement, Argon2id password hashing, atomic setup completion, an audit entry, and integration tests.
- Add admin authentication under `/api/v1/auth`: password login, mandatory TOTP enrollment/verification with replay protection, encrypted TOTP secrets, single-use hashed recovery codes, 12-hour sessions with a 30-minute idle timeout, hashed session tokens, `HttpOnly`/`Secure`/`SameSite` cookies, double-submit CSRF protection, account lockout after repeated failures, single-session and all-session logout, and audit logging.
- Add required `DMAIL_MASTER_KEY` configuration and `DMAIL_COOKIE_SECURE` for local HTTP development.
- Add web client screens for first-run setup (`/setup`), password sign-in (`/login`), TOTP enrollment and verification (`/login/totp`) with QR code and recovery-code handoff, and an authenticated admin landing page (`/admin`) with sign-out and sign-out-all actions.
- Add a shared browser API helper with JSON error handling, same-origin credentials, and automatic `X-CSRF-Token` header support, plus a landing-page sign-in link.
- Add a verified-session admin extractor and protected admin API: `GET /api/v1/admin/overview`, `GET /api/v1/admin/audit-logs` with pagination and clamped limits, and superadmin-only `GET`/`POST /api/v1/admin/admins` with shared credential validation, Argon2id hashing, duplicate-email protection, and audit entries.
- Expand the admin console with system overview cards, recent security activity, an administrator directory with TOTP status, and a superadmin-only add-administrator form; regular admins cannot manage administrator accounts.
- Add an official Stalwart JMAP management client for listing and creating domains, with architecture/credential validation, redirect blocking, request timeouts, strict response parsing, safe error mapping, and domain-name normalization.
- Add `GET`/`POST /api/v1/admin/domains` with CSRF enforcement, domain-creation audit logs, `503 stalwart_not_configured` handling, and a `stalwart_configured` flag in the admin overview.
- Add a Domains section to the admin console for adding and listing Stalwart domains, plus a Stalwart engine status card; verified end-to-end against a local JMAP stub.
- Extend the Stalwart client with mailbox listing and creation (`x:Account/query/get/set`), excluding administrator and group accounts, with local-part normalization, password rules, quota bounds (default 1024 MB, maximum 102400 MB), and safe error mapping.
- Add `GET`/`POST /api/v1/admin/mailboxes` with CSRF enforcement, audit logging as `mailbox.created`, and a Mailboxes section in the admin console for creating mailboxes and viewing storage usage.
- Include each domain's Stalwart-generated DNS zone file in the domain list and add an expandable DNS records view with a copy button in the admin console.
- Add `PATCH`/`DELETE /api/v1/admin/mailboxes/{id}` for password reset, quota changes, suspend/activate, and deletion, with CSRF enforcement, validation, Stalwart JMAP patch semantics, audit entries (`mailbox.updated`, `mailbox.deleted`), and safe handling of administrator accounts.
- Add a per-mailbox Manage panel in the admin console for resetting passwords, updating quotas, suspending/reactivating mailboxes, and deleting with explicit confirmation.
- Verify domain creation, DNS record display, mailbox creation, password reset, quota update, suspend/activate, deletion, and administrator-role restrictions end-to-end in a real browser against a live local Stalwart v1.3.2 server using a management API key.
- Add a multi-stage `Dockerfile` (SvelteKit static build, Rust release build on `rust:1.100.1-bookworm`, non-root Debian slim runtime with health check) and `.dockerignore`.
- Add a two-service `compose.yaml` with pinned `stalwartlabs/stalwart:v1.3.2`, loopback-only HTTP administration ports, configurable public mail ports, persistent volumes, health checks, and `.env.example`.
- Treat an empty `DMAIL_STALWART_TOKEN` as integration-disabled so Compose can boot before Stalwart is bootstrapped; only a token without a URL is a configuration error.
- Validate the full Docker Compose stack on rootless Docker 29.1.3: image build, Stalwart bootstrap, API key creation, full browser flow, and mailbox lifecycle. Measured idle memory: ~157 MiB Stalwart + ~82 MiB Dmail.
- Add `scripts/setup.sh`: generates `.env` secrets, starts Stalwart, bootstraps it through JMAP, stores the Stalwart admin credential privately, creates a Dmail API key, updates `.env`, and builds/starts Dmail with health checks; safe to re-run and supports environment overrides for hostname, domain, ports, env file, secrets directory, and Compose project name.
- Validate `scripts/setup.sh` from an empty state through the Compose stack: bootstrap, setup token, TOTP, domain creation, DNS records, mailbox lifecycle, second administrator, and idle memory (~141 MiB Stalwart + ~82 MiB Dmail), with shellcheck and clean browser console.
- Add mailbox aliases (single destination) and mailing lists (multi-recipient distribution groups) through Stalwart's JMAP management API, including add/remove alias, list create/update/delete, address normalization, recipient validation, duplicate protection, CSRF enforcement, and audit entries.
- Add per-domain catch-all address management through `PATCH /api/v1/admin/domains/{id}/catch-all` with set and clear support, email validation, and audit logging; only one catch-all is stored per domain by Stalwart.
- Expand the admin console with catch-all controls in the Domains table, alias management inside the mailbox Manage panel, a mailing lists section for distribution groups, and a Dmail Doctor panel with status summary, remediation hints, and copy-report support.
- Add Dmail Doctor backend (`GET /api/v1/admin/doctor`) and CLI (`dmail doctor [--json]`): checks Dmail version/database, Stalwart management API, clock skew, resolver configuration, per-domain MX/SPF/DMARC/DKIM, mail hostname A/AAAA, IPv4/IPv6 PTR, standard mail ports, TLS certificate expiry, disk, memory, and relay status; DNS lookups and connections are bounded by timeouts and reports never contain secrets.
- Add environment settings `DMAIL_MAIL_HOSTNAME` and optional `DMAIL_DOCTOR_DNS_SERVER` for Doctor checks, persisted by `scripts/setup.sh` and passed through `compose.yaml`; the Docker runtime includes `openssl` and the `dmail` CLI binary.
- Validate the new admin workflows and Dmail Doctor end-to-end in a real browser against a live local Stalwart v1.3.2 server and against the Docker Compose stack on rootless Docker 29.1.3, including the `dmail doctor` CLI inside the Dmail container.
- Add `scripts/preflight.sh` for checking Docker, Compose, mail ports, time sync, disk, and network before installation.
- Add repository trust files: security policy, contribution guide, code of conduct, issue and pull request templates, Dependabot configuration, and CI checks.

### Changed

- Rename the project from Buffalo Mail Server to Dmail during pre-alpha.
- Move the public repository to `danar112/Dmail-mail-server`.

[Unreleased]: https://github.com/danar112/Dmail-mail-server/compare/v0.4.0-alpha.12...HEAD
[0.4.0-alpha.12]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.12
[0.4.0-alpha.11]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.11
[0.4.0-alpha.10]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.10
[0.4.0-alpha.9]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.9
[0.4.0-alpha.8]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.8
[0.4.0-alpha.7]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.7
[0.4.0-alpha.6]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.6
[0.4.0-alpha.5]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.5
[0.4.0-alpha.4]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.4
[0.4.0-alpha.3]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.3
[0.4.0-alpha.2]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.2
[0.4.0-alpha.1]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.1
[0.3.0-alpha.10]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.10
[0.3.0-alpha.9]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.9
[0.3.0-alpha.8]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.8
[0.3.0-alpha.7]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.7
[0.3.0-alpha.6]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.6
[0.3.0-alpha.5]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.5
[0.3.0-alpha.4]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.4
[0.3.0-alpha.3]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.3
[0.3.0-alpha.2]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.2
[0.3.0-alpha.1]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.3.0-alpha.1
[0.2.0-alpha.1]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.2.0-alpha.1
[0.1.0-alpha.2]: https://github.com/danar112/Dmail-mail-server/releases/tag/v0.1.0-alpha.2
