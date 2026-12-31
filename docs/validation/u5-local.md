# U5 Local Validation — Backup, Restore, Update, and Certificates

- **Date:** 2026-12-31
- **Dmail version:** `0.4.0-alpha.34` (validated on the built local image; Stalwart `v1.3.2`)
- **Environment:** Local rootless Docker Compose, Linux Mint 27 x86_64, loopback test ports; no external S3/network uploads were used
- **Command:** `PYTHONDONTWRITEBYTECODE=1 ./scripts/u5_validation.py --env-file <temp-env> --project <project>`
- **Result:** **PASS — 20/20 checks** (generated passwords/TOTP secrets/recovery codes/private keys stayed in memory or temporary dirs and were not printed)

## Verified flow

1. Fresh setup created a superadmin with TOTP + recovery codes; Stalwart-dependent admin API readiness through Dmail was confirmed; then test domain `u5.example.test` and mailbox `u5-user@u5.example.test` were created as restore markers.
2. Default backup settings were local target enabled, 6-hour schedule, retention 28, with `next_run_at` computed; `PUT /api/v1/admin/backups` persisted a 1-hour schedule and retention 2.
3. Three manual backup runs succeeded with Stalwart + SQLite artifact names/sizes; retention=2 kept the two newest and pruned the first manual run after the third success. Audit entries `backup.settings_updated` and `backup.completed` were present.
4. `dmail backup verify --json` validated the SQLite snapshot and the 22-file Stalwart backup directory.
5. `dmail backup restore-sqlite` restored the snapshot into a clean `/tmp` database path; `dmail admin list --json` on that path found the expected administrator.
6. Real host-side `dmail-updater.py` was started against the stack with a 0666 Unix socket: socket `status` returned the expected version, Update Center reported `updater.available=true` with matching version, in-container `dmail update status --json` saw it, and stopping the updater made Update Center report `unavailable`.
7. `deploy-stalwart-cert.sh --if-changed --state-file ... --json` created the certificate, set it as default, reloaded TLS, and IMAPS served the new certificate fingerprint; state file mode was `0600`; a second run reported `skipped: true`; the Certbot deploy hook renewed the certificate and IMAPS served the replacement fingerprint. No private key was printed.
8. Clean full restore drill stopped/removed the test containers, removed the Stalwart/Dmail data volumes, restored the latest Stalwart backup into a fresh data volume and the SQLite snapshot into a fresh Dmail data volume, started the stack, logged in with the restored admin password + unused recovery code, and confirmed the restored domain and mailbox.

## Coverage notes

- S3-compatible upload/connection tests and client-side `DMENC1` encrypted backup restore are covered by deterministic Rust/Python tests; this local drill uses the default local target with no external S3 access.
- Scheduled backup timing is verified through persisted schedule settings, computed `next_run_at`, and automated scheduler tests; manual runs use the same pipeline.
- Update apply/rollback paths (pre-update backup, pinned pull, healthcheck, rollback on failed start/healthcheck, rollback failure reporting) are covered by the deterministic fake-Docker orchestration tests in `scripts/dmail_updater_test.py`; this live drill verifies the real updater service, Unix socket, Update Center detection, CLI status, and unavailable fallback.
- Real-server U5 validation (actual GitHub stable check, updater systemd install, restore on a clean VPS) remains pending as tracked in the PRD.
