# ADR 0005: Separate Stalwart/SQLite backups, encrypted secrets, and CLI restore

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

Dmail's panel state (admins, domains, labels, policies, encrypted credentials)
is stored in SQLite, while mail data and DKIM/DNS state live in Stalwart's data
store. Backups must be consistent, obey retention, support local and
S3-compatible storage, protect credentials at rest, and provide a documented
restore path including pre-update rollback.

## Decision

- Use **separate native backups**: Stalwart native data-store backup through
  its API and Dmail SQLite snapshot via `VACUUM INTO` (consistent online
  snapshot). Write to a shared local volume (`/backups/stalwart`,
  `/backups/dmail`) or upload to an S3-compatible bucket with configurable
  prefix/region/endpoint.
- Schedule runs from Dmail (default every 6 hours) with single-flight locking,
  retention pruning of the newest successful runs, history/status/size/duration,
  and audit entries. Notify on failure via the failure-notification system.
- Encrypt S3 secret keys, relay passwords, webhook signing secrets, notification
  secrets, TOTP seeds, and web-session app passwords in SQLite with
  ChaCha20-Poly1305 using `DMAIL_MASTER_KEY`. API responses expose only
  `*_set` flags, never stored secrets.
- Provide restore as explicit CLI operations:
  `dmail backup restore-sqlite --from PATH --force` plus
  `dmail backup snapshot-sqlite`, and documented Stalwart native restore
  commands. The host updater automatically snapshots SQLite, `.env`, and
  Stalwart `config.json` before an update and restores the SQLite snapshot on
  rollback.
- Keep restore/verify drills documented and tested locally; true full disaster
  restore on a clean host and optional client-side backup encryption remain
  follow-ups before stable release.

## Consequences

- Positive: mail data and panel data each use their native consistent backup
  mechanism; S3 credentials never returned to the UI; updater rollback has a
  SQLite snapshot + previous image.
- Positive: local and S3-compatible targets use the same schedule/history
  model; no direct Stalwart database access is needed.
- Negative: restoring requires separate steps for Stalwart data, SQLite, and
  `.env`/config; operators must read the runbook.
- Negative: backups are not end-to-end encrypted client-side yet; volume or
  bucket access exposes contents.
- Negative: changing/losing `DMAIL_MASTER_KEY` makes encrypted columns
  unreadable; operators must back up the key separately.

## Alternatives considered

- **Single database dump including Stalwart:** rejected; Stalwart data/blobs
  are not in SQLite and API-native backup is safer.
- **Client-side encrypted backups now:** deferred to backup-hardening
  milestone; adds key-management UX and compatibility considerations.
- **UI restore button:** deferred; CLI restore with explicit force flag is
  safer and auditable for pre-1.0.
