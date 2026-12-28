# Dmail Update Center and release verification

> [!NOTE]
> `0.4.0-alpha.10` implements the Update Center: stable-release checks,
> policy/history, signed release-manifest verification, the updater Unix-socket
> client, CLI commands, and manual fallback instructions. The host-side
> `dmail-updater` executor (Docker pull/backup/restart/healthcheck/rollback),
> systemd unit installation, CI release-signing key, and registry image
> publishing are planned for the next pre-release. Until then, production
> updates remain manual and the Apply endpoint reports `updater_unavailable`
> unless a host updater implements the narrow socket protocol below.

## What is available now

- **Automatic and manual stable-release checks:** enabled by default every 6
  hours (configurable 1–168 hours, or disabled), plus **Check for updates now**
  in `/admin` → **Updates** and `dmail update check`.
- **Stable-only filtering:** only non-draft, non-prerelease GitHub releases with
  strict `vMAJOR.MINOR.PATCH` (stable SemVer) tags newer than the running
  version are candidates. A service worker checks the official repository
  (`danar112/Dmail-mail-server`) only.
- **GitHub API hygiene:** requests send an `ETag` / `If-None-Match` cache and
  handle `304 Not Modified`. On `403`/`429` rate limits Dmail stores a
  `Retry-After` or `X-RateLimit-Reset` backoff (default 15 minutes, capped at
  24 hours), skips automatic checks while backed off, and returns HTTP 429
  `update_rate_limited` for manual checks during backoff. Network/API failures
  only update the last-check status/error and never take down mail or Dmail.
- **Response parsing:** JSON responses are bounded (1 MiB for release metadata,
  64 KiB for manifest, 512 bytes for checksum, 1 KiB for signature), have
  timeouts, and release notes are stored as sanitized plain text truncated to
  12,000 characters and rendered as escaped text in the admin UI; no HTML from
  release notes is executed.
- **Signed release manifest verification:** before a release is marked
  eligible, Dmail downloads `release.json`, `release.json.sha256`, and
  `release.json.sig` from the GitHub release assets, checks the SHA-256 checksum,
  verifies the Ed25519 signature over the exact manifest bytes with the pinned
  public key, validates the manifest schema, and checks compatibility. No
  scripts or executables from release assets are ever executed.
- **Update policy:** superadmins can set notify-only (default) or opt-in
  auto-apply mode, check interval, and a daily UTC maintenance window (which may
  cross midnight). Auto-apply requests one update per eligible version and only
  during the maintenance window when an updater is available.
- **Updates page and banner:** `/admin` (readable by verified admins;
  mutations/policy/triggering restricted to superadmins) shows running version,
  latest stable release, publish date, release notes link/plain text,
  verified manifest details, last check status/error/backoff, updater status,
  policy, manual instructions when required, and update history.
  New versions show a dismissible banner for all admins; the `update.available`
  notification is delivered once per version through configured failure
  notification channels. Dismissing the banner records
  `banner_dismissed_version`; a newer version shows the banner again.
- **Update history and audits:** `update_runs` records requested update runs
  (from/to version, trigger, status, image digest, verified manifest,
  signature/rollback flags, duration, error). Audit actions include
  `update.policy_updated`, `update.checked`, `update.apply_requested`,
  `update.apply_blocked`, and `update.banner_dismissed`.
- **CLI:**
  - `dmail update status [--json]` — policy, cached release, updater status,
    manual instructions, and recent runs.
  - `dmail update check [--json]` — perform a GitHub check now (same state
    update as the UI; exits non-zero for error/rate-limited outcomes).
  - `dmail update apply [--json]` — request a verified update via the host
    updater socket; reports a manual fallback error when unavailable.
- **Manual fallback:** whenever no update is eligible, `dmail-updater` is
  unavailable, or a release is manual-only (major version, `auto_update_safe:
  false`, non-reversible migrations, Stalwart engine change, invalid/missing
  manifest/signature), the panel shows step-by-step manual update instructions
  and the Apply button stays disabled or fails without attempting installation.

## API summary

| Method | Path | Access | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/admin/updates` | Any verified admin | Dashboard (policy, state, latest release, updater status, manual instructions, runs) |
| `PUT` | `/api/v1/admin/updates` | Superadmin + CSRF | Save policy (`enabled`, `mode`, `check_interval_hours`, `maintenance_start_hour`, `maintenance_end_hour`) |
| `POST` | `/api/v1/admin/updates/check` | Superadmin + CSRF | Check GitHub now |
| `POST` | `/api/v1/admin/updates/apply` | Superadmin + CSRF | Request update via updater socket |
| `POST` | `/api/v1/admin/updates/dismiss` | Superadmin + CSRF | Dismiss banner for the current latest version |

Policy defaults: `enabled=true`, `mode="notify_only"`,
`check_interval_hours=6`, maintenance `03:00–05:00 UTC`. Start and end hours
must differ and be `0–23`.

## Release manifest schema

Every stable release eligible for updater-managed installation must attach
three assets to the GitHub Release:

- `release.json` — UTF-8 JSON manifest in the schema below;
- `release.json.sha256` — lowercase SHA-256 hex digest of the exact
  `release.json` bytes (optional trailing filename like `  release.json` is
  accepted);
- `release.json.sig` — base64-encoded raw Ed25519 signature (64 bytes) over the
  exact `release.json` bytes, signed by the Dmail release-signing key.

Example `release.json`:

```json
{
  "schema_version": 1,
  "product": "dmail",
  "version": "0.4.0",
  "tag": "v0.4.0",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "image": "ghcr.io/danar112/dmail-mail-server",
  "image_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "min_updater_version": "0.4.0-alpha.10",
  "compose_schema": 1,
  "stalwart": {
    "version": "1.3.2",
    "image": "stalwartlabs/stalwart:v1.3.2",
    "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "auto_update_safe": true,
  "migration_reversible": true
}
```

Validation rules:

- Unknown fields are rejected (`schema_version` gates future changes).
- `schema_version` must be `1`, `product` must be `dmail`, and `version`/`tag`
  must match the candidate release and each other.
- `commit` is 40 hex characters; `image` is a valid image reference without
  `@`; `image_digest` and `stalwart.digest` are `sha256:` plus 64 lowercase hex
  characters.
- `min_updater_version` is valid SemVer.
- `compose_schema` must equal the Compose schema understood by Dmail (`1`).
- `stalwart.version` must equal the supported engine version (`1.3.2` in this
  release); a different engine version requires a manual engine upgrade.
- `auto_update_safe` and `migration_reversible` must both be `true` for an
  updater-managed install. A false flag or a major-version change marks the
  release manual-only and shows manual instructions.

The update-verification public key is pinned in the Dmail source (a
pre-release placeholder key is committed for `0.4.0-alpha.10`; the production
release-signing key will be pinned with the CI signing workflow before stable
releases). `DMAIL_UPDATE_PUBLIC_KEY_HEX`, `DMAIL_UPDATE_GITHUB_API_BASE`, and
`DMAIL_UPDATER_SOCKET` exist for local testing and packaged deployments; leave
them unset in normal deployments. The official repository path is not
configurable.

## Host-side `dmail-updater` socket protocol

Dmail never mounts or talks to the Docker socket. When a host-side updater is
installed, it listens on a narrow Unix socket (default
`/run/dmail-updater/updater.sock`, override `DMAIL_UPDATER_SOCKET`) and speaks
newline-delimited JSON with a 2-second client timeout and protocol version `1`.
Every request is re-verified by the updater; Dmail's cached verification is
only a UX/eligibility check.

1. Status request:

   ```json
   {"command":"status"}
   ```

   Response:

   ```json
   {
     "ok": true,
     "service": "dmail-updater",
     "protocol": 1,
     "version": "0.4.0-alpha.10",
     "busy": false
   }
   ```

   Dmail marks the updater available only when `ok`, service, and protocol
   match. The updater version must satisfy the manifest's
   `min_updater_version`.

2. Apply request:

   ```json
   {
     "command": "apply",
     "protocol": 1,
     "version": "0.4.0",
     "tag": "v0.4.0",
     "image": "ghcr.io/danar112/dmail-mail-server",
     "image_digest": "sha256:...",
     "commit": "0123456789abcdef0123456789abcdef01234567",
     "manifest_url": "https://github.com/.../release.json",
     "manifest_sha256_url": "https://github.com/.../release.json.sha256",
     "manifest_signature_url": "https://github.com/.../release.json.sig",
     "release_url": "https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0",
     "requested_by": "manual"
   }
   ```

   The updater must independently fetch the official release assets, verify
   the manifest/checksum/signature/digest/eligibility, acquire a single-flight
   lock, and execute the documented sequence: pre-update SQLite/config backup,
   pull pinned image digest, restart Dmail, healthcheck `/healthz` plus version
   verification, and rollback on failure. It responds with
   `{"ok":true,"accepted":true}` or `{"ok":false,"message":"..."}`. Accepted
   requests create an `update_runs` row with status `requested`; completion
   reporting/rollback result sync is part of the upcoming host-updater
   milestone.

Note: the current `apply` request only includes the verified manifest asset
URLs from the release metadata. The host updater is expected to construct/check
the release/tag identity and pinned verification key itself, not trust the
incoming payload blindly.

## CLI environment

- `DMAIL_DATABASE_PATH` — Dmail SQLite database (default `data/dmail.db`).
- `DMAIL_UPDATER_SOCKET` — updater Unix socket path.
- `DMAIL_UPDATE_GITHUB_API_BASE` — API base override for local testing only.
- `DMAIL_UPDATE_PUBLIC_KEY_HEX` — 32-byte Ed25519 public key hex override for
  local testing only.

Example local verification (live browser + fake GitHub + fake updater) was
performed during development with the `scripts`/browser workflow; automated
integration tests cover ETag/304, checksum/signature rejection, manual-only
rules, rate-limit backoff, network failures, permission checks, notification
once-per-version, auto-apply scheduler deduplication, updater protocol, and
apply history.
