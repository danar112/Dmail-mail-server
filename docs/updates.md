# Dmail Update Center and verified updates

> [!NOTE]
> `0.4.0-alpha.34` includes the host-side **`dmail-updater`** service
> (`scripts/dmail-updater.py`, installer `scripts/install-updater.sh`, example
> unit `deploy/dmail-updater.service`) alongside the Update Center: signed
> release verification, pre-update SQLite/config backup, pinned image pull,
> restart, healthcheck/version verification, automatic rollback, and result
> synchronization/notifications. The `.github/workflows/release.yml` release
> pipeline builds multi-architecture images to GHCR with SBOM/provenance
> attestations, signs `release.json` with the production Ed25519 key stored only
> in the `DMAIL_RELEASE_SIGNING_KEY` Actions secret, and uploads the signed
> manifest assets. Pre-release tags publish manual-only manifests; current
> published releases are all pre-releases, so real installations keep the
> manual fallback until a signed stable release exists.

## Stable-release dry run

Before announcing or installing a candidate stable release, run the read-only verifier from the repository checkout:

```bash
./scripts/verify_release.py --tag v1.0.0
```

It fetches the official GitHub release and its `release.json`, checksum, and Ed25519 signature, rejects drafts/pre-releases by default, verifies SHA-256 and the pinned production signature, validates the manifest schema/version/tag/compatibility (`auto_update_safe`, `migration_reversible`, supported Stalwart version, minimum updater version, official Dmail/Stalwart images), checks that the GHCR tag resolves to the manifest image digest, and confirms `linux/amd64` + `linux/arm64` platforms are present. It never pulls the image, modifies `.env`, or starts/restarts any container. Add `--json` for machine-readable output. To validate a manual-only pre-release artifact, use:

```bash
./scripts/verify_release.py --tag v0.4.0-alpha.34 --allow-prerelease
```

Override `--github-api-base`/`--registry-url`/`--public-key-hex` only for local test fixtures. The verifier shares manifest validation with `dmail-updater`; a stable dry-run passing means the release is auto-update eligible, while the actual host update still requires the signed updater service and opt-in policy.

## What is available now

- **Automatic and manual stable-release checks:** enabled by default every 6
  hours (configurable 1–168 hours, or disabled), plus **Check for updates now**
  in `/admin` → **Updates** and `dmail update check`.
- **Stable-only filtering:** only non-draft, non-prerelease GitHub releases with
  strict `vMAJOR.MINOR.PATCH` (stable SemVer) tags newer than the running
  version are candidates. Checks target only the official repository
  (`danar112/Dmail-mail-server`).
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
  scripts or executables from release assets are ever executed. The updater
  independently repeats this verification before making any change.
- **Update policy:** superadmins can set notify-only (default) or opt-in
  auto-apply mode, check interval, and a daily UTC maintenance window (which may
  cross midnight). Auto-apply requests one update per eligible version and only
  during the maintenance window when an updater is available.
- **Updates page and banner:** `/admin` (readable by verified admins;
  mutations/policy/triggering restricted to superadmins) shows running version,
  latest stable release, publish date, release notes link/plain text, verified
  manifest details, last check status/error/backoff, updater status/version,
  policy, manual instructions when required, and update history. New versions
  show a dismissible banner for all admins; `update.available` is delivered once
  per version through configured failure notification channels. Dismissing the
  banner records `banner_dismissed_version`; a newer version shows it again.
- **Host-side `dmail-updater` service:**
  - Only component that talks to Docker Engine for updates; the Dmail container
    only connects to the updater's narrow Unix socket bind-mounted read-only at
    `/run/dmail-updater` (`DMAIL_UPDATER_SOCKET`, default
    `/run/dmail-updater/updater.sock`, protocol 1, 2 s client timeout). Dmail
    never mounts the Docker socket.
  - Protocol commands: `status`, `apply`, and `run_status` (details below).
    Accepted `apply` requests are run single-flight in a background worker:
    independently verify the official release by tag (refetching from the
    configured GitHub API base, not trusting supplied URLs) → back up Dmail
    SQLite (`VACUUM INTO` via `dmail backup snapshot-sqlite`), `.env`, and
    Stalwart `config.json` under `/var/lib/dmail-updater/backups/` (0700/0600,
    retention default 10) → pull the pinned `image@sha256:...` digest → write
    `DMAIL_IMAGE` in `.env` → recreate the Dmail container with `--no-build
    --no-deps --force-recreate` → poll `/healthz` until the target version is
    reported.
  - On failure after changing `.env`, rollback restores the previous
    `DMAIL_IMAGE`, stops Dmail, restores the SQLite snapshot through the
    previous image (`dmail backup restore-sqlite --force`), recreates Dmail,
    and verifies the previous version's health once. Results record `success`,
    `failed`, or `rolled_back` plus duration, rollback flags, and a sanitized
    error; state is persisted in `/var/lib/dmail-updater/state.json` and an
    interrupted active run becomes a failed result on updater restart.
  - Dmail's scheduler polls pending `update_runs` via `run_status` (every 60 s
    and on startup), updates run status/timestamps/duration/rollback fields,
    writes audit events (`update.completed`, `update.rolled_back`,
    `update.failed`), sends `update.success` / `update.failed` notifications
    once per completed run when channels are configured, and stops showing the
    release once the running version catches up.
- **Update history and audits:** `update_runs` records update requests
  (from/to version, trigger, status requested/failed/rolled_back/success/
  rejected, image digest, verified manifest, signature/rollback flags, duration,
  error). Audit actions include `update.policy_updated`, `update.checked`,
  `update.apply_requested`, `update.apply_blocked`,
  `update.completed`, `update.rolled_back`, `update.failed`, and
  `update.banner_dismissed`.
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
  and Apply stays disabled or fails without attempting installation.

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
  "min_updater_version": "0.4.0-alpha.34",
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

Validation rules (enforced by both Dmail and `dmail-updater`):

- Unknown fields are rejected (`schema_version` gates future changes).
- `schema_version` must be `1`, `product` must be `dmail`, and `version`/`tag`
  must match the candidate release and each other.
- `commit` is 40 or 64 hex characters (Git SHA-1 or SHA-256 object format);
  `image` is a valid image reference without `@`; `image_digest` and `stalwart.digest` are `sha256:` plus 64 lowercase hex
  characters.
- `min_updater_version` is valid SemVer and must be satisfied by the updater.
- `compose_schema` must equal the Compose schema understood by Dmail (`1`).
- `stalwart.version` must equal the supported engine version (`1.3.2` in this
  release); a different engine version requires a manual engine upgrade.
- `auto_update_safe` and `migration_reversible` must both be `true` for an
  updater-managed install. A false flag or a major-version change marks the
  release manual-only and shows manual instructions; downgrades are refused.

The production update-verification public key is pinned in both the Dmail
source (`updates.rs`) and `scripts/dmail-updater.py`:
`aacef9351e16cb937435fb0789908013960ce4b740fca2afdab3182ba900dd64`. The matching
Ed25519 private key is stored only in the GitHub Actions repository secret
`DMAIL_RELEASE_SIGNING_KEY` and is used by the release workflow to sign
`release.json`; it is never committed or logged. `DMAIL_UPDATE_PUBLIC_KEY_HEX`,
`DMAIL_UPDATE_GITHUB_API_BASE`, `DMAIL_UPDATER_PUBLIC_KEY_HEX`,
`DMAIL_UPDATER_GITHUB_API_BASE`, and the socket/state paths exist for local
testing/deployments; leave them unset in normal deployments. The official
repository path is not configurable. Published manifest assets may describe a
pre-release version for pipeline verification, but candidate selection in Dmail
still accepts only non-prerelease stable release tags and the updater still
refuses non-stable or downgrade targets.

## Release pipeline (signing, registry, SBOM, provenance)

`.github/workflows/release.yml` runs when a GitHub Release is published
(prerelease or stable). Normal checkpoints are batched to at least 7 commits
since the previous release tag; hotfix releases include `[hotfix]` in the
release notes and still wait for green required checks on the tagged commit:

1. Checks out the release tag and verifies the tag format, `Cargo.toml` version,
   and matching `## [VERSION]` entry in `CHANGELOG.md`.
2. Logs in to `ghcr.io` and builds the multi-architecture image
   (`linux/amd64`, `linux/arm64`) with Buildx, passing the release commit as
   `DMAIL_BUILD_COMMIT` so `/api/v1/meta` reports the real commit. BuildKit
   publishes OCI **SBOM** and **provenance** attestations (`sbom: true`,
   `provenance: mode=max`). Pre-release tags publish only the exact version tag
   (`ghcr.io/danar112/dmail-mail-server:<version>`); stable tags also publish
   `<major>.<minor>` and `latest`.
3. Captures the pushed image digest from Buildx and writes the temporary
   private key from `DMAIL_RELEASE_SIGNING_KEY` with mode 600, then runs
   `scripts/release_manifest.py` to produce `release.json`,
   `release.json.sha256`, and `release.json.sig` (Ed25519 over the exact bytes).
   Stable tags set `auto_update_safe=true`; pre-release tags set it to `false`.
   `migration_reversible` is true and `min_updater_version` / Stalwart fields
   are recorded.
4. Uploads the three manifest assets to the GitHub Release with `gh release
   upload --clobber`.

The release workflow uses the repository-scoped `GITHUB_TOKEN` (`contents:
write`, `packages: write`, `id-token: write`) and the
`DMAIL_RELEASE_SIGNING_KEY` Actions secret. The private key file is removed by
a shell trap; the job never echoes the secret. Local script checks:
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p
'*_test.py' -v` (includes `release_manifest_test.py`).

## Host-side `dmail-updater` socket protocol

The host updater listens on a narrow Unix socket (default
`/run/dmail-updater/updater.sock`) and speaks newline-delimited JSON with a
2-second client timeout and protocol version `1`.

1. Status request / response:

   ```json
   {"command":"status"}
   ```

   ```json
   {
     "ok": true,
     "service": "dmail-updater",
     "protocol": 1,
     "version": "0.4.0-alpha.34",
     "busy": false,
     "active_run": null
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
     "run_id": 12,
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

   The updater validates the request shape, acquires its single-flight lock,
   answers `{"ok":true,"accepted":true,"run_id":12}`, and runs independent
   verification/execution in the background: it refetches the official release
   by tag from the configured GitHub API base rather than trusting the manifest
   URLs in the request, verifies checksum/Ed25519 signature with its pinned key,
   checks manifest/digest/commit/no-downgrade/major/Stalwart/migration rules,
   then executes backup → pull pinned digest → update `.env` → recreate Dmail →
   healthcheck with rollback on failure. A synchronous validation/busy error
   returns `{"ok":false,"accepted":false,"message":"..."}`.

3. Run status request:

   ```json
   {"command":"run_status","run_id":12}
   ```

   Pending: `{"ok":true,"found":false,"run":null}`.

   Final result:

   ```json
   {
     "ok": true,
     "found": true,
     "run": {
       "run_id": 12,
       "status": "rolled_back",
       "finished_at": "2026-12-29T01:00:00Z",
       "duration_ms": 2500,
       "rollback_attempted": true,
       "rollback_succeeded": true,
       "error": "Update to 0.4.0 failed: ...; previous version restored."
     }
   }
   ```

   Dmail's scheduler polls pending runs on its 60-second tick (and immediately
   on startup), updating `update_runs` and emitting notifications/audit once per
   final transition.

## Host updater installation

`scripts/setup.sh` creates `./run/dmail-updater`; Compose bind-mounts
`${DMAIL_UPDATER_HOST_DIR:-./run/dmail-updater}` read-only at
`/run/dmail-updater` in the Dmail container. Install the systemd service from
the repository checkout after setup:

```bash
cd /opt/dmail
sudo ./scripts/install-updater.sh
# Check status/logs:
sudo systemctl status dmail-updater
sudo journalctl -u dmail-updater -f
```

The installer defaults to project `dmail`, env file `<repo>/.env`, the invoking
user (`$SUDO_USER`), socket `<repo>/run/dmail-updater/updater.sock`, state
directory `/var/lib/dmail-updater` (systemd `StateDirectory`), and socket mode
`0660`. Useful options: `--project`, `--env-file`, `--user`, `--socket`,
`--socket-mode`, `--socket-uid`, `--socket-gid`, `--unit-dir`, `--no-start`,
`--no-enable`.

Socket permissions: for rootful Docker where you can match the container UID/GID
(10001 in the official image), use `--socket-uid 10001 --socket-gid 10001` or a
compatible group with mode `0660`. For rootless Docker or mapped UID/GID setups
where matching is not practical, use `--socket-mode 0666`; the socket is still
local-only, only accepts the narrow updater protocol, and every update still
requires a pinned-key-verified official release. Keep the repository checkout in
place: the unit runs `scripts/dmail-updater.py` and uses `compose.yaml`/`.env`
from it.

The updater edits `DMAIL_IMAGE` in `.env` to the pinned `image@sha256:...`
value. `scripts/setup.sh` detects that pinned image and starts Dmail with
`--no-build`; on a fresh checkout it pulls the versioned GHCR image by default
instead of building from source, and manual `docker compose` commands read the
same `.env`. Keep
the backup directory (`/var/lib/dmail-updater/backups/`) protected; it contains
the SQLite snapshot, a copy of `.env`, and the Stalwart config for pre-update
recovery.

Updater environment variables: `DMAIL_UPDATER_SOCKET`,
`DMAIL_UPDATER_STATE_DIR`, `DMAIL_UPDATER_COMPOSE_FILE`,
`DMAIL_UPDATER_ENV_FILE`, `DMAIL_UPDATER_PROJECT`, `DMAIL_UPDATER_DOCKER`,
`DMAIL_UPDATER_OPENSSL`, `DMAIL_UPDATER_GITHUB_API_BASE`,
`DMAIL_UPDATER_PUBLIC_KEY_HEX`, `DMAIL_UPDATER_HEALTH_URL`,
`DMAIL_UPDATER_HEALTH_TIMEOUT`, `DMAIL_UPDATER_HEALTH_INTERVAL`,
`DMAIL_UPDATER_BACKUP_RETENTION`, `DMAIL_UPDATER_SOCKET_MODE`,
`DMAIL_UPDATER_SOCKET_UID`/`GID`, `DMAIL_UPDATER_LOG_LEVEL`.

## CLI environment

- `DMAIL_DATABASE_PATH` — Dmail SQLite database (default `data/dmail.db`).
- `DMAIL_UPDATER_SOCKET` — updater Unix socket path.
- `DMAIL_UPDATE_GITHUB_API_BASE` — Dmail API base override for local testing.
- `DMAIL_UPDATE_PUBLIC_KEY_HEX` — Dmail public key hex override for local testing.

## Tests and validation

Automated Rust integration tests cover ETag/304, checksum/signature rejection,
manual-only rules, rate-limit backoff, network failures, permissions, notification
once per version, auto-apply scheduler deduplication, updater protocol/result
sync, update run history, audit, and success/failure notifications. Python tests
cover SemVer/tag rules, manifest validation, OpenSSL Ed25519 verification against
a fake release server, `.env` updates preserving permissions, backup creation,
successful update sequence, healthcheck rollback, failed rollback handling, pull
failures, state recovery, protocol responses, and signed manifest asset
generation (stable and pre-release). Live validation connects the Dmail container
to the host updater socket with no Docker socket mount and exercises backup
snapshot/restore CLI and updater status from inside the container; the release
workflow publishes the multi-arch image and signed manifest assets to the GitHub
Release.
