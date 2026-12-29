# ADR 0003: Host-side updater with signed pinned releases

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

Automatic updates need to pull an image, recreate the Dmail container, and
roll back on failure. That requires Docker Engine access, which must not be
granted to the web-facing container. Update metadata also comes from GitHub,
so a compromised release asset must not be able to run arbitrary code or
downgrade/install an unintended image.

## Decision

Split update checking from execution:

- **Dmail container** checks official stable GitHub releases, verifies signed
  release manifests using a pinned Ed25519 public key, shows policy/history/
  manual fallback, and sends a narrow line-delimited JSON request over the
  Unix socket `/run/dmail-updater/updater.sock`. It never mounts the Docker
  socket.
- **`dmail-updater` host service** (`scripts/dmail-updater.py`, systemd
  installer) is the only component that talks to Docker. It independently
  refetches the release by tag, verifies checksum/signature/schema/image
  digest/no-downgrade/compatibility rules, takes backups, pulls
  `image@sha256:...`, updates `.env`, recreates Dmail, checks `/healthz` and
  version, and performs one rollback to the previous image and SQLite snapshot
  if needed.
- **Release pipeline** (`.github/workflows/release.yml`) builds multi-arch
  images to GHCR with SBOM/provenance, signs `release.json` with the Ed25519
  key kept in the `DMAIL_RELEASE_SIGNING_KEY` Actions secret, and uploads
  manifest/checksum/signature assets. Pre-release tags produce manual-only
  manifests (`auto_update_safe: false`); stable tags may enable automatic
  updates.

## Consequences

- Positive: compromise of the web container does not directly grant Docker
  daemon access; request contract is small and validated on both sides.
- Positive: tampered releases fail verification independently in both Dmail
  and the updater; pinned image digests protect against mutable tags.
- Positive: pre-update backups and one automatic rollback reduce failed-upgrade
  risk.
- Negative: automatic updates require host installation of
  `dmail-updater`/systemd and correct socket permissions (especially with
  rootless Docker); without it, updates remain manual.
- Negative: the signing secret and GitHub Actions workflow are high-value
  supply-chain assets and require branch/repository protection.
- Negative: local backups are unencrypted at rest (like normal backups); host
  filesystem/bucket access controls are required.

## Alternatives considered

- **Mount Docker socket into Dmail:** rejected as an unacceptable privilege
  escalation path.
- **Use Watchtower or a mutable `latest` tag:** rejected (no signed manifest,
  no compatibility checks, no controlled backup/rollback).
- **Run updates purely from GitHub Actions over SSH:** rejected; too much
  credential/network exposure and poor offline/manual fallback.
