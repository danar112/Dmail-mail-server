# Repository Security and Supply Chain

Dmail's public repository is configured with repository-hosted and
workflow-based controls that complement the application-level security model in
[`threat-model.md`](threat-model.md). This document records what is enabled,
where it lives, and how to verify or repeat the configuration.

## GitHub repository settings

The repository `danar112/Dmail-mail-server` is expected to have:

- **Secret scanning** enabled.
- **Secret scanning push protection** enabled so GitHub blocks pushes containing
  detected provider secrets before they land on a branch.
- **Dependabot alerts** and **Dependabot security updates** enabled.
- GitHub-reported **secret scanning non-provider patterns** and **validity
  checks** remain disabled/unavailable for this public repository plan (the API
  accepts the repository update but keeps these settings disabled); the local
  `scripts/secret_scan.py` CI check compensates with private-key, token-pattern,
  and forbidden-file checks.
- **Code scanning** configured through the checked-in CodeQL workflow (advanced
  setup rather than default setup, so the language matrix and build modes are
  reproducible in code).
- **Branch protection** on `main` disallowing force pushes and branch
  deletion, and requiring the status checks listed below for non-admin
  changes. The repository owner keeps an emergency bypass for direct release
  pushes so the release pipeline remains usable; everyday changes should use
  pull requests, and the release workflow independently gates published
  releases on the required checks of the tagged commit.
- **Release environment protection** for the `publish` job (`release`
  environment): add required reviewers so signed manifests and the production
  signing secret cannot be published without human approval.

Maintainers with repository administration access can verify or re-apply the
API-managed settings with:

```bash
# Read current settings (requires an authenticated gh CLI with repo access)
gh api repos/danar112/Dmail-mail-server --jq '.security_and_analysis'

# Branch protection summary
gh api repos/danar112/Dmail-mail-server/branches/main/protection \
  --jq '{checks: .required_status_checks.contexts, enforce_admins: .enforce_admins.enabled, force_pushes: .allow_force_pushes.enabled, deletions: .allow_deletions.enabled}'
```

The intended required checks on `main` are:

- `Rust checks`
- `Script checks`
- `Web checks`
- `Changelog entry` (for pull requests)
- `Secret scan`
- `Analyze (rust)`
- `Analyze (javascript-typescript)`
- `Analyze (python)`
- `Dependency audit` (cargo-deny + npm audit)
- `History secret scan` (full git history)

The checked-in settings and workflow files are the source of truth for future
changes; repository settings are applied by a maintainer and documented here
rather than embedded in application code or CI secrets.

## Workflows

| Workflow | Trigger | Purpose |
|---|---|---|
| `.github/workflows/ci.yml` | push `main`, pull request | Rust fmt/clippy/tests, shell + actionlint + Python tests, npm audit, web check/build, changelog policy |
| `.github/workflows/codeql.yml` | push `main`, pull request, weekly schedule | CodeQL static analysis for Rust, JavaScript/TypeScript, and Python with `build-mode: none` |
| `.github/workflows/security.yml` | push `main`, pull request, weekly schedule | Working-tree and full-history `scripts/secret_scan.py` checks, cargo-deny advisories/licences/sources, and npm audit |
| `.github/workflows/release.yml` | release published | Verify tag/version/changelog and 7-change cadence, wait for green checks, build and scan multi-arch GHCR images, smoke-test, generate and upload signed release manifest assets |

Workflows use least-privilege `permissions` blocks and pin third-party actions
to full commit SHAs (Dependabot updates the pins with the version comment).
Rust is pinned to `1.100.1` by `rust-toolchain.toml` and the Docker build stage,
Node to `26` by `.nvmrc`/CI/Docker, and Python to `3.13` in CI. GitHub Actions
workflow permissions default to read-only for repository contents; release
publishing opts into `contents: write`, `packages: write`, and `id-token: write`.

Each published GitHub Release, whether pre-release or stable, triggers exactly
one release workflow run; pushes, tag creation, and release asset uploads do
not trigger it again. Pre-release checkpoints are batched: a normal release
requires at least **7 commits since the previous release tag** (`release_gate.py
cadence`), reducing multi-arch builds and keeping release notes meaningful.
Security/data-loss hotfixes may bypass the cadence by including `[hotfix]` in
the release notes. The `prepare` job also waits (up to 20 minutes) for the
required CI, security, and CodeQL checks on the tagged commit to be green
before any image is built or signed.

## Dependabot

`.github/dependabot.yml` monitors:

- Cargo crates in `/` (minor/patch grouped weekly)
- npm packages in `/apps/web` (minor/patch grouped weekly)
- GitHub Actions in `/` (minor/patch grouped weekly)
- Docker base images in `/` (minor/patch grouped weekly)

Security updates are enabled at the repository level, so vulnerability fixes
can be proposed outside the weekly schedule. Major version updates remain
reviewed changes.

## Secret scanning in CI

`scripts/secret_scan.py` is a small standard-library check that scans tracked
and non-ignored untracked text files for common provider token formats,
private-key blocks, and forbidden file names (`*.key`, `*.pem`, databases,
`.env` files other than `.example`). It reports only path, line, and pattern
name, never the matched value. Intentional synthetic test fixtures can add the
inline marker `secret-scan: allow` on the fixture line.

Run it locally with:

```bash
python3 scripts/secret_scan.py
python3 scripts/secret_scan.py --history
```

The history scan covers all commits and forbidden paths; previously committed
synthetic redaction fixtures that predate inline allow markers are recorded in
`.secret-scan-history-baseline.json`. New history findings fail the check. It
complements GitHub secret scanning and push protection; it does not replace
them.

## Dependency and license notices

`NOTICE` is generated from Cargo metadata and `apps/web/package-lock.json` with:

```bash
python3 scripts/generate_notice.py
python3 scripts/generate_notice.py --check
```

The generated file is committed and reviewed when dependencies change. Stalwart
Community Edition is listed separately with its AGPL-3.0 license because it is
run unmodified as a separate service rather than embedded in Dmail's image.

## Release verification

Each published release is built by `.github/workflows/release.yml` from the
tagged commit:

1. `Cargo.toml` workspace version and `CHANGELOG.md` entry must match the tag.
2. The cadence gate requires 7 commits since the previous release tag unless the
   release notes contain `[hotfix]`, and the required checks on the tagged
   commit must be green.
3. The image is built for `linux/amd64` and `linux/arm64`, smoke-tested, scanned
   for fixable `HIGH`/`CRITICAL` vulnerabilities with Trivy, pushed to
   `ghcr.io/danar112/dmail-mail-server`, and accompanied by OCI SBOM and
   provenance attestations.
4. `scripts/release_manifest.py` writes `release.json`, its SHA-256, and a
   base64 Ed25519 signature using the Actions secret
   `DMAIL_RELEASE_SIGNING_KEY`; the `publish` job is attached to the `release`
   environment for reviewer approval.
5. Dmail and the host updater pin the matching public key and only treat a
   signed, schema-valid, non-prerelease manifest as an automatic update
   candidate. Pre-release manifests are always manual-only.

The private signing key must never be committed, printed in logs, or placed in
a container image. See [`updates.md`](updates.md) for the manifest schema and
updater flow.

## Local quality and security checks

Before opening a pull request, contributors can run the unified preflight:

```bash
./scripts/check.sh
```

It runs Rust fmt/clippy/tests, `cargo deny` when installed, `bash -n`,
ShellCheck, actionlint, Python tests, working-tree and history secret scans,
NOTICE verification, `npm ci`, `npm audit`, and the web check/build. Enable the
tracked pre-push hook once per clone with:

```bash
git config core.hooksPath .githooks
```

Set `SKIP_PREFLIGHT=1` only for an intentional emergency push. CodeQL,
dependency audits, and secret scanning also run on weekly schedules.

## Reporting a vulnerability

Do not open a public issue for security problems. Use GitHub's private
vulnerability reporting as described in [`SECURITY.md`](../SECURITY.md).
