# Contributing to Dmail

Thank you for your interest in Dmail. The project is built in small, reviewed steps so that security and reliability are not traded for speed.

## Before you start

- Search existing issues and discussions before opening a new one.
- For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
- For larger changes, open an issue or draft pull request first so the approach can be agreed before implementation.

## Ways to contribute

- Report reproducible bugs with clear steps and environment details.
- Improve documentation, installation instructions, and troubleshooting notes.
- Submit well-tested code changes with focused scope.
- Review pull requests and test release candidates on real environments.

## Development setup

Read [`docs/architecture.md`](docs/architecture.md),
[`docs/threat-model.md`](docs/threat-model.md), and
[`docs/repository-security.md`](docs/repository-security.md) before changing
authentication, update, backup, networking, or release code.

Current prerequisites:

- Git
- Rust stable toolchain with `rustfmt` and `clippy`
- Docker Engine 24+ and Docker Compose v2 (for container and integration work)
- Node.js 26+ and npm for the SvelteKit frontend
- Python 3.11+ for the standard-library scripts and tests
- ShellCheck and actionlint (or Docker for the actionlint fallback)
- `cargo-deny` for local dependency audits (installed in CI)

Run the full local preflight before pushing, and optionally enable the tracked
pre-push hook:

```bash
./scripts/check.sh
git config core.hooksPath .githooks
```

The individual commands are:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets --locked
cargo deny --config deny.toml check

bash -n scripts/*.sh .githooks/pre-push
shellcheck scripts/*.sh .githooks/pre-push
actionlint

cd apps/web
npm ci
npm audit --audit-level=high
npm run check
npm run build
cd ../..

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p '*_test.py' -v
python3 scripts/secret_scan.py
python3 scripts/secret_scan.py --history
python3 scripts/generate_notice.py --check
```

Release checkpoints are batched to at least 7 commits/alpha milestones since
the previous release tag; security or data-loss hotfixes may bypass the cadence
with `[hotfix]` in the release notes. See
[`docs/repository-security.md`](docs/repository-security.md).

The HTTP server can be started locally:

```bash
cargo run -p dmail-server
# GET http://127.0.0.1:8080/healthz
```

When dependencies change, regenerate the third-party notice with
`python3 scripts/generate_notice.py` and commit the updated `NOTICE`. Use the
inline `secret-scan: allow` marker only for clearly synthetic test fixtures.
Never commit real credentials, private keys, `.env` files, database files, or
mail data. Use the examples or test fixtures instead. Historical synthetic
test fixtures listed in `.secret-scan-history-baseline.json` are the only
accepted history-scan baseline entries.

## Pull request process

1. Create a focused branch from `main`.
2. Keep each commit logical and the pull request scoped to one change.
3. Add or update tests for behaviour changes.
4. Update documentation when behaviour, configuration, or installation steps change.
5. Add an entry under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md). A pull request that does not change user-visible behaviour (for example CI-only or documentation-only work) may use the `skip-changelog` label instead.
6. Make sure formatting, linting, and tests pass.
7. Open the pull request and complete the template, including security and memory-impact notes.

Pull requests are not merged until CI passes and a maintainer has reviewed them. Maintainers decide the version number at release time; contributors should not bump versions in feature pull requests.

## Coding and writing conventions

- **Rust:** format with `rustfmt`, pass `clippy -D warnings`, prefer small modules and explicit error handling. Unsafe code is forbidden in the workspace.
- **Frontend:** TypeScript, SvelteKit, Tailwind CSS, and SVG icons only. Do not add icon fonts or raster icons.
- **Shell:** portable Bash, `set -euo pipefail`, shellcheck-clean where practical. Destructive operations must require explicit confirmation.
- **Commits:** use clear imperative messages. Conventional Commits prefixes such as `feat:`, `fix:`, `docs:`, `ci:`, and `chore:` are appreciated but not mandatory.
- **Documentation and changelog:** English. UI strings support Indonesian and English. Write commands so they can be copied and pasted; use generic placeholders such as `mail.example.com`.
- **Licensing:** do not copy code or assets from GPL, AGPL, proprietary, or unlicensed sources into Dmail. Only add dependencies and assets with licenses compatible with MIT, and update third-party notices when required.

## Changelog policy

[CHANGELOG.md](CHANGELOG.md) follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Add your entry under `Unreleased` in one of the standard categories (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`). Describe the impact on operators and users, not internal implementation details.

More detail on versioning and releases is maintained in the project PRD and [quality gate checklist](docs/quality-gate.md).

## Security expectations

- Never include secrets, tokens, mailbox contents, or personal data in issues, pull requests, fixtures, screenshots, or logs.
- Do not add features that expose Docker socket access to the web container or execute unsigned remote code.
- Changes affecting authentication, updates, backup, restore, or privilege boundaries require extra tests and review.
- Report suspected vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the MIT License, the same license as this repository. No Contributor License Agreement is required at this stage.
