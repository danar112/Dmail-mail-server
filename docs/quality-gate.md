# Dmail R1 Quality Gate Checklist (§17.2)

- **Updated:** 2027-01-01
- **Target:** `v1.0.0` after `1.0.0-rc.1`; current published pre-release is [`v0.4.0-alpha.36`](https://github.com/danar112/Dmail-mail-server/releases/tag/v0.4.0-alpha.36).
- **Status:** **NOT READY** — implementation/validation evidence is strong, but real-server U6 completion, external deliverability/PTR, independent clean-machine documentation testing, and human security sign-off remain open.

This checklist tracks the release quality gate in the PRD §17.2. It is intentionally explicit about what is automated/locally verified versus what still needs a human reviewer, a clean external environment, or owner approval.

## Gate status

| Gate | Status | Evidence / remaining action |
|---|---|---|
| All required tests and CI pass; no open P0/P1 | **PASS for current `main`** | CI/Security/CodeQL green for `89528da`; 108 Python tests, 167 Rust tests, web check/bundle, secret scans working tree + history, npm audit, actionlint, ShellCheck, and pre-push preflight pass. Re-run on the final `1.0.0-rc.1` commit. No known open P0/P1 in the tracked validation queue; confirm issue tracker before RC sign-off. |
| Memory measured/reported; >10% regression investigated | **PASS for alpha.36 evidence** | Local rootless benchmark (`docs/benchmarks/0.4.0-alpha.35-local-rootless.md`, runtime unchanged in alpha.36): idle 120.69 MiB mean total, load 116.34 MiB mean total, peak 123.82 MiB, 120 requests / 0 errors; soft budgets and >10% baseline checks pass. Real 5-minute VPS soak: 135.80/146.00 MiB total mean/peak. **24-hour VPS soak is running (started 2027-01-01 04:56 UTC); review its report before RC.** |
| Backup restore tested and documented for release | **PASS (local + real VPS core)** | U5 local report (`docs/validation/u5-local.md`, 20/20) and fresh Ubuntu 26.04 VPS run (`docs/validation/u2-u6-vps.md`, 20/20): clean SQLite restore, CLI verify, and full clean restore into fresh Stalwart/Dmail volumes with recovery-code login. Live S3/encrypted restore remains an external integration check. |
| No secrets/credentials in repo, history, images, or logs | **PASS (automated)** | `scripts/secret_scan.py` working tree + full history, `npm audit`, release image smoke/Trivy scan in the release workflow, and redaction tests pass. Run the same gates on the final RC commit/tag; review release logs before publication. |
| Security checklist (headers, authz, rate limit, firewall, TLS) reviewed and signed | **PENDING human sign-off** | Technical checks evidenced by U4 local/VPS reports and threat model: global security headers/strict CSP, read-only non-root Dmail container, no Docker socket, auth/CSRF/rate-limit/lockout, loopback admin/optional ports, TLS 1.3 listeners, Let's Encrypt certificate deployment hook, and Ed25519-signed release manifests. **Requires a reviewer signature/approval before `1.0.0`.** |
| Installation docs tested on a clean machine by someone new (at least once) | **PARTIAL / PENDING independent tester** | Generic Docker + Nginx/Certbot path was exercised on a fresh Ubuntu 26.04 VPS; setup, backup/restore, updater, certificate hook, and public HTTPS/mail TLS checks passed (see `docs/validation/u2-u6-vps.md`). A person unfamiliar with the project must still follow `docs/INSTALL.md` end-to-end on a clean machine and record sign-off before R1. |
| U1–U6 real-server validation reports and owner approval | **PARTIAL** | U1 passed on CloudPanel with findings; U2–U5 core flows and a 5-minute U6 soak passed on a fresh Ubuntu 26.04 VPS. Open blockers: AWS inbound TCP 25 closed (143/465/587/993 are open with valid Let's Encrypt TLS), outbound TCP 25 blocked, PTR defaults to the provider hostname, no public IPv6, 24-hour soak still running, and real pilot/MX cutover/owner approval pending. |

## RC / 1.0.0 checklist

Before tagging `v1.0.0-rc.1` and then `v1.0.0`:

1. Review the completed 24-hour (or 72-hour) VPS soak report and resolve any errors, restarts, memory growth, or disk anomalies.
2. Open inbound TCP 25 and provider outbound TCP 25 (or configure a relay), set PTR/rDNS for the mail host, and add IPv6/AAAA/PTR if supported; finish external Gmail/Outlook and real client tests.
3. Complete the limited-team pilot and MX cutover with explicit owner approval; verify no P0/P1 bugs and clean up/retain test resources as agreed.
4. Run the independent clean-machine `docs/INSTALL.md` walkthrough by a person unfamiliar with the project and record their sign-off.
5. Have a security reviewer sign the checklist above (headers, authz, rate limits, firewall, TLS, update/backup trust boundaries).
6. Freeze R1 scope, bump to the release version, move `Unreleased` entries into the release changelog section, run all local/CI/release checks, and verify the signed multi-arch manifest before publishing.
