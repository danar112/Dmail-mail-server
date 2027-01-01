# Threat Model

This threat model covers the Dmail Mail Server repository, container stack, and
host-side updater as of `0.4.0-alpha.36`. It is intentionally practical: each
item lists the relevant assets, trust boundary, mitigations already implemented,
and residual risk. It is reviewed when a new privileged feature, integration,
or release channel is added.

## Scope and assumptions

**In scope**

- Dmail Rust/Axum backend, SvelteKit web client, SQLite database, Docker
  Compose stack, Stalwart integration via its JMAP API, host-side
  `dmail-updater`, backups, notifications, updates, and release pipeline.
- Credentials and secrets stored or processed by Dmail, mailboxes, domains,
  admin sessions, webmail sessions, and update signing key handling.
- Accidental credential leakage into the public repository or build artifacts.

**Assumptions**

- The host OS, Docker daemon, reverse proxy, and TLS termination are operated
  by a trusted administrator and kept patched.
- Stalwart Community Edition is the unmodified upstream service; its own
  vulnerabilities are handled by tracking upstream releases.
- There is no public self-registration. Only authenticated administrators
  create domains and mailboxes.
- An attacker with root/administrator access to the host or Docker daemon is
  outside the containment boundary: such access can read volumes, `.env`, and
  process memory.
- Dmail pre-alpha releases are evaluation builds and are not yet covered by a
  production support SLA.

## Assets

| Asset | Why it matters |
|---|---|
| Mailbox contents and attachments | Private user communications |
| Admin/mailbox passwords, TOTP seeds, recovery codes, app passwords | Account takeover |
| `DMAIL_MASTER_KEY` | Decrypts stored TOTP, relay/S3/webhook/notification secrets and web session app passwords |
| Stalwart management API token | Full control of mail engine configuration |
| `.env` and Stalwart `config.json` | Deployment secrets and routing config |
| Backups and SQLite snapshots | Mail data, panel data, encrypted secrets |
| Release signing private key (`DMAIL_RELEASE_SIGNING_KEY`) | Establishes trust in update manifests |
| Host updater socket and host updater state | Can trigger Docker image update/recreate |
| GitHub repository, Actions, and GHCR | Source, build, and release distribution |
| Dmail availability and mail queue | Mail delivery and operator access |

## Actors

- **Unauthenticated Internet user** — can reach the exposed mail ports and the
  public reverse-proxied web endpoints.
- **Authenticated mailbox user** — can use their own mailbox, self-service,
  and webmail; must not access other mailboxes or admin functions.
- **Authenticated admin** — manages domains/mailboxes and operational views;
  must not change superadmin-only security/secret/update settings.
- **Superadmin** — can change server-wide settings, secrets, backups,
  notifications, update policy, and admin accounts.
- **Host operator** — can run CLI commands, install the updater, and access
  host files; considered trusted, but should not be forced to handle plaintext
  secrets during normal operation.
- **Supply-chain attacker** — can compromise an upstream dependency, GitHub
  Actions dependency, release asset, or maintainer credential.
- **Local network/adjacent attacker** — may attempt DNS spoofing, TLS
  interception, SSRF against internal services, or credential replay.

## Trust boundaries

```text
Internet / mail clients
        │ untrusted network (TLS)
        ▼
Reverse proxy + public mail ports
        │
        ├── Stalwart (unmodified mail engine)
        │       ▲ JMAP API (loopback in Compose)
        │       │
        └── Dmail web container (unprivileged UID 10001)
                │ read-only Unix socket mount
                ▼
        dmail-updater host service ──► Docker Engine (trusted host boundary)
                │
                └── GitHub Release assets (signed manifest verification)
```

## Threats and mitigations

| ID | Threat | Mitigations | Residual risk / follow-up |
|---|---|---|---|
| T1 | Password guessing or credential stuffing on admin or mailbox login | Argon2id hashes, configurable failed-attempt lockout and duration, generic login errors, audit logging, mandatory admin TOTP, secure session cookies | No CAPTCHA/rate-limit at application edge; DDoS/credential stuffing relies on proxy/host rate limits and strong passwords |
| T2 | Session theft, replay, or fixation | Random 256-bit session tokens stored hashed, `HttpOnly`/`Secure` (except explicit local HTTP override)/`SameSite` cookies, server-side expiry and idle timeout, CSRF double-submit token for state changes, logout-all, session revocation on password/2FA changes | Host/browser compromise or XSS in a future regression could steal cookies; no WebAuthn/passkeys yet |
| T3 | CSRF / cross-origin state-changing requests | Same-origin frontend, `X-CSRF-Token` required on mutating admin and mailbox APIs, `SameSite` cookies, no permissive CORS | New state-changing endpoints must consistently call `verify_csrf`; reviewed in tests |
| T4 | Stored/reflected XSS or HTML email script execution | Svelte escaping for UI data, strict hash-based meta CSP (no script `unsafe-inline`/`unsafe-eval`), global `X-Content-Type-Options`/`X-Frame-Options`/`Referrer-Policy`/`Permissions-Policy`/HSTS/`frame-ancestors 'none'` headers, HTML email rendered in sandboxed iframe without script/same-origin access, remote images blocked by default, release notes treated as plain text | `style-src` permits inline styles for dynamic UI width/email framing; a browser sandbox escape or future unsafe rendering regression could execute content; no antivirus scanning |
| T5 | SSRF via webhook URL, notification/relay tests, or Doctor probes | Admin/superadmin authentication required; webhook/relay URL validation allows HTTP(S), rejects embedded credentials/fragments/control characters and literal link-local/unspecified/broadcast/multicast hosts; redirects not followed; bounded timeouts/response sizes | A hostname that resolves to a private address could still be targeted (DNS rebinding); restrict host egress and use dedicated relay endpoints |
| T6 | Privilege escalation from admin to superadmin | Role checks on every superadmin route; only superadmin can change security policy, outbound, backups, notifications, anti-abuse, updates, or admins; audit log records actor/action/result | A compromised superadmin or host account has broad control by design |
| T7 | Stalwart management API token theft or misuse | Token passed via environment/secret, Stalwart HTTP port published on loopback only in Compose, Dmail calls the official JMAP API rather than reading Stalwart DB | Compromised Dmail container or host env exposes the token; Stalwart upstream auth/API vulnerabilities are outside Dmail's code |
| T8 | Malicious/tampered update or release asset | Dmail verifies release assets against a pinned Ed25519 production public key, SHA-256 checksum, exact manifest bytes, digest/image/repo constraints (manifest image and Stalwart image must match the official repositories), stable-tag and no-downgrade rules; updater refetches/verifies independently; a read-only `scripts/verify_release.py` dry run checks manifest, GHCR digest, and multi-architecture platforms before release; pinned `image@sha256`; backups and rollback; Docker socket never mounted into Dmail | Compromise of the GitHub release signing secret, maintainer account, or host updater root process could bypass controls; pre-release manifests are manual-only |
| T8b | DKIM private key exposure during generation/rotation | Keys are generated inside the Dmail process via `openssl genpkey`, sent only over the internal Stalwart management API, never returned by Dmail APIs, and excluded from logs/audit metadata (selectors/status only); old active keys move to `retiring` and previous retired keys are deleted | Stalwart stores keys in its config data volume; host/backup access or a compromised Dmail/Stalwart process can read key material. Operators must publish new DNS records and keep retiring records during the overlap window |
| T9 | Backup theft, tampering, or loss | S3 credentials encrypted with master key, optional client-side `DMENC1` ChaCha20-Poly1305 encryption for Stalwart backups and Dmail snapshots with per-chunk authenticated AAD/nonces (`backup_crypto.rs`), key stored only encrypted under `DMAIL_MASTER_KEY` and never returned, retention pruning, shared volume permissions, updater pre-update backups 0700/0600, documented restore/decrypt/verify drills (`dmail backup verify` validates SQLite schema/integrity and Stalwart manifest/files after authenticated decryption into temporary storage) | Encryption is off by default; without it, bucket/volume/host access exposes backup contents. With encryption enabled, compromise of `DMAIL_MASTER_KEY` plus the stored key, or loss of the operator's backup key, prevents or defeats protection. Test full encrypted restore on a clean host before stable release |
| T10 | Container compromise or escape | Dmail runs as unprivileged UID 10001 with `read_only` root filesystem, `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges`, no Docker socket mount, only a narrow read-only updater socket, and only required ports exposed; optional POP3S/ManageSieve publish on `127.0.0.1` by default (public exposure requires explicit `STALWART_*_BIND=0.0.0.0` and firewall rules); pinned Stalwart/Node/Rust base images; non-root runtime container | No custom seccomp profile is enforced; Docker-published public ports bypass UFW (use DOCKER-USER/provider firewall for public optional ports); host kernel/container runtime and Stalwart vulnerabilities remain upstream risks |
| T11 | Resource exhaustion / spam abuse | Body-size limits (16 KiB API, 32 MiB mail send), recipient/message/attachment limits, per-user and per-domain throttles, queue warnings, 4-worker benchmark pacing, Docker restart/healthcheck | Large-scale DDoS or compromised mailbox can still consume resources up to configured limits; no public registration reduces abuse surface |
| T12 | Data loss during upgrade or migration | Pre-update SQLite `VACUUM INTO` snapshot, `.env` and Stalwart `config.json` backup, pinned image pull, health/version verification, one automatic rollback, manifest `migration_reversible` flag | Application rollback is best-effort and migrations marked irreversible become manual-only; no guarantee against host disk failure without offsite backup |
| T13 | Secret leakage in logs, diagnostics, issues, repository, or audit exports | Diagnostics redact private key blocks, assignments, Bearer/Basic auth, cookies, URL credentials, encrypted/password fields and email local parts; raw env secrets never included; audit exports require admin auth, are bounded to 10,000 rows, use no-store/nosniff and CSV formula guards, and are audited; local secret scanner + GitHub secret scanning/push protection + CodeQL + Dependabot | Operators can still paste secrets into public issues; scanner patterns are not exhaustive and runtime logs/audit metadata depend on admin-entered values and upstream behavior |
| T14 | Dependency or build-pipeline supply chain compromise | Dependabot updates, CodeQL analysis, working-tree and full-history local secret scans, cargo-deny/npm audit, pinned Rust/Node/Python toolchains, SHA-pinned GitHub Actions, release cadence/check gates and platform image smoke/Trivy scans, pinned runtime image version/digest, multi-arch build, SBOM/provenance attestations, signed release manifest with production key stored only in Actions secret | No full reproducible build or independent binary audit; upstream crates/actions can be compromised before detection |
| T15 | Gossip/abuse of outbound mail or spoofing | Authenticated-only outbound, rate limits, SPF/DKIM/DMARC guidance, DNS/PTR Doctor checks, no open relay defaults, queue/log visibility | Deliverability depends on operator DNS/PTR/reputation; temporary Stalwart `452` throttles may queue rather than drop; no MTA-STS/DANE automation yet |
| T16 | DNS/TLS misconfiguration or expired certificate | Doctor checks MX/SPF/DKIM/DMARC, A/AAAA, PTR, mail ports, TLS expiry, NTP, relay; notification monitor for certificate expiry; reverse-proxy examples | Operator error remains possible; no automatic certificate issuance inside Dmail; notifications cannot fire while Dmail itself is down |
| T17 | Privacy exposure via admin logs/audit | Audit records contain actor/action metadata, not passwords; diagnostics and logs are bounded and redacted; structured request logs include only validated request ID, method, path (no query string), status, and latency (no bodies/headers/cookies/email content); Compose rotates container logs; diagnostics bundle is redacted; UI shows sanitized messages | Mail server logs/Stalwart logs may contain addresses or subjects by upstream design; retention and access are operator responsibilities. Out-of-Compose deployments must configure equivalent log rotation. |
| T18 | TLS private key exposure or stale certificate during renewal | Host-side deploy hook reads the operator's PEM files, validates pair/hostname/expiry locally, sends the key only to the loopback Stalwart management API with Bearer/basic auth, never prints or logs it, and stores only a SHA-256 cert fingerprint in `--if-changed` state (`0600`); a matching fingerprint is verified against Stalwart’s deployed/default certificate before skipping, and reload uses `ReloadTlsCertificates` without Docker socket access | Host root/operator can read certificate files by design; loopback management token or Stalwart admin credential compromise exposes the API; CloudPanel end-to-end renewal validation remains pending real-server testing |

## Release pipeline threat notes

- The signing private key is stored only in the GitHub Actions secret
  `DMAIL_RELEASE_SIGNING_KEY`; the public key is pinned in both the server and
  host updater. Workflow logs must never print the key.
- Release assets are generated from the tagged commit after tag/version/
  changelog validation. Pre-release manifests force `auto_update_safe: false`
  and cannot be auto-applied.
- Docker images are built for `linux/amd64` and `linux/arm64` with SBOM and
  provenance attestations; release manifests record the image digest so the
  updater pulls `image@sha256:...` rather than a mutable tag.
- Branch protection, secret scanning/push protection, Dependabot, and CodeQL
  are configured on the repository as described in
  [`repository-security.md`](repository-security.md).

## Out of scope

- Antivirus/anti-malware scanning of attachments (deliberately not included).
- End-to-end PGP/S-MIME encryption in webmail.
- Host kernel/container-runtime exploits, physical access, or malicious
  insiders with root on the host.
- Upstream Stalwart Community vulnerabilities and support.
- CloudPanel/Nginx/Caddy vulnerabilities and operator firewall mistakes.
- DDoS mitigation beyond host/proxy capacity and Dmail's application limits.
- Automatic DNS/Cloudflare/DMARC report ingestion (planned later).

## Review process

Review this document and the related ADRs whenever a change adds:

- a new secret, credential flow, or external network destination;
- a new privileged operation or host/Docker interaction;
- a new authentication/authorization role or API surface;
- a new update/backup/release asset format; or
- a dependency or container base image with material risk.

Security reports follow [`SECURITY.md`](../SECURITY.md) and are handled through
GitHub Security Advisories.
