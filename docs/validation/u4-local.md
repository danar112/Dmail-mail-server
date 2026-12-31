# U4 Local Validation — Security and Resilience

- **Date:** 2026-12-31
- **Dmail version:** `0.4.0-alpha.33` (validated on the built local image; Stalwart `v1.3.2`)
- **Environment:** Local rootless Docker Compose, Linux Mint 27 x86_64, loopback test ports; only loopback/localhost connections were used
- **Command:** `PYTHONDONTWRITEBYTECODE=1 ./scripts/u4_validation.py --env-file <temp-env> --project <project>`
- **Result:** **PASS — 23/23 checks** (generated passwords/TOTP secrets/cookies stayed in memory and were not printed)

## Verified flow

1. Fresh setup created a superadmin and verified TOTP session.
2. HTTP responses on `/healthz`, `/api/v1/meta`, `/`, and `/admin` carried:
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Referrer-Policy: no-referrer`
   - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains`
   - `Content-Security-Policy: frame-ancestors 'none'`
3. `/` and `/admin` static HTML carried a strict hash-based meta CSP: `default-src 'self'`, `script-src 'self'` plus one SvelteKit `sha256-...` bootstrap hash, `object-src 'none'`, and no script `unsafe-inline`/`unsafe-eval`.
4. Dmail container inspection confirmed read-only root filesystem, `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges`, and no Docker socket mount.
5. Docker port inspection confirmed:
   - Dmail HTTP and Stalwart HTTP bound to `127.0.0.1` only.
   - Optional POP3S/ManageSieve bound to `127.0.0.1` only.
   - SMTP/submission/submissions/IMAP/IMAPS mapped to the configured public host ports.
6. TLS handshakes succeeded with TLS 1.2+ and 128-bit+ ciphers on IMAPS, SMTPS, and SMTP submission STARTTLS.
7. Anonymous admin API access returned `401 not_authenticated`; a mutating admin request without CSRF returned `403 invalid_csrf_token`.
8. Five failed logins locked a secondary admin and a test mailbox; a subsequent correct password returned `429 too_many_attempts`.
9. Restarting the Dmail container recovered health, preserved the admin session, and kept the admin overview available.
10. Stopping Stalwart kept Dmail `/healthz` and sessions working, returned a clear `502 stalwart_unavailable` from the admin domains API, and recovered to HTTP 200 with the existing domain after Stalwart was restarted.
11. Headless Chrome smoke load of `/` rendered the SPA successfully with the strict CSP and no CSP violation errors.

## Findings and notes

- `style-src` allows `'unsafe-inline'` for dynamic UI width styles and the email iframe wrapper; scripts remain restricted to `'self'` + hash with no `unsafe-inline`/`unsafe-eval`.
- HSTS is emitted on responses but browsers honor it only over HTTPS; preserve the header at the TLS-terminating reverse proxy.
- Disk-full and S3-outage notification paths are covered by automated integration tests; this validation intentionally avoids destructive disk fills or external S3 calls.
- External public port scans, CloudPanel `DOCKER-USER`/provider firewall enforcement, real TLS certificates, and 24h stability remain real-server U4 checks (no VPS access used here).
