# U3 Local Validation — Local Mail Flow

- **Date:** 2026-12-31
- **Dmail version:** `0.4.0-alpha.31` (validated on the built local image; Stalwart `v1.3.2`)
- **Environment:** Local rootless Docker Compose, Linux Mint 27 x86_64 (12 CPUs, 15.4 GiB RAM), loopback ports; public DNS/PTR and external providers were not used
- **Test domain:** `u3.example.test` (mail hostname `mail.example.test`)
- **Command:** `PYTHONDONTWRITEBYTECODE=1 ./scripts/u3_validation.py --env-file <temp-env>`
- **Result:** **PASS — 16/16 checks** (generated passwords, TOTP secrets, app-password secrets, cookies, and recovery codes stayed in memory and were not printed or stored)

## Verified flow

1. `/healthz` returned `status: ok` with the running version; fresh setup created a superadmin and TOTP enrollment was verified.
2. The generated domain DNS zone contained SPF (`v=spf1 mx -all`), DMARC (`_dmarc` TXT with `v=DMARC1`), and DKIM (`v=DKIM1` TXT for the active selector); MX/CNAME/SRV records were also validated by the shared zone checker.
3. Created `u3-alice@u3.example.test` and `u3-bob@u3.example.test` (512 MB quota each) and logged both into webmail.
4. Created a labeled, 7-day **app password** for Bob and used it as a real SMTP/IMAP client credential.
5. **SMTP submission -> webmail:** Bob sent via authenticated SMTP submission (STARTTLS) to Alice; the message was delivered locally and appeared in Alice's webmail with matching From/To/body.
6. **Webmail -> IMAP:** Alice sent via the webmail send API; the Sent folder contained the copy; Bob fetched the delivered message over IMAP with `BODY.PEEK[]`, matching From/To/body; the message carried a `DKIM-Signature` header.
7. **Open relay check:** an unauthenticated SMTP `MAIL FROM`/`RCPT TO` attempt to an external domain on port 25 was rejected (`RCPT TO 550 5.7.1 Relay not allowed.`).
8. Revoked the client app password and confirmed audit entries (`mail.login_succeeded`, `mail.app_password_created`, `mail.app_password_revoked`).

## Findings and notes

- DKIM signing is present on locally delivered submission mail; DKIM/SPF/DMARC verification by external providers (Gmail/Outlook) still requires a real public deployment.
- PTR (IPv4/IPv6 reverse DNS) cannot be verified on a loopback-only local stack; verify PTR and public DNS propagation on the real mail host during real-server U3.
- Real GUI clients (Thunderbird, mobile mail apps) are not available in the headless local environment; this validation exercises actual IMAP4/SMTP submission protocol sessions with STARTTLS plus the webmail API, and real client screenshots/notes remain for the real-server validation report.
