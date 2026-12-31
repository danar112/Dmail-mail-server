# U2 Local Validation — Admin & Mailbox

- **Date:** 2026-12-31
- **Dmail version:** `0.4.0-alpha.30` (validated on the built local image; Stalwart `v1.3.2`)
- **Environment:** Local rootless Docker Compose, Linux Mint 27 x86_64 (12 CPUs, 15.4 GiB RAM), loopback ports; public DNS not used
- **Test domain:** `u2.example.test` (distinct from the setup primary domain `example.test`)
- **Mail hostname:** `mail.example.test`
- **Command:** `PYTHONDONTWRITEBYTECODE=1 ./scripts/u2_validation.py --env-file <temp-env>`
- **Result:** **PASS — 26/26 checks** (no generated passwords, TOTP secrets, cookies, or recovery codes were printed or stored in the repository)

## Verified flow

1. `/healthz` returned `status: ok` with the running version.
2. Fresh `/api/v1/setup/status` reported setup required and available; one-time setup token created a superadmin.
3. Admin password login returned `next: totp_setup`; `/api/v1/auth/totp/setup` + `/totp/enable` enrolled TOTP and returned 10 recovery codes; verified session confirmed.
4. `POST /api/v1/admin/domains` created `u2.example.test` in Stalwart; `POST .../dkim/rotate` generated and activated a new DKIM key, reloaded Stalwart, and returned no private key material.
5. `GET /api/v1/admin/domains` returned the persisted DNS zone, validated for:
   - MX `u2.example.test -> mail.example.test`
   - SPF TXT at the apex and DMARC TXT at `_dmarc.u2.example.test`
   - DKIM TXT at the rotated selector
   - `autoconfig` and `autodiscover` CNAMEs to `mail.example.test`
   - Secure client SRV records (`_imaps._tcp:993`, `_submissions._tcp:465`, `_jmap._tcp:443`, `_pop3s._tcp:995`)
6. `POST /api/v1/admin/mailboxes` created `u2-user@u2.example.test` with a 512 MB quota; `POST /api/v1/admin/mailboxes/{id}/aliases` added `u2-alias@u2.example.test`; `GET /api/v1/admin/mailboxes` confirmed both persisted.
7. Webmail (`POST /api/v1/mail/auth/login`) accepted the mailbox password; `/mail/auth/session` returned a verified session; `/mail/account` and `/mail/folders` succeeded (5 folders); `/mail/auth/logout` revoked the session.
8. IMAP login on the configured host port succeeded with STARTTLS and `SELECT INBOX` returned `OK`.
9. SMTP submission AUTH on the configured host port succeeded over STARTTLS, and the `220` banner contained `mail.example.test`.
10. Audit log contained `setup.completed`, `auth.totp_enabled`, `domain.created`, `domain.dkim_rotated`, `mailbox.created`, and `mailbox.alias_created`.

## Findings and notes

- Stalwart's generated zone includes implicit-TLS/JMAP SRV records (`_imaps`, `_submissions`, `_jmap`, `_pop3s`, plus `_caldavs`/`_carddavs`), but not `_imap._tcp` (143), `_submission._tcp` (587), `_smtps._tcp` (465), or `_autodiscover._tcp` (443). Dmail's public DNS verification checklist/Doctor checks those additional names; operators wanting STARTTLS/autodiscover SRV discovery must add them in public DNS. This does not affect implicit-TLS client logins or local U2.
- Local validation verified the generated DNS zone copy logic, not public DNS propagation. Public DNS resolution and external delivery remain real-deployment validation steps (U2/U3 on a server with a public hostname).
- The stack uses a local self-signed/no-trusted certificate for STARTTLS in this validation; the validation script disables certificate verification only for loopback (`127.0.0.1`) test connections.
