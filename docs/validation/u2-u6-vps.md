# U2–U6 Real-Server Validation — Ubuntu 26.04 on AWS EC2

- **Date:** 2027-01-01
- **Dmail version:** `0.4.0-alpha.35` (local image built from commit `52d2078` because `0.4.0-alpha.35` was not yet tagged/published)
- **Stalwart version:** `v1.3.2`
- **Environment:** Fresh Ubuntu 26.04.1 LTS VPS (2 vCPU, 3.9 GiB RAM, 48 GB disk) on AWS EC2; Docker 29.1.3, Docker Compose 2.40.3, Nginx 1.28.3, Certbot 4.0.0; public HTTPS via Let's Encrypt and test subdomains under a Cloudflare-managed zone with **DNS-only** records.
- **Privacy:** Hostnames, IP addresses, generated credentials, tokens, private keys, cookies, and email content are intentionally omitted. This report uses placeholders (`<mail-host>`, `<test-domain>`).
- **Status:** **Core real-server flows U2–U5 and a 5-minute U6 VPS soak PASSED**; external mail/port/PTR/IPv6 and 24–72 hour soak/pilot/cutover checks remain blocked or pending.

## Results

| Stage | Result | Notes |
|---|---|---|
| U2 — Admin & mailbox | **PASS — 26/26** | Ran on the VPS against public HTTPS + loopback SMTP/IMAP ports: superadmin+TOTP, domain create, DKIM rotation, generated zone records, mailbox + alias, webmail session/logout, IMAP/SMTP STARTTLS login, SMTP banner hostname, audit trail. Public DNS/PTR for the validation subdomain are separate checks. |
| U3 — Mail flow | **PASS — 16/16** (local flow on VPS) | Real SMTP submission → webmail, webmail → IMAP with app password, `DKIM-Signature`, SPF/DMARC/DKIM zone validation, open-relay rejection, app-password revoke, audit. External Gmail/Outlook delivery and public PTR/SPF/DMARC enforcement remain blocked by AWS security-group/outbound/PTR limits below. |
| U4 — Security & resilience | **PASS — 23/23** | Global security headers + strict CSP, container hardening/no Docker socket, loopback admin/optional ports, public mail port bindings, TLS 1.3 on IMAPS/SMTPS/submission, 401/403 auth/CSRF gates, admin + mailbox brute-force lockout, Dmail restart recovery, Stalwart outage `502 stalwart_unavailable` + recovery. Public external port reachability still limited by AWS Security Group. |
| U5 — Backup/restore/update/cert | **PASS — 20/20** | Default/scheduled backup settings, 3 manual backup runs + retention pruning + audit, CLI verify SQLite + Stalwart, clean-path SQLite restore, real host `dmail-updater` socket + Update Center/CLI + unavailable fallback, certificate deploy/`--if-changed`/Certbot hook renewal against live IMAPS TLS, and clean full restore into fresh data volumes with recovery-code admin login + domain/mailbox verification. |
| U6 — Soak & pilot simulation | **PASS — 15/15** (5-minute VPS soak) | See [`u6-vps-soak.md`](u6-vps-soak.md) / [`u6-vps-soak.json`](u6-vps-soak.json). 3 pilot mailboxes, 4 concurrent webmail workers, 1,185 requests / 0 errors, 10/10 periodic local pilot mail probes, 43 health/admin probes with 0 errors, 43 resource samples, stable healthy containers with 0 restarts/OOM, total memory mean/peak **135.80/146.00 MiB** within soft load budgets, memory growth **-11.39%**, host disk free minimum **92.71%**. |

## U6 VPS soak metrics

- Duration: 5 minutes, 5 s resource sampling, 30 s disk sampling, 3 pilot mailboxes, 4 webmail workers at 1 s think time, pilot mail probe every 30 s.
- Response times: p50 **14.71 ms**, p95 **22.39 ms**, p99 **31.48 ms**, max **51.69 ms**; 3.95 req/s; 0 errors.
- CPU mean/peak: Stalwart **0.48/4.49%**, Dmail **0.80/4.03%**.
- Disk deltas: `dmail_data` +2.93 MiB, `stalwart_data` +0.09 MiB, `backups` 0 MiB; host filesystem free stayed above **92.7%**.
- This validates the harness and current stack on a real VPS, **not** the required 24–72 hour soak, real team pilot, or MX cutover.

## Findings fixed during real-server validation

- **Duplicate/conflicting reverse-proxy security headers:** `deploy/nginx/dmail.conf` and `deploy/Caddyfile` added their own security headers after Dmail began emitting global headers, producing duplicate `Strict-Transport-Security`/`X-Content-Type-Options`/`X-Frame-Options` and an overriding `Referrer-Policy: strict-origin-when-cross-origin` instead of Dmail's `no-referrer`. U4 initially failed on `/healthz` for this reason. Both example configs now rely on Dmail's headers, `deploy/README.md` documents the requirement, and `scripts/u4_validation_test.py` has a regression test. The live Nginx test site was updated and U4 then passed 23/23.
- **Stale `--if-changed` certificate state after Stalwart data reset:** after recreating the Stalwart data volume while keeping the same certificate file, the fingerprint-only `--if-changed` state skipped deployment and IMAPS temporarily served the default self-signed `localhost` certificate. `deploy-stalwart-cert.sh` now verifies the matching certificate is still deployed and default in Stalwart before skipping and redeploys automatically after a reset/restore; the fix has deterministic tests and was re-checked on the live VPS with the Let's Encrypt certificate covering `<mail-host>`.


## Follow-up public checks (after ports 143/465/587/993 were opened)

- External TCP scan from outside the VPS: **80/143/443/465/587/993 open**; **25/995/4190/8080/8081/8443 closed**. Optional POP3S/ManageSieve remain loopback-only by design, and admin/Stalwart HTTP ports are not exposed.
- Public TLS on **IMAPS 993**, **SMTPS 465**, and **STARTTLS on 143/587** validated against the Let's Encrypt certificate for `<mail-host>` with SANs covering mail/autoconfig/autodiscover; TLS 1.3 negotiated successfully.
- Public `autoconfig.<test-domain>` XML and `autodiscover.<test-domain>` XML responses returned expected client settings over HTTPS.
- Published the Stalwart-generated DKIM TXT records for the active test domains plus MX/SPF/DMARC for the soak test domain. `dmail doctor --json` then reported **21 ok, 2 warnings, 0 errors, 2 skipped**; the only warnings are IPv4 PTR mismatch and inbound port 25 unreachable. IPv6/PTR remains skipped/unconfigured.
- Inbound port **25** remains closed in the AWS Security Group; outbound TCP 25 remains blocked by the provider. These two items (plus PTR/IPv6 and the 24–72 hour soak/pilot/MX cutover) are the remaining real-server blockers.

## Follow-up public mail-client checks

Using two temporary accounts in the active test domain (created through Stalwart's management API and removed afterward), the real VPS passed **7/7** public client checks over the internet:

- **SMTPS 465:** verified Let's Encrypt TLS with system CA validation, authenticated, and sent a local message.
- **Submission 587:** verified STARTTLS/TLS, authenticated, and sent a local message.
- **IMAPS 993:** authenticated and fetched the SMTPS-delivered message; `DKIM-Signature` was present.
- **IMAP 143:** verified STARTTLS/TLS, authenticated, and fetched the submission-delivered message; `DKIM-Signature` was present.
- **Anonymous relay:** unauthenticated external relay attempt on port 587 was rejected (`MAIL`/`RCPT` returned 503 auth required).
- Temporary test accounts were removed after the run; no passwords or message content were stored in reports.

This validates real public client connectivity and TLS/auth behavior. It does not replace external-provider delivery/inbound MX tests, which still require inbound port 25 and outbound port 25/relay.

## Blockers / remaining real-server work

1. **AWS Security Group still closes inbound TCP 25.** Ports 80/143/443/465/587/993 are publicly reachable with valid TLS after follow-up SG changes; open TCP 25 before external MX delivery/inbound mail validation.
2. **AWS outbound TCP 25 is blocked.** Gmail/Outlook direct delivery cannot be tested from this instance until provider port-25 egress is allowed or an SMTP relay is configured.
3. **Public PTR/rDNS is the AWS default** (`ec2-...compute.amazonaws.com`), not `<mail-host>`, and the instance has no public IPv6 address/AAAA/PTR. Configure an Elastic IP/PTR (IPv4) and IPv6 if required, or accept/document these as provider limitations for the pilot.
4. **24–72 hour soak, real limited-team pilot, and MX cutover are pending.** The VPS soak harness supports `--duration 24h`/`72h`; the current run is a 5-minute validation.
5. **External S3/encrypted live restore, live update apply/rollback with a published signed release, and real client GUI tests remain separate checks** (deterministic tests cover S3/encrypted/update rollback paths).
6. **CloudPanel path** was not reinstalled on this empty VPS; U1 CloudPanel had already passed on the earlier clean instance. This run used the generic Docker + Nginx/Certbot path.
