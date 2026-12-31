# CloudPanel installation rules

These steps were validated on a real Ubuntu 26.04.1 LTS + CloudPanel 6.0.8
server with Docker Engine 29.1.3 and Docker Compose 2.40.3 (Dmail
`0.4.0-alpha.22` + Stalwart `1.3.2`). Use generic placeholders: `<mail-host>`
must match the PTR record, `<domain>` is the email domain, and `<site-user>` is
the CloudPanel site user. For a copy-paste step-by-step tutorial using only
angle-bracket placeholders, see
[`docs/cloudpanel-tutorial.md`](../../docs/cloudpanel-tutorial.md).

The current `scripts/setup.sh`, vhost template, and documentation include the
follow-up fixes identified during U1: automatic loopback port selection,
Stalwart hostname sync/restart, loopback-only optional ports, required SSE/upload
vhost settings, DNS cache flush guidance, firewall/DOCKER-USER guidance, and the
safe CloudPanel site-then-certificate uninstall order.

## 1. Preflight and hostname choices

1. Run `sudo ./scripts/preflight.sh` and review Docker/Compose, mail ports,
   time sync, disk, CPU, memory, and network addresses.
2. CloudPanel Nginx commonly listens on `80`, `443`, `8080`, and `8443`.
   Fresh `scripts/setup.sh` runs select free `18080+`/`18081+` loopback ports
   automatically when `8080`/`8081` are occupied (or `DMAIL_HTTP_PORT` /
   `STALWART_HTTP_PORT` can be set explicitly). Record the selected ports from
   `/opt/dmail/.env`.
3. Pick a mail hostname that matches the IPv4/IPv6 PTR record of the server.
   If PTR currently points to `vps.example.net`, either use that name or update
   PTR at the VPS provider. Publish A/AAAA for `<mail-host>` as **DNS only**
   (Cloudflare proxy off).
4. Stop host mail services and preserve any local queue before disabling them:

   ```bash
   sudo systemctl status postfix 2>/dev/null || true
   sudo postqueue -p 2>/dev/null || true
   sudo systemctl disable --now postfix 2>/dev/null || true
   ```

   Sites that send mail through local `sendmail` need a relay host after Postfix
   is disabled. Repeat for Exim if it is installed.

## 2. Install Dmail

```bash
cd /opt/dmail
sudo DMAIL_MAIL_HOSTNAME=<mail-host> DMAIL_PRIMARY_DOMAIN=<domain> ./scripts/setup.sh
```

- The default is the prebuilt GHCR image for the checked-out version; no
  source build is performed on the VPS. `--build` is opt-in and keeps the CPU
  build-parallelism limits in `scripts/setup.sh`.
- The script bootstraps Stalwart, creates the Dmail API key, persists
  `.env`, and starts Dmail on loopback.
- Optional POP3S (995) and ManageSieve (4190) are bound to `127.0.0.1` by
  default (`STALWART_POP3S_BIND` / `STALWART_SIEVE_BIND`) because Docker's port
  publishing bypasses UFW. Leave them loopback-only unless needed; to expose
  them set the bind to `0.0.0.0` and add an explicit firewall rule.
- If `<mail-host>` was changed later, rerun setup (or update
  `DMAIL_MAIL_HOSTNAME` in `.env` and rerun): Dmail updates Stalwart
  `SystemSettings.defaultHostname` and restarts Stalwart so its generated DNS
  zone uses the new hostname.

## 3. CloudPanel reverse proxy and TLS

1. Create the reverse-proxy site:

   ```bash
   clpctl site:add:reverse-proxy \
     --domainName=<mail-host> \
     --reverseProxyUrl=http://127.0.0.1:<DMAIL_HTTP_PORT> \
     --siteUser=<site-user> \
     --siteUserPassword='<strong-password>'
   ```

2. CloudPanel's generated vhost does not include all settings Dmail needs.
   Replace or patch `/etc/nginx/sites-enabled/<mail-host>.conf` using
   [`nginx.conf`](nginx.conf) as the template (set the real hostname, cert
   paths, log paths, and upstream port). Required directives are:

   ```nginx
   client_max_body_size 32m;
   proxy_http_version 1.1;
   proxy_set_header Connection "";
   proxy_buffering off;
   proxy_cache off;
   ```

   Validate and reload:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

3. Issue the Let's Encrypt certificate:

   ```bash
   clpctl lets-encrypt:install:certificate --domainName=<mail-host>
   ```

4. Deploy the same certificate to Stalwart (mail ports 465/993/143/587) and
   configure automatic renewal:

   ```bash
   cd /opt/dmail
   sudo ./scripts/deploy-stalwart-cert.sh \
     --cert /etc/nginx/ssl-certificates/<mail-host>.crt \
     --key /etc/nginx/ssl-certificates/<mail-host>.key \
     --hostname <mail-host> \
     --env-file /opt/dmail/.env
   ```

   For automatic renewal, see [`deploy/README.md`](../README.md)
   (`dmail-cert-deploy.service`/`.timer` plus `--if-changed`). Verify:

   ```bash
   echo | openssl s_client -connect <mail-host>:993 -servername <mail-host> 2>/dev/null \
     | openssl x509 -noout -subject -issuer -dates
   ```

## 4. DNS and cache

Publish DNS-only records:

```text
<mail-host>                 A      <IPv4>
<mail-host>                 AAAA   <IPv6>
<domain>                    MX 10  <mail-host>
<domain>                    TXT    "v=spf1 mx -all"
_dmarc.<domain>             TXT    "v=DMARC1; p=none; rua=mailto:<admin-email>"
<selector>._domainkey       TXT    <DKIM value from Stalwart for ed25519 + rsa>
autoconfig.<domain>         CNAME  <mail-host>   (optional)
autodiscover.<domain>       CNAME  <mail-host>   (optional)
```

Also set PTR for IPv4 and IPv6 to `<mail-host>`. After publishing, wait for
TTL and flush local caches before running Doctor:

```bash
sudo resolvectl flush-caches
cd /opt/dmail
sudo docker compose -p dmail --env-file .env -f compose.yaml restart dmail
sudo docker compose -p dmail --env-file .env -f compose.yaml exec -T dmail dmail doctor
```

## 5. Firewall and port audit

1. CloudPanel's default UFW rules allow 80/443 only from Cloudflare ranges.
   A DNS-only `<mail-host>` needs direct public 80/443 access for webmail and
   ACME, in addition to the mail ports:

   ```bash
   sudo ufw allow 80/tcp
   sudo ufw allow 443/tcp
   sudo ufw allow 25/tcp
   sudo ufw allow 465/tcp
   sudo ufw allow 587/tcp
   sudo ufw allow 143/tcp
   sudo ufw allow 993/tcp
   ```

2. Docker-published ports bypass UFW. Check listeners with
   `sudo ss -ltnp | grep docker-proxy`. POP3S/ManageSieve should show
   `127.0.0.1:<port>` with the default bind; admin loops must stay on
   `127.0.0.1`. If you intentionally expose optional ports, or want a host
   firewall backstop, add a `DOCKER-USER` rule (persist it with your firewall
   tooling/provider firewall as appropriate):

   ```bash
   sudo iptables -I DOCKER-USER -p tcp -m multiport --dports 995,4190 -j DROP
   ```

3. Confirm from an external host that only the intended ports respond:
   `25`, `465`, `587`, `143`, `993`, and `80`/`443`; admin ports
   `DMAIL_HTTP_PORT`/`STALWART_HTTP_PORT` must not be reachable externally.

## 6. First-run setup and verification

1. Open `https://<mail-host>/setup`, enter `DMAIL_SETUP_TOKEN` from
   `/opt/dmail/.env`, create the superadmin, enroll TOTP, add `<domain>`, and
   create test mailboxes.
2. Run:

   ```bash
   cd /opt/dmail
   sudo docker compose -p dmail --env-file .env -f compose.yaml exec -T dmail dmail doctor
   sudo docker compose -p dmail --env-file .env -f compose.yaml ps
   curl -fsS http://127.0.0.1:<DMAIL_HTTP_PORT>/healthz
   ```

3. Verify SMTP banner, TLS certificate, inbound/outbound delivery, and
   DKIM/SPF/DMARC alignment with real clients and external test providers.

## 7. Uninstall order

Delete the CloudPanel site before removing its certificate; deleting the
certificate first leaves Nginx failing `nginx -t` because the site still
references it.

```bash
printf 'yes\n' | clpctl site:delete --domainName=<mail-host>
# Only after the site is gone:
# remove the certificate files if no other site uses them
cd /opt/dmail
sudo docker compose -p dmail --env-file .env -f compose.yaml down
# Add -v only when you intend to delete Dmail/Stalwart data and backups.
```

Keep `.env` (including `DMAIL_MASTER_KEY` and backup encryption key), `secrets/`,
and Stalwart `config.json` with your backups for restore on another host.
