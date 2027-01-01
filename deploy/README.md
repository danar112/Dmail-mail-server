# Deployment examples

These files are ready-to-adapt reverse-proxy examples for the generic Docker
installation path in [`docs/INSTALL.md`](../docs/INSTALL.md). They proxy HTTPS
traffic to Dmail on loopback (`127.0.0.1:8080` by default), preserve the
`Host` header, raise the request body limit for webmail attachments, and turn
off response buffering for the SSE stream (`/api/v1/mail/events`).

Dmail emits its global security headers (`X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS, and
`frame-ancestors` CSP) itself. Keep the proxy examples from adding or overriding
those headers so clients receive a single, consistent set.

## Nginx

1. Replace `mail.example.com` and the certificate paths in
   [`nginx/dmail.conf`](nginx/dmail.conf).
2. Install the site and obtain a certificate (Certbot example):

   ```bash
   sudo cp deploy/nginx/dmail.conf /etc/nginx/sites-available/dmail.conf
   sudo ln -s /etc/nginx/sites-available/dmail.conf /etc/nginx/sites-enabled/dmail.conf
   sudo nginx -t
   sudo systemctl reload nginx
   sudo certbot --nginx -d mail.example.com
   ```

   The `/etc/letsencrypt/live/mail.example.com/` paths in the example assume a
   certificate was issued for `mail.example.com`. Adjust them if your ACME
   client stores certificates elsewhere.

3. Forward `autoconfig.example.com` and `autodiscover.example.com` (if you use
   those DNS CNAMEs) to the same Dmail upstream by adding them to `server_name`
   and including those names in the certificate's SANs, or point clients at
   the paths on `mail.example.com` directly. See section 7 of the installation
   guide.

## Caddy

Caddy manages certificates and HTTP-to-HTTPS redirects automatically:

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
# Replace mail.example.com with your mail hostname first.
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

If you use `autoconfig.example.com`/`autodiscover.example.com`, add additional
site addresses or a certificate SAN configuration in Caddy (or proxy them via
CNAME to the mail host with a matching certificate).

## Stalwart TLS certificate deploy hook

Mail protocols on port 465/993/143/587 use Stalwart's own certificate, not just the
reverse-proxy HTTPS certificate. `scripts/deploy-stalwart-cert.sh` validates a
renewed certificate/key pair with OpenSSL (PEM blocks, unencrypted key, key match,
hostname coverage via SAN/CN including one-label wildcards, expiry, and the 256 KiB
management API limit), updates an existing `x:Certificate` object covering the mail
hostname or creates one, sets `SystemSettings.defaultCertificateId`, and triggers
`ReloadTlsCertificates` through the loopback management API. It never prints the
private key or API token.

```bash
cd /opt/dmail
sudo ./scripts/deploy-stalwart-cert.sh \
  --cert /etc/letsencrypt/live/mail.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/mail.example.com/privkey.pem \
  --hostname mail.example.com \
  --env-file /opt/dmail/.env
```

Use `--json` for machine-readable output (certificate id, issuer, expiry, SANs,
action `created`/`updated`, reload state). Add `--if-changed --state-file
/var/lib/dmail-cert-deploy/mail.example.com.sha256 --json` for periodic timers;
only a public SHA-256 certificate fingerprint is stored (mode `0600`). On a
matching fingerprint the script verifies the same certificate is still deployed
(and default) in Stalwart, then skips writes/reload; after a Stalwart data reset
or restore it deploys again automatically. Credentials come from `DMAIL_STALWART_TOKEN`
in the env file, falling back to `secrets/stalwart-admin.json` if needed. The
script requires `DMAIL_MAIL_HOSTNAME` (or `--hostname`) and `STALWART_HTTP_PORT`
(default `8081`); `--stalwart-url` overrides the loopback URL.

### Certbot deploy hook

Certbot exports `RENEWED_LINEAGE` and `RENEWED_DOMAINS` to deploy hooks. Install
the example hook and adjust `DMAIL_DIR` inside it if the repository is not at
`/opt/dmail`:

```bash
sudo install -m 0755 deploy/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/dmail-stalwart-cert.sh
sudo certbot renew --dry-run
```

### Timer / CloudPanel renewal hook

If your ACME client does not provide a per-certificate deploy hook (including many
CloudPanel versions), run the script from a root systemd timer. Copy and edit
[`dmail-cert-deploy.service`](dmail-cert-deploy.service) (replace
`mail.example.com` and the certificate paths with the live paths from your
CloudPanel/Nginx vhost), install [`dmail-cert-deploy.timer`](dmail-cert-deploy.timer),
and enable it:

```bash
sudo cp deploy/dmail-cert-deploy.service /etc/systemd/system/
sudo cp deploy/dmail-cert-deploy.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dmail-cert-deploy.timer
sudo systemctl start dmail-cert-deploy.service
journalctl -u dmail-cert-deploy.service -n 20 --no-pager
```

The unit uses `--if-changed` and a state file under `/var/lib/dmail-cert-deploy`,
so unchanged certificates skip repeated API updates/reloads after verifying
Stalwart still has the matching deployed/default certificate. Ensure
the certificate is issued for the same hostname configured in
`DMAIL_MAIL_HOSTNAME`; a hostname mismatch fails fast before any API call.

### Verify the deployed certificate

```bash
echo | openssl s_client -connect mail.example.com:993 -servername mail.example.com 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

Then run Dmail Doctor (it checks the certificate expiry and ports) and send a test
message with a client that validates TLS. The deploy script stores the key only in
Stalwart's configuration; it is not written to the repository, logs, or state file.

## CloudPanel

CloudPanel runs its own Nginx management stack and commonly listens on
80/443 **and 8080/8443**. See [`cloudpanel/README.md`](cloudpanel/README.md) for
the validated CloudPanel steps: automatic 18080+/18081+ loopback port selection
via `scripts/setup.sh`, a reverse-proxy vhost template with SSE/no-buffering and
32 MB upload settings ([`cloudpanel/nginx.conf`](cloudpanel/nginx.conf)),
certificate deployment/renewal, DNS/PTR and cache flush steps, UFW/DOCKER-USER
firewall rules, and safe uninstall ordering.

## Client autoconfiguration endpoints

Dmail serves these public endpoints itself (no separate static files needed):

| Client | URL |
|---|---|
| Thunderbird `autoconfig.<domain>` | `https://autoconfig.example.com/mail/config-v1.1.xml?emailaddress=user@example.com` |
| Thunderbird `.well-known` | `https://example.com/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=user@example.com` |
| Path form | `https://mail.example.com/autoconfig/example.com/mail/config-v1.1.xml` |
| Outlook Autodiscover | `POST https://autodiscover.example.com/autodiscover/autodiscover.xml` (or `/Autodiscover/Autodiscover.xml`) |

The hostname returned to clients comes from `DMAIL_MAIL_HOSTNAME` in `.env`;
when unset it falls back to `mail.<email-domain>`. The reverse proxy must pass
the original `Host` header (`$host` in Nginx; Caddy does this by default) and
must allow XML request bodies for Autodiscover (small; the Dmail endpoint
enforces a 16 KiB limit).
