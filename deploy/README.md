# Deployment examples

These files are ready-to-adapt reverse-proxy examples for the generic Docker
installation path in [`docs/INSTALL.md`](../docs/INSTALL.md). They proxy HTTPS
traffic to Dmail on loopback (`127.0.0.1:8080` by default), preserve the
`Host` header, raise the request body limit for webmail attachments, and turn
off response buffering for the SSE stream (`/api/v1/mail/events`).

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
