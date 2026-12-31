#!/bin/sh
# Certbot --deploy-hook example for Dmail's Stalwart certificate deployment.
# Certbot exports RENEWED_LINEAGE and RENEWED_DOMAINS to deploy hooks.
set -eu

DMAIL_DIR="${DMAIL_DIR:-/opt/dmail}"
RENEWED="${RENEWED_DOMAINS:-}"
MAIL_HOSTNAME="${DMAIL_TLS_HOSTNAME:-${RENEWED%% *}}"
LINEAGE="${RENEWED_LINEAGE:-}"

if [ -z "$LINEAGE" ] || [ -z "$MAIL_HOSTNAME" ]; then
  echo "RENEWED_LINEAGE and RENEWED_DOMAINS (or DMAIL_TLS_HOSTNAME) are required." >&2
  exit 2
fi

exec "$DMAIL_DIR/scripts/deploy-stalwart-cert.sh" \
  --cert "$LINEAGE/fullchain.pem" \
  --key "$LINEAGE/privkey.pem" \
  --hostname "$MAIL_HOSTNAME" \
  --env-file "$DMAIL_DIR/.env"
