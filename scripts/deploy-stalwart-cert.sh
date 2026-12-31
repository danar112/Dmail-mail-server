#!/usr/bin/env bash
# Deploy a renewed TLS certificate/key to Stalwart and reload TLS certificates.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT_DIR/scripts/deploy_stalwart_cert.py" "$@"
