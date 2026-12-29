#!/usr/bin/env bash
# Install the host-side dmail-updater systemd service.
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
PROJECT="${DMAIL_COMPOSE_PROJECT:-dmail}"
SERVICE_USER="${SUDO_USER:-$(id -un)}"
SOCKET="$ROOT_DIR/run/dmail-updater/updater.sock"
SOCKET_MODE="${DMAIL_UPDATER_SOCKET_MODE:-0660}"
SOCKET_UID=""
SOCKET_GID=""
UNIT_DIR="/etc/systemd/system"
NO_START=0
NO_ENABLE=0

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install-updater.sh [options]

Installs and starts the host-side dmail-updater systemd service. The service
verifies signed official Dmail release manifests before touching Docker or
Dmail data; the Dmail container itself never mounts the Docker socket.

Options:
  --project NAME       Docker Compose project name (default: dmail)
  --env-file PATH      Dmail .env file (default: <repo>/.env)
  --user USER          Run the service as USER (default: $SUDO_USER or current user)
  --socket PATH        Unix socket path (default: <repo>/run/dmail-updater/updater.sock)
  --socket-mode MODE   Socket permission mode, octal (default: 0660)
  --socket-uid UID     Optional socket owner UID (requires appropriate privilege)
  --socket-gid GID     Optional socket owner GID (requires appropriate privilege)
  --unit-dir PATH      systemd unit directory (default: /etc/systemd/system)
  --no-start           Write the unit but do not start/restart it
  --no-enable          Do not enable the unit at boot
  -h, --help           Show this help

Notes:
  - For rootless Docker or whenever the container UID/GID does not match the
    service user, pass --socket-mode 0666 or matching --socket-uid/--socket-gid
    so the Dmail container can connect to the narrow socket.
  - Keep this repository checkout in place: the unit runs scripts/dmail-updater.py
    and uses compose.yaml/.env from this directory.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT="${2:?--project requires a value}"
      shift 2
      ;;
    --env-file)
      ENV_FILE="${2:?--env-file requires a value}"
      shift 2
      ;;
    --user)
      SERVICE_USER="${2:?--user requires a value}"
      shift 2
      ;;
    --socket)
      SOCKET="${2:?--socket requires a value}"
      shift 2
      ;;
    --socket-mode)
      SOCKET_MODE="${2:?--socket-mode requires a value}"
      shift 2
      ;;
    --socket-uid)
      SOCKET_UID="${2:?--socket-uid requires a value}"
      shift 2
      ;;
    --socket-gid)
      SOCKET_GID="${2:?--socket-gid requires a value}"
      shift 2
      ;;
    --unit-dir)
      UNIT_DIR="${2:?--unit-dir requires a value}"
      shift 2
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --no-enable)
      NO_ENABLE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done

for command in python3 openssl systemctl; do
  command -v "$command" >/dev/null 2>&1 || die "$command is required"
done
if ! command -v docker >/dev/null 2>&1; then
  printf 'WARN: docker was not found in PATH; the service will need it in its systemd PATH.\n' >&2
fi

[[ "$SERVICE_USER" != "" ]] || die "Service user must not be empty."
id "$SERVICE_USER" >/dev/null 2>&1 || die "User $SERVICE_USER does not exist."
SERVICE_UID="$(id -u "$SERVICE_USER")"
SERVICE_GROUP="$(id -gn "$SERVICE_USER")"
SERVICE_HOME="$(getent passwd "$SERVICE_USER" | cut -d: -f6)"
[[ -n "$SERVICE_HOME" ]] || SERVICE_HOME="$ROOT_DIR"
[[ -f "$ENV_FILE" ]] || die "Environment file not found: $ENV_FILE (run scripts/setup.sh first)"
[[ -f "$ROOT_DIR/compose.yaml" ]] || die "compose.yaml not found in $ROOT_DIR"
[[ "$SOCKET_MODE" =~ ^[0-7]{3,4}$ ]] || die "--socket-mode must be an octal mode such as 0660"
[[ -z "$SOCKET_UID" || "$SOCKET_UID" =~ ^[0-9]+$ ]] || die "--socket-uid must be numeric"
[[ -z "$SOCKET_GID" || "$SOCKET_GID" =~ ^[0-9]+$ ]] || die "--socket-gid must be numeric"
for path in "$ROOT_DIR" "$ENV_FILE" "$SOCKET"; do
  if [[ "$path" == *$'\n'* ]]; then
    die "Paths with newlines are not supported."
  fi
done

# Ensure the bind mount source directory exists (compose mounts it read-only).
mkdir -p "$(dirname "$SOCKET")"
chmod 755 "$ROOT_DIR/run" "$(dirname "$SOCKET")"

XDG_RUNTIME_LINE=""
if [[ -d "/run/user/$SERVICE_UID" ]]; then
  XDG_RUNTIME_LINE="Environment=XDG_RUNTIME_DIR=/run/user/$SERVICE_UID"
fi

EXTRA_ARGS=""
if [[ -n "$SOCKET_UID" ]]; then
  EXTRA_ARGS+=" --socket-uid $SOCKET_UID"
fi
if [[ -n "$SOCKET_GID" ]]; then
  EXTRA_ARGS+=" --socket-gid $SOCKET_GID"
fi

mkdir -p "$UNIT_DIR"
UNIT_FILE="$UNIT_DIR/dmail-updater.service"
TMP_UNIT="$(mktemp "${TMPDIR:-/tmp}/dmail-updater-unit.XXXXXX")"
trap 'rm -f "$TMP_UNIT"' EXIT
cat >"$TMP_UNIT" <<EOF
[Unit]
Description=Dmail verified updater service
Documentation=https://github.com/danar112/Dmail-mail-server/blob/main/docs/updates.md
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_GROUP
WorkingDirectory=$ROOT_DIR
Environment=HOME=$SERVICE_HOME
${XDG_RUNTIME_LINE}
Environment=DMAIL_UPDATER_SOCKET=$SOCKET
Environment=DMAIL_UPDATER_STATE_DIR=/var/lib/dmail-updater
Environment=DMAIL_UPDATER_COMPOSE_FILE=$ROOT_DIR/compose.yaml
Environment=DMAIL_UPDATER_ENV_FILE=$ENV_FILE
Environment=DMAIL_UPDATER_PROJECT=$PROJECT
Environment=DMAIL_UPDATER_SOCKET_MODE=$SOCKET_MODE
StateDirectory=dmail-updater
StateDirectoryMode=0700
ExecStart=/usr/bin/env python3 $ROOT_DIR/scripts/dmail-updater.py --socket $SOCKET --state-dir /var/lib/dmail-updater --compose-file $ROOT_DIR/compose.yaml --env-file $ENV_FILE --project $PROJECT --socket-mode $SOCKET_MODE$EXTRA_ARGS
Restart=on-failure
RestartSec=2
TimeoutStopSec=20
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
install -m 0644 "$TMP_UNIT" "$UNIT_FILE"
rm -f "$TMP_UNIT"
trap - EXIT
printf 'Installed %s (user=%s, project=%s, socket=%s, mode=%s)\n' \
  "$UNIT_FILE" "$SERVICE_USER" "$PROJECT" "$SOCKET" "$SOCKET_MODE"

if [[ "$UNIT_DIR" != "/etc/systemd/system" ]]; then
  printf 'Unit written outside /etc/systemd/system; skipping systemctl actions.\n'
  exit 0
fi
if [[ "$NO_START" -eq 0 || "$NO_ENABLE" -eq 0 ]]; then
  systemctl daemon-reload
fi
if [[ "$NO_ENABLE" -eq 0 ]]; then
  systemctl enable dmail-updater.service
fi
if [[ "$NO_START" -eq 0 ]]; then
  systemctl restart dmail-updater.service
  printf 'dmail-updater service started. Check: systemctl status dmail-updater\n'
fi
