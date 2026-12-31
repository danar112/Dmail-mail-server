#!/usr/bin/env bash
# Dmail preflight check. Read-only: this script does not modify the system.
set -uo pipefail

MIN_DOCKER_VERSION="24.0.0"
MIN_COMPOSE_VERSION="2.0.0"
MAIL_PORTS=(25 110 143 465 587 993 995 4190)
ERRORS=0
WARNINGS=0

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/preflight.sh

Checks the host before installing Dmail:
  - operating system
  - Docker Engine and Docker Compose versions
  - mail ports that must not be occupied by another service
  - NTP synchronization, disk space, CPU, memory, and network addresses

The script is read-only and exits non-zero when a blocking issue is found.
EOF
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

if [[ $# -gt 0 ]]; then
  usage >&2
  exit 2
fi

section() {
  printf '\n== %s ==\n' "$*"
}

ok() {
  printf '  [ OK ] %s\n' "$*"
}

warn() {
  WARNINGS=$((WARNINGS + 1))
  printf '  [WARN] %s\n' "$*"
}

fail() {
  ERRORS=$((ERRORS + 1))
  printf '  [FAIL] %s\n' "$*"
}

version_ge() {
  local have="${1#v}"
  local need="${2#v}"
  [[ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -n 1)" == "$need" ]]
}

printf 'Dmail preflight check (read-only)\n'

section "Operating system"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  ok "OS: ${PRETTY_NAME:-unknown}"
else
  warn "Cannot read /etc/os-release; unable to confirm the operating system."
fi

if command -v systemctl >/dev/null 2>&1; then
  ok "systemd is available (required for automatic updates and timers)."
else
  warn "systemd was not found; Dmail automatic updates and timers will not be available."
fi

section "Docker"
docker_cli_version=""
if command -v docker >/dev/null 2>&1; then
  docker_cli_version="$(docker --version 2>/dev/null | sed -nE 's/.*[Vv]ersion ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | head -n 1)"
  if [[ -z "$docker_cli_version" ]]; then
    warn "Docker CLI is installed but its version could not be parsed."
  elif version_ge "$docker_cli_version" "$MIN_DOCKER_VERSION"; then
    ok "Docker CLI ${docker_cli_version} (minimum ${MIN_DOCKER_VERSION})."
  else
    fail "Docker CLI ${docker_cli_version} is older than the required ${MIN_DOCKER_VERSION}."
  fi
else
  fail "Docker is not installed. Install Docker Engine ${MIN_DOCKER_VERSION} or newer first."
fi

if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    docker_server_version="$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
    if [[ -n "$docker_server_version" ]]; then
      if version_ge "$docker_server_version" "$MIN_DOCKER_VERSION"; then
        ok "Docker daemon is reachable (server ${docker_server_version})."
      else
        fail "Docker server ${docker_server_version} is older than the required ${MIN_DOCKER_VERSION}."
      fi
    else
      fail "Docker daemon is reachable but its version could not be read."
    fi

    if docker compose version >/dev/null 2>&1; then
      compose_version="$(docker compose version --short 2>/dev/null | sed 's/^v//' | head -n 1)"
      if [[ -z "$compose_version" ]]; then
        compose_version="$(docker compose version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
      fi
      if [[ -z "$compose_version" ]]; then
        warn "Docker Compose is installed but its version could not be parsed."
      elif version_ge "$compose_version" "$MIN_COMPOSE_VERSION"; then
        ok "Docker Compose ${compose_version} (minimum ${MIN_COMPOSE_VERSION})."
      else
        fail "Docker Compose ${compose_version} is older than the required ${MIN_COMPOSE_VERSION}."
      fi
    else
      fail "Docker Compose plugin is not available. Install docker-compose-plugin ${MIN_COMPOSE_VERSION} or newer."
    fi
  else
    fail "Docker daemon is not reachable. Is it running, and is this user in the docker group (or run this script with sudo)?"
  fi
fi

section "Mail ports"
if command -v ss >/dev/null 2>&1; then
  listening_ports="$(ss -H -ltn 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un)"
  for port in "${MAIL_PORTS[@]}"; do
    if grep -Fxq "$port" <<<"$listening_ports"; then
      fail "Port ${port} is already in use. Stop the mail service using it (for example Postfix or Exim) before installing Dmail."
    else
      ok "Port ${port} is free."
    fi
  done

  web_ports_in_use=""
  for port in 80 443; do
    if grep -Fxq "$port" <<<"$listening_ports"; then
      web_ports_in_use="${web_ports_in_use:+${web_ports_in_use}, }${port}"
    fi
  done
  if [[ -n "$web_ports_in_use" ]]; then
    ok "Port(s) ${web_ports_in_use} in use; this is expected when CloudPanel or another reverse proxy is installed."
  else
    warn "No listener found on ports 80/443. Dmail requires a reverse proxy with TLS for its web interface."
  fi

  for port in 8080 8081; do
    if grep -Fxq "$port" <<<"$listening_ports"; then
      ok "Loopback port ${port} is in use (common on CloudPanel); fresh setup auto-selects a free 18080+ port."
    else
      ok "Loopback port ${port} is free."
    fi
  done
else
  warn "ss is not available; skipping port checks. Install iproute2 to enable them."
fi

section "Time"
if command -v timedatectl >/dev/null 2>&1; then
  ntp_synced="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
  if [[ "$ntp_synced" == "yes" ]]; then
    ok "System clock is NTP-synchronized."
  elif [[ "$ntp_synced" == "no" ]]; then
    warn "System clock is not NTP-synchronized. TOTP and TLS validation can fail. Run: sudo timedatectl set-ntp true"
  else
    warn "NTP synchronization status could not be determined. Verify with: timedatectl status"
  fi
else
  warn "timedatectl is not available; ensure NTP is active on the host."
fi

section "Storage, CPU, and memory"
if available_kb="$(df -Pk / 2>/dev/null | awk 'NR==2 {print $4}')" && [[ -n "$available_kb" ]]; then
  available_gb="$((available_kb / 1024 / 1024))"
  if (( available_kb < 5 * 1024 * 1024 )); then
    fail "Less than 5 GB free on /. Dmail needs space for images, mailboxes, and backups."
  elif (( available_kb < 10 * 1024 * 1024 )); then
    warn "Less than 10 GB free on / (${available_gb} GB). Consider freeing space before adding mailboxes and backups."
  else
    ok "Free space on /: ${available_gb} GB."
  fi
else
  warn "Free disk space could not be determined."
fi

cpu_cores="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
if [[ "$cpu_cores" =~ ^[0-9]+$ && "$cpu_cores" -ge 1 ]]; then
  if (( cpu_cores > 6 )); then
    ok "CPU: ${cpu_cores} cores (>6). Default setup pulls the prebuilt image; source builds use full Cargo parallelism."
  else
    ok "CPU: ${cpu_cores} cores (<=6). Default setup pulls the prebuilt image; source builds are CPU-limited automatically."
  fi
else
  warn "CPU core count could not be determined."
fi

if [[ -r /proc/meminfo ]]; then
  memory_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  if [[ -n "$memory_kb" ]]; then
    memory_gb="$((memory_kb / 1024 / 1024))"
    if (( memory_kb < 2 * 1024 * 1024 )); then
      warn "Total memory is below 2 GB (${memory_gb} GB). Use the default prebuilt image (do not build from source), add a 2 GB swap file, and prefer a lightweight reverse proxy without CloudPanel for a 1 GB trial. 4 GB is recommended for CloudPanel + Dmail."
    elif (( memory_kb < 4 * 1024 * 1024 )); then
      warn "Total memory is below 4 GB (${memory_gb} GB). The prebuilt image is recommended; CloudPanel may be tight. 4 GB is recommended for CloudPanel + Dmail."
    else
      ok "Total memory: ${memory_gb} GB."
    fi
  fi
else
  warn "Memory information could not be read from /proc/meminfo."
fi

section "Network"
if command -v ip >/dev/null 2>&1; then
  ip -brief addr 2>/dev/null | sed 's/^/  /'
  ok "Confirm the addresses above are your intended public IPv4/IPv6 addresses."
else
  warn "The ip command is not available; check network addresses manually."
fi

printf '\n== Summary ==\n'
printf '  Errors:   %d\n' "$ERRORS"
printf '  Warnings: %d\n' "$WARNINGS"

if (( ERRORS > 0 )); then
  printf '\nPreflight failed: resolve the [FAIL] items before installing Dmail.\n'
  exit 1
fi

printf '\nPreflight passed. Review the warnings before continuing.\n'
exit 0
