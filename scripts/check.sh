#!/usr/bin/env bash
# Run the same checks as CI before pushing.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

usage() {
  cat <<'EOF'
Usage: ./scripts/check.sh

Runs the local preflight equivalent to CI:
  - Rust formatting, clippy, and tests
  - Shell syntax and ShellCheck
  - Python script tests, secret scan, and third-party notice check
  - Web dependency install, type/Svelte checks, and production build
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

for command in cargo node npm python3 shellcheck; do
  if ! command -v "$command" >/dev/null 2>&1; then
    printf '[ERROR] Required command not found: %s\n' "$command" >&2
    exit 1
  fi
done

section() {
  printf '\n== %s ==\n' "$*"
}

section "Rust formatting"
cargo fmt --all -- --check

section "Rust clippy"
cargo clippy --workspace --all-targets -- -D warnings

section "Rust tests"
cargo test --workspace --all-targets --locked

section "Shell scripts"
bash -n scripts/*.sh
shellcheck scripts/*.sh

section "Python script tests"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p '*_test.py' -v

section "Secret scan"
python3 scripts/secret_scan.py

section "Third-party notices"
python3 scripts/generate_notice.py --check

section "Web checks"
(
  cd apps/web
  npm ci
  npm run check
  npm run build
)

section "All checks passed"
