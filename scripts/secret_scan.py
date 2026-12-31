#!/usr/bin/env python3
"""Scan repository text files for committed secrets and forbidden key files.

This is a fast, dependency-free defense-in-depth check that complements
GitHub secret scanning and push protection. It never prints matched secret
values; only the file, line number, and pattern name are reported.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from collections.abc import Iterable

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
    (
        "private key block",
        re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"),
    ),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "Stripe live key",
        re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b"),
    ),
    ("npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    (
        "PyPI upload token",
        re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}\b"),
    ),
    ("Docker personal access token", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}\b")),
    (
        "OpenAI/Anthropic API key",
        re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b"),
    ),
)

FORBIDDEN_PATH = re.compile(
    r"(?:^|/)(?:"
    r"id_(?:rsa|dsa|ecdsa|ed25519)"
    r"|[^/]+\.(?:pem|key|p12|pfx|jks|keystore|sqlite|sqlite3|db|sqlite-wal|sqlite-shm)"
    r"|\.env(?:\.[^/]+)?"
    r")$"
)
ALLOWED_PATH_SUFFIXES = (".example",)
ALLOW_MARKER = "secret-scan: allow"
MAX_FILE_BYTES = 2 * 1024 * 1024


def path_is_forbidden(path: str) -> bool:
    """Return True for tracked paths that must not contain private material."""
    normalized = path.replace("\\", "/")
    if normalized.endswith(ALLOWED_PATH_SUFFIXES):
        return False
    return bool(FORBIDDEN_PATH.search(normalized))


def scan_text(path: str, text: str) -> list[str]:
    """Return human-readable findings for a single file's text."""
    findings: list[str] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARKER in line:
            continue
        for name, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(f"{path}:{line_number}: possible {name}")
    return findings


def tracked_files(root: pathlib.Path) -> list[str]:
    """List tracked and non-ignored untracked files relative to the repo root."""
    result = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    paths = [entry.decode("utf-8", errors="replace") for entry in result.stdout.split(b"\0")]
    return sorted(path for path in paths if path)


def scan_repository(root: pathlib.Path) -> list[str]:
    """Scan paths and text content in a Git repository working tree."""
    findings: list[str] = []
    for relative in tracked_files(root):
        if path_is_forbidden(relative):
            findings.append(f"{relative}: forbidden key, database, or .env path")
            continue
        path = root / relative
        try:
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError as error:
            findings.append(f"{relative}: could not read file: {error}")
            continue
        if b"\0" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")
        findings.extend(scan_text(relative, text))
    return findings


def history_findings(root: pathlib.Path) -> list[str]:
    """Scan added lines and forbidden paths across the full Git history."""
    result = subprocess.run(
        [
            "git",
            "log",
            "--all",
            "--patch",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            "--format=commit %H",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        errors="replace",
        check=True,
    )
    findings: list[str] = []
    commit = "unknown"
    path = ""
    new_line = 0
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for line in result.stdout.splitlines():
        if line.startswith("commit "):
            commit = line.split(" ", 1)[1].strip()
            path = ""
            continue
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            candidate = parts[1] if len(parts) == 2 else ""
            if candidate and path_is_forbidden(candidate):
                findings.append(
                    f"{commit[:12]}: {candidate}: forbidden key, database, or .env path"
                )
            path = ""
            continue
        if line.startswith("+++ b/"):
            path = line[6:]
            continue
        if line.startswith("+++ /dev/null"):
            path = ""
            continue
        match = hunk_re.match(line)
        if match:
            new_line = int(match.group(1))
            continue
        if not path or not line.startswith("+"):
            continue
        content = line[1:]
        if ALLOW_MARKER not in content:
            for name, pattern in SECRET_PATTERNS:
                if pattern.search(content):
                    findings.append(
                        f"{commit[:12]}:{path}:{new_line}: possible {name}"
                    )
        new_line += 1
    return findings


def apply_history_baseline(findings: list[str], root: pathlib.Path) -> list[str]:
    """Drop known historical synthetic-fixture findings listed in the baseline."""
    baseline_path = root / ".secret-scan-history-baseline.json"
    if not baseline_path.is_file():
        return findings
    raw = json.loads(baseline_path.read_text())
    ignored = set(raw.get("findings", []))
    return [finding for finding in findings if finding not in ignored]


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Git repository root to scan (default: repository containing this script)",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="scan added lines and paths across the full git history",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        if args.history:
            findings = apply_history_baseline(history_findings(root), root)
        else:
            findings = scan_repository(root)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"secret scan failed to enumerate repository files: {error}", file=sys.stderr)
        return 2
    if findings:
        print("Potential committed secrets detected:", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        return 1
    print("No committed secrets detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
