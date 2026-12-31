#!/usr/bin/env python3
"""Release gates for cadence and required CI checks."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from typing import Any

HOTFIX_RE = re.compile(r"\[hotfix\]", re.IGNORECASE)
DEFAULT_REQUIRED_CHECKS = (
    "Rust checks",
    "Script checks",
    "Web checks",
    "Secret scan",
    "History secret scan",
    "Dependency audit",
    "Analyze (rust)",
    "Analyze (javascript-typescript)",
    "Analyze (python)",
)
PASSING_CONCLUSIONS = {"success", "neutral", "skipped"}
FAILING_CONCLUSIONS = {
    "failure",
    "cancelled",
    "timed_out",
    "action_required",
    "startup_failure",
    "stale",
}


class GateError(RuntimeError):
    """Raised when a release gate fails."""


def is_hotfix_release(release_body: str) -> bool:
    return bool(HOTFIX_RE.search(release_body or ""))


def evaluate_cadence(
    change_count: int | None,
    minimum: int,
    release_body: str,
    *,
    previous_tag: str | None = None,
) -> str:
    """Return a human-readable reason when the cadence gate passes."""
    if is_hotfix_release(release_body):
        return "Hotfix release marker found; cadence gate bypassed."
    if change_count is None:
        return "No previous release tag found; cadence gate skipped for first release."
    if change_count < minimum:
        previous = f" since {previous_tag}" if previous_tag else ""
        raise GateError(
            f"Only {change_count} commit(s){previous}; release cadence requires at least "
            f"{minimum} changes. Publish a hotfix by including [hotfix] in the release notes."
        )
    previous = f" since {previous_tag}" if previous_tag else ""
    return f"{change_count} commit(s){previous} satisfy the {minimum}-change release cadence."


def previous_release_tag(root: pathlib.Path, tag: str) -> str | None:
    result = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD^"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    candidate = result.stdout.strip()
    return candidate if candidate and candidate != tag else None


def commit_count(root: pathlib.Path, start: str, end: str = "HEAD") -> int:
    result = subprocess.run(
        ["git", "rev-list", "--count", f"{start}..{end}"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return int(result.stdout.strip())


def fetch_check_runs(repo: str, commit: str, token: str) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    page = 1
    while True:
        url = (
            f"https://api.github.com/repos/{repo}/commits/{commit}/check-runs"
            f"?per_page=100&page={page}"
        )
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "User-Agent": "dmail-release-gate",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:300]
            if error.code in (429, 500, 502, 503, 504):
                raise GateError(f"GitHub API transient error {error.code}: {detail}") from error
            raise GateError(f"GitHub API error {error.code}: {detail}") from error
        batch = payload.get("check_runs", [])
        runs.extend(batch)
        if len(batch) < 100 or len(runs) >= int(payload.get("total_count", len(runs))):
            return runs
        page += 1


def latest_by_name(runs: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for run in runs:
        name = run.get("name")
        if not name:
            continue
        existing = latest.get(name)
        if existing is None or str(run.get("started_at") or "") >= str(
            existing.get("started_at") or ""
        ):
            latest[name] = run
    return latest


def evaluate_check_runs(
    runs: Sequence[dict[str, Any]], required: Sequence[str]
) -> tuple[list[str], list[str]]:
    """Return (failed, pending) for required check names."""
    by_name = latest_by_name(runs)
    failed: list[str] = []
    pending: list[str] = []
    for name in required:
        run = by_name.get(name)
        if run is None:
            pending.append(name)
            continue
        if run.get("status") != "completed":
            pending.append(name)
            continue
        conclusion = str(run.get("conclusion") or "")
        if conclusion in PASSING_CONCLUSIONS:
            continue
        if conclusion in FAILING_CONCLUSIONS:
            failed.append(f"{name} ({conclusion})")
        else:
            failed.append(f"{name} (unexpected conclusion: {conclusion or 'none'})")
    return failed, pending


def wait_for_required_checks(
    repo: str,
    commit: str,
    token: str,
    required: Sequence[str],
    *,
    timeout: int = 1200,
    interval: int = 15,
    fetch: Callable[[str, str, str], list[dict[str, Any]]] = fetch_check_runs,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    deadline = clock() + timeout
    last_pending: list[str] = list(required)
    while True:
        runs = fetch(repo, commit, token)
        failed, pending = evaluate_check_runs(runs, required)
        if failed:
            raise GateError("Required checks failed: " + ", ".join(failed))
        if not pending:
            return f"All {len(required)} required checks passed for {commit}."
        last_pending = pending
        if clock() >= deadline:
            raise GateError(
                f"Timed out after {timeout}s waiting for required checks: "
                + ", ".join(last_pending)
            )
        sleep(interval)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    cadence = subparsers.add_parser("cadence", help="check release cadence against previous tag")
    cadence.add_argument("--tag", required=True)
    cadence.add_argument("--min-changes", type=int, default=7)
    cadence.add_argument("--release-body", default="")
    cadence.add_argument("--root", type=pathlib.Path, default=pathlib.Path.cwd())

    checks = subparsers.add_parser("checks", help="wait for required GitHub checks")
    checks.add_argument("--repo", required=True)
    checks.add_argument("--commit", required=True)
    checks.add_argument("--token", required=True)
    checks.add_argument("--timeout", type=int, default=1200)
    checks.add_argument("--interval", type=int, default=15)
    checks.add_argument(
        "--required-check",
        action="append",
        dest="required_checks",
        default=[],
        help="required check name (repeatable; defaults to Dmail required checks)",
    )
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "cadence":
            root = args.root.resolve()
            previous = previous_release_tag(root, args.tag)
            changes = (
                commit_count(root, previous) if previous is not None else None
            )
            print(
                evaluate_cadence(
                    changes,
                    args.min_changes,
                    args.release_body,
                    previous_tag=previous,
                )
            )
            return 0
        required = list(args.required_checks or DEFAULT_REQUIRED_CHECKS)
        print(
            wait_for_required_checks(
                args.repo,
                args.commit,
                args.token,
                required,
                timeout=args.timeout,
                interval=args.interval,
            )
        )
        return 0
    except (GateError, subprocess.CalledProcessError, OSError) as error:
        print(f"release gate failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
