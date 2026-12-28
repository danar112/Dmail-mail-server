#!/usr/bin/env python3
"""Dmail RAM benchmark harness.

Measures the Stalwart and Dmail containers of a running Dmail Docker Compose
stack during an idle phase and a read-only webmail (or public HTTP) load phase,
then evaluates the result against per-container budgets and a regression
baseline. Results are written as JSON and Markdown under docs/benchmarks/.

The harness requires only the Python standard library and the Docker CLI. It
never prints or stores credentials, cookies, or email content in its reports.
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import platform
import re
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
SERVICES = ("stalwart", "dmail")
COMPONENTS = ("stalwart", "dmail", "total")
SUMMARY_STATS = ("mean_mib", "peak_mib")
DEFAULT_REGRESSION_THRESHOLD_PERCENT = 10.0

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_OUTPUT_DIR = REPO_ROOT / "docs" / "benchmarks"
DEFAULT_BUDGETS = DEFAULT_OUTPUT_DIR / "budgets.json"
DEFAULT_BASELINE = DEFAULT_OUTPUT_DIR / "baseline.json"

_MEMORY_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)\s*$")
_UNIT_TO_BYTES = {
    "b": 1.0,
    "kb": 1000.0,
    "kib": 1024.0,
    "mb": 1000.0**2,
    "mib": 1024.0**2,
    "gb": 1000.0**3,
    "gib": 1024.0**3,
    "tb": 1000.0**4,
    "tib": 1024.0**4,
    "pb": 1000.0**5,
    "pib": 1024.0**5,
}


class BenchmarkError(RuntimeError):
    """A setup, measurement, or report error that should be shown to the user."""


class HttpRequestError(Exception):
    """A transport-level error while issuing a benchmark HTTP request."""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        return str(path)


def sanitize_label(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-")
    return cleaned or "local"


# ---------------------------------------------------------------------------
# Parsing, statistics, and check evaluation
# ---------------------------------------------------------------------------


def parse_mem_usage(text: str) -> float:
    """Parse Docker's ``MemUsage`` field (``82.5MiB / 15.3GiB``) into MiB."""
    used = text.split("/", 1)[0].strip()
    match = _MEMORY_RE.match(used)
    if not match:
        raise ValueError(f"Unrecognised memory usage value: {text!r}")
    number = float(match.group(1))
    unit = match.group(2).lower()
    factor = _UNIT_TO_BYTES.get(unit)
    if factor is None:
        raise ValueError(f"Unrecognised memory unit: {match.group(2)!r}")
    return round(number * factor / (1024.0 * 1024.0), 3)


def summarize_samples(samples: list[float]) -> dict[str, Any]:
    if not samples:
        raise ValueError("At least one memory sample is required")
    ordered = sorted(float(value) for value in samples)
    return {
        "count": len(ordered),
        "min_mib": round(ordered[0], 2),
        "median_mib": round(statistics.median(ordered), 2),
        "mean_mib": round(sum(ordered) / len(ordered), 2),
        "peak_mib": round(ordered[-1], 2),
    }


def flatten_budgets(config: dict[str, Any]) -> dict[str, float]:
    """Flatten nested phase/component/stat budgets into dotted metric keys."""
    budgets = config.get("budgets", config)
    if not isinstance(budgets, dict):
        raise BenchmarkError("Budget file must contain a `budgets` object.")
    result: dict[str, float] = {}
    for phase, phase_budgets in budgets.items():
        if phase in {
            "schema_version",
            "regression_threshold_percent",
            "policy",
            "description",
        }:
            continue
        if "." in phase and isinstance(phase_budgets, (int, float)):
            result[phase] = float(phase_budgets)
            continue
        if not isinstance(phase_budgets, dict):
            continue
        for component, component_budgets in phase_budgets.items():
            if "." in component and isinstance(component_budgets, (int, float)):
                result[component] = float(component_budgets)
                continue
            if not isinstance(component_budgets, dict):
                continue
            for stat, value in component_budgets.items():
                if not isinstance(value, (int, float)):
                    continue
                if "." in stat:
                    result[stat] = float(value)
                else:
                    result[f"{phase}.{component}.{stat}"] = float(value)
    return result


def extract_metrics(report: dict[str, Any]) -> dict[str, float]:
    """Extract comparable phase/component/stat memory metrics from a report."""
    metrics: dict[str, float] = {}
    results = report.get("results", {})
    if not isinstance(results, dict):
        return metrics
    for phase in ("idle", "load"):
        phase_data = results.get(phase)
        if not isinstance(phase_data, dict):
            continue
        summary = phase_data.get("summary", {})
        if not isinstance(summary, dict):
            continue
        for component in COMPONENTS:
            component_summary = summary.get(component)
            if not isinstance(component_summary, dict):
                continue
            for stat in SUMMARY_STATS:
                value = component_summary.get(stat)
                if isinstance(value, (int, float)):
                    metrics[f"{phase}.{component}.{stat}"] = round(float(value), 3)
    return metrics


def evaluate_report(
    report: dict[str, Any],
    baseline: dict[str, Any] | None,
    budgets_config: dict[str, Any],
    threshold_percent: float,
) -> dict[str, Any]:
    """Evaluate budget limits, >threshold baseline regressions, and load errors."""
    metrics = extract_metrics(report)
    flattened_budgets = flatten_budgets(budgets_config)
    failures: list[str] = []

    budget_checks: list[dict[str, Any]] = []
    for metric, budget in sorted(flattened_budgets.items()):
        if metric not in metrics:
            continue
        value = metrics[metric]
        status = "ok" if value <= budget else "exceeded"
        check = {
            "metric": metric,
            "value_mib": value,
            "budget_mib": budget,
            "status": status,
        }
        if status == "exceeded":
            check["over_by_mib"] = round(value - budget, 2)
            failures.append(
                f"{metric} {value:.2f} MiB exceeds budget {budget:.2f} MiB"
            )
        budget_checks.append(check)

    baseline_metrics: dict[str, Any] = {}
    if isinstance(baseline, dict) and isinstance(baseline.get("metrics"), dict):
        baseline_metrics = baseline["metrics"]
    comparisons: list[dict[str, Any]] = []
    if baseline_metrics:
        for metric, base_value in sorted(baseline_metrics.items()):
            if metric not in metrics or not isinstance(base_value, (int, float)):
                continue
            current = metrics[metric]
            base = float(base_value)
            if base > 0:
                change_pct: float | None = round(
                    (current - base) / base * 100.0, 2
                )
                if change_pct > threshold_percent:
                    status = "regression"
                elif change_pct < -threshold_percent:
                    status = "improvement"
                else:
                    status = "ok"
            else:
                change_pct = None
                status = "regression" if current > base else "ok"
            comparison = {
                "metric": metric,
                "baseline_mib": round(base, 2),
                "current_mib": current,
                "change_percent": change_pct,
                "status": status,
            }
            comparisons.append(comparison)
            if status == "regression":
                if change_pct is None:
                    failures.append(
                        f"{metric} {current:.2f} MiB is above baseline "
                        f"{base:.2f} MiB"
                    )
                else:
                    failures.append(
                        f"{metric} {current:.2f} MiB is {change_pct:.2f}% above "
                        f"baseline {base:.2f} MiB (threshold {threshold_percent:.1f}%)"
                    )
        baseline_status = (
            "regression"
            if any(item["status"] == "regression" for item in comparisons)
            else "ok"
        )
    else:
        baseline_status = "no_baseline"

    load_check: dict[str, Any] | None = None
    results = report.get("results", {})
    load_results = results.get("load") if isinstance(results, dict) else None
    if isinstance(load_results, dict):
        requests = load_results.get("requests")
        if isinstance(requests, dict):
            load_errors = int(requests.get("errors", 0))
            load_check = {
                "total_requests": int(requests.get("total", 0)),
                "errors": load_errors,
                "status": "ok" if load_errors == 0 else "failed",
            }
            if load_errors > 0:
                failures.append(
                    f"load phase recorded {load_errors} request error(s)"
                )

    passed = not failures
    return {
        "policy": (
            "Soft investigation budgets and a >10% baseline regression threshold; "
            "Dmail does not enforce hard runtime RAM caps."
        ),
        "regression_threshold_percent": threshold_percent,
        "baseline": {
            "status": baseline_status,
            "source_report": (
                baseline.get("source_report") if isinstance(baseline, dict) else None
            ),
            "dmail_version": (
                baseline.get("dmail_version") if isinstance(baseline, dict) else None
            ),
            "updated_at": (
                baseline.get("updated_at") if isinstance(baseline, dict) else None
            ),
        },
        "budgets": budget_checks,
        "regression": comparisons,
        "load_errors": load_check,
        "passed": passed,
        "failures": failures,
    }


def build_baseline(
    report: dict[str, Any], source_report: str
) -> dict[str, Any]:
    environment = report.get("environment", {})
    images = environment.get("images", {}) if isinstance(environment, dict) else {}
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": report.get("generated_at"),
        "dmail_version": report.get("dmail_version"),
        "environment_label": report.get("label"),
        "source_report": source_report,
        "images": images,
        "metrics": extract_metrics(report),
    }


# ---------------------------------------------------------------------------
# Docker discovery, metadata, and memory sampling
# ---------------------------------------------------------------------------


def run_command(args: list[str], timeout: float = 30.0) -> str:
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BenchmarkError(f"Required command not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BenchmarkError(
            f"Command timed out after {timeout:.0f}s: {' '.join(args)}"
        ) from exc
    if completed.returncode != 0:
        lines = [line for line in completed.stderr.splitlines() if line.strip()]
        detail = lines[-1] if lines else f"exit status {completed.returncode}"
        raise BenchmarkError(f"{' '.join(args)} failed: {detail}")
    return completed.stdout


def find_containers(project: str) -> dict[str, str]:
    containers: dict[str, str] = {}
    for service in SERVICES:
        output = run_command(
            [
                "docker",
                "ps",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
                "--format",
                "{{.Names}}",
            ]
        )
        names = [line.strip() for line in output.splitlines() if line.strip()]
        if len(names) != 1:
            raise BenchmarkError(
                f"Expected exactly one running `{service}` container for Compose "
                f"project `{project}`, found {len(names)}. Start the Dmail stack "
                "or pass --project."
            )
        containers[service] = names[0]
    return containers


def inspect_container(name: str) -> dict[str, Any]:
    raw = run_command(["docker", "inspect", name])
    try:
        data = json.loads(raw)[0]
    except (json.JSONDecodeError, IndexError) as exc:
        raise BenchmarkError(f"Could not parse inspect output for {name}") from exc
    state = data.get("State", {})
    if state.get("Status") != "running":
        raise BenchmarkError(
            f"Container {name} is not running (status: {state.get('Status')})"
        )
    health = (state.get("Health") or {}).get("Status")
    if health is not None and health not in ("healthy", "starting"):
        raise BenchmarkError(f"Container {name} is not healthy (status: {health})")
    config = data.get("Config", {})
    repo_digests = data.get("RepoDigests") or []
    return {
        "container": name,
        "container_id": str(data.get("Id", ""))[:12] or None,
        "image": config.get("Image"),
        "image_id": data.get("Image"),
        "image_digests": repo_digests,
        "health": health,
    }


def _os_pretty_name() -> str:
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return f"{platform.system()} {platform.release()}"


def _cpu_model() -> str | None:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return None


def _memory_total_mib() -> float | None:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                return round(float(parts[1]) / 1024.0, 1)
    except (OSError, IndexError, ValueError):
        pass
    return None


def _cgroup_version() -> int | None:
    try:
        if Path("/sys/fs/cgroup/cgroup.controllers").exists():
            return 2
    except OSError:
        pass
    try:
        if Path("/sys/fs/cgroup/memory").exists():
            return 1
    except OSError:
        pass
    return None


def _docker_version() -> str | None:
    try:
        return run_command(["docker", "version", "--format", "{{.Server.Version}}"]).strip()
    except BenchmarkError:
        return None


def _compose_version() -> str | None:
    try:
        return run_command(["docker", "compose", "version", "--short"]).strip()
    except BenchmarkError:
        try:
            first = run_command(["docker", "compose", "version"]).strip().splitlines()
            return first[0] if first else None
        except BenchmarkError:
            return None


def _docker_rootless() -> bool | None:
    try:
        raw = run_command(["docker", "info", "--format", "{{json .SecurityOptions}}"])
        return "rootless" in raw.lower()
    except BenchmarkError:
        return None


def collect_environment(
    containers: dict[str, str],
    container_metadata: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    return {
        "os": _os_pretty_name(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "cpu_count": os.cpu_count(),
        "cpu_model": _cpu_model(),
        "memory_total_mib": _memory_total_mib(),
        "cgroup_version": _cgroup_version(),
        "docker_version": _docker_version(),
        "compose_version": _compose_version(),
        "docker_rootless": _docker_rootless(),
        "images": {
            service: {
                "image": container_metadata[service].get("image"),
                "image_id": container_metadata[service].get("image_id"),
                "image_digests": container_metadata[service].get("image_digests"),
                "health": container_metadata[service].get("health"),
            }
            for service in SERVICES
        },
    }


def sample_containers(containers: dict[str, str]) -> dict[str, float]:
    """Read one working-set memory sample for both containers via docker stats."""
    output = run_command(
        [
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{json .}}",
            containers["stalwart"],
            containers["dmail"],
        ],
        timeout=20.0,
    )
    by_container = {
        name: service for service, name in containers.items()
    }
    values: dict[str, float] = {}
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = str(row.get("Name", "")).lstrip("/")
        service = by_container.get(name)
        if service is None:
            continue
        mem_usage = row.get("MemUsage")
        if not isinstance(mem_usage, str):
            raise BenchmarkError(f"docker stats output has no MemUsage for {name}")
        values[service] = parse_mem_usage(mem_usage)
    for service in SERVICES:
        if service not in values:
            raise BenchmarkError(
                f"docker stats did not return memory usage for `{service}`"
            )
    values["total"] = round(values["stalwart"] + values["dmail"], 3)
    return values


def collect_samples_until(
    containers: dict[str, str],
    deadline: float,
    interval: float,
) -> dict[str, list[float]]:
    samples: dict[str, list[float]] = {component: [] for component in COMPONENTS}
    first = True
    while True:
        if not first and time.monotonic() >= deadline:
            break
        sample = sample_containers(containers)
        for component in COMPONENTS:
            samples[component].append(sample[component])
        first = False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(interval, remaining))
    return samples


def collect_samples_for(
    containers: dict[str, str], duration: float, interval: float
) -> dict[str, list[float]]:
    deadline = time.monotonic() + duration
    return collect_samples_until(containers, deadline, interval)


def build_memory_result(samples: dict[str, list[float]]) -> dict[str, Any]:
    return {
        "samples_mib": {
            component: [round(value, 2) for value in samples[component]]
            for component in COMPONENTS
        },
        "summary": {
            component: summarize_samples(samples[component])
            for component in COMPONENTS
        },
    }


# ---------------------------------------------------------------------------
# HTTP preflight and read-only load driver
# ---------------------------------------------------------------------------


class HttpClient:
    def __init__(
        self,
        base_url: str,
        cookie_header: str | None = None,
        csrf: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.cookie_header = cookie_header
        self.csrf = csrf
        self.timeout = timeout
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(
        self, method: str, path: str, payload: Any | None = None
    ) -> tuple[int, Any, bytes, float]:
        headers = {"Accept": "application/json"}
        if self.cookie_header:
            headers["Cookie"] = self.cookie_header
        if self.csrf and method not in ("GET", "HEAD"):
            headers["X-CSRF-Token"] = self.csrf
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        started = time.perf_counter()
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read()
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                return response.status, response.headers, body, elapsed_ms
        except urllib.error.HTTPError as exc:
            body = exc.read()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return exc.code, exc.headers, body, elapsed_ms
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise HttpRequestError(str(reason)[:200]) from exc


def _json_body(body: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _error_detail(body: bytes) -> str:
    payload = _json_body(body)
    message = payload.get("message") or payload.get("code")
    if isinstance(message, str) and message.strip():
        return message.strip()[:200]
    return "no error detail"


def preflight_dmail(base_url: str) -> str:
    client = HttpClient(base_url)
    try:
        status, _, body, _ = client.request("GET", "/healthz")
    except HttpRequestError as exc:
        raise BenchmarkError(f"Could not reach Dmail at {base_url}: {exc}") from exc
    if status != 200:
        raise BenchmarkError(f"Dmail /healthz returned HTTP {status}")
    health = _json_body(body)
    if health.get("status") != "ok" or health.get("service") != "dmail":
        raise BenchmarkError("Dmail /healthz returned an unexpected response")
    try:
        status, _, body, _ = client.request("GET", "/api/v1/meta")
    except HttpRequestError as exc:
        raise BenchmarkError(f"Could not reach Dmail /api/v1/meta: {exc}") from exc
    if status != 200:
        raise BenchmarkError(f"Dmail /api/v1/meta returned HTTP {status}")
    meta = _json_body(body)
    version = meta.get("version")
    if not isinstance(version, str) or not version:
        raise BenchmarkError("Dmail /api/v1/meta did not return a version")
    if isinstance(health.get("version"), str) and health["version"] != version:
        raise BenchmarkError("Dmail health and meta versions do not match")
    return version


def _parse_set_cookies(headers: Any) -> dict[str, str]:
    cookies: dict[str, str] = {}
    values = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else None
    for raw in values or []:
        pair = raw.split(";", 1)[0]
        if "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        cookies[name.strip()] = value.strip()
    return cookies


def login_webmail(
    base_url: str, email: str, password: str
) -> tuple[HttpClient, dict[str, Any]]:
    login_client = HttpClient(base_url)
    try:
        status, headers, body, _ = login_client.request(
            "POST",
            "/api/v1/mail/auth/login",
            {"email": email, "password": password},
        )
    except HttpRequestError as exc:
        raise BenchmarkError(f"Mailbox login request failed: {exc}") from exc
    if status != 200:
        raise BenchmarkError(
            f"Mailbox login failed (HTTP {status}): {_error_detail(body)}"
        )
    payload = _json_body(body)
    if payload.get("next") is not None:
        raise BenchmarkError(
            "Benchmark mailbox requires TOTP verification; use a mailbox without "
            "Dmail web TOTP for the webmail load profile."
        )
    cookies = _parse_set_cookies(headers)
    session = cookies.get("dmail_mail_session")
    csrf = cookies.get("dmail_mail_csrf")
    if not session or not csrf:
        raise BenchmarkError("Mailbox login did not return session cookies")
    cookie_header = f"dmail_mail_session={session}; dmail_mail_csrf={csrf}"
    return HttpClient(base_url, cookie_header=cookie_header, csrf=csrf), payload


def discover_webmail_targets(client: HttpClient) -> dict[str, Any]:
    status, _, body, _ = client.request("GET", "/api/v1/mail/folders")
    if status != 200:
        raise BenchmarkError(
            f"GET /api/v1/mail/folders returned HTTP {status}: {_error_detail(body)}"
        )
    folders = _json_body(body).get("items")
    if not isinstance(folders, list):
        folders = []
    inbox = next(
        (
            folder
            for folder in folders
            if isinstance(folder, dict) and folder.get("role") == "inbox"
        ),
        None,
    )
    if inbox is None:
        inbox = next(
            (
                folder
                for folder in folders
                if isinstance(folder, dict)
                and str(folder.get("name", "")).lower() == "inbox"
            ),
            None,
        )
    if inbox is None or not isinstance(inbox.get("id"), str):
        raise BenchmarkError("Benchmark mailbox has no Inbox folder")
    inbox_id = inbox["id"]
    inbox_total = int(inbox.get("total_emails") or 0)
    inbox_unread = int(inbox.get("unread_emails") or 0)
    query = urllib.parse.urlencode(
        {"mailbox_id": inbox_id, "limit": 50, "group_threads": "true"}
    )
    status, _, body, _ = client.request("GET", f"/api/v1/mail/messages?{query}")
    if status != 200:
        raise BenchmarkError(
            f"GET /api/v1/mail/messages returned HTTP {status}: {_error_detail(body)}"
        )
    items = _json_body(body).get("items")
    if not isinstance(items, list):
        items = []
    message_ids: list[str] = []
    thread_ids: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        message_id = item.get("id")
        if isinstance(message_id, str) and message_id and message_id not in message_ids:
            if len(message_ids) < 10:
                message_ids.append(message_id)
        thread_id = item.get("thread_id")
        if isinstance(thread_id, str) and thread_id and thread_id not in thread_ids:
            if len(thread_ids) < 10:
                thread_ids.append(thread_id)
        if len(message_ids) >= 10 and len(thread_ids) >= 10:
            break
    return {
        "inbox_id": inbox_id,
        "inbox_total": inbox_total,
        "inbox_unread": inbox_unread,
        "message_ids": message_ids,
        "thread_ids": thread_ids,
    }


def logout_webmail(client: HttpClient) -> None:
    try:
        client.request("POST", "/api/v1/mail/auth/logout")
    except HttpRequestError:
        pass


def build_task_list(
    mode: str, targets: dict[str, Any] | None
) -> list[tuple[str, list[str]]]:
    tasks: list[tuple[str, list[str]]] = []

    def add(label: str, paths: list[str], weight: int = 1) -> None:
        if not paths:
            return
        for _ in range(weight):
            tasks.append((label, paths))

    add("healthz", ["/healthz"], 1)
    if mode == "webmail" and targets is not None:
        inbox_id = targets["inbox_id"]
        add("folders", ["/api/v1/mail/folders"], 2)
        grouped = urllib.parse.urlencode(
            {"mailbox_id": inbox_id, "limit": 25, "group_threads": "true"}
        )
        add("messages_grouped", [f"/api/v1/mail/messages?{grouped}"], 4)
        ungrouped = urllib.parse.urlencode(
            {
                "mailbox_id": inbox_id,
                "limit": 25,
                "group_threads": "false",
                "quick_filter": "all",
            }
        )
        add("messages_ungrouped", [f"/api/v1/mail/messages?{ungrouped}"], 2)
        search = urllib.parse.urlencode(
            {
                "mailbox_id": inbox_id,
                "limit": 25,
                "group_threads": "true",
                "search": "benchmark",
            }
        )
        add("messages_search", [f"/api/v1/mail/messages?{search}"], 1)
        detail_paths = [
            f"/api/v1/mail/messages/{urllib.parse.quote(item, safe='')}"
            for item in targets["message_ids"]
        ]
        add("message_detail", detail_paths, 3)
        thread_paths = [
            f"/api/v1/mail/threads/{urllib.parse.quote(item, safe='')}"
            for item in targets["thread_ids"]
        ]
        add("thread_detail", thread_paths, 2)
        add("preferences", ["/api/v1/mail/preferences"], 1)
        add("account", ["/api/v1/mail/account"], 1)
    else:
        add("meta", ["/api/v1/meta"], 2)
        add("landing_page", ["/"], 1)
        add("account_login_page", ["/account/login"], 1)
        add("setup_status", ["/api/v1/setup/status"], 1)
    return tasks


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = math.ceil(percentile / 100.0 * len(ordered))
    index = min(max(rank - 1, 0), len(ordered) - 1)
    return round(ordered[index], 2)


class LoadRecorder:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.total_requests = 0
        self.errors = 0
        self.latencies_ms: list[float] = []
        self.endpoints: dict[str, dict[str, Any]] = {}
        self.error_samples: list[str] = []

    def record(self, label: str, elapsed_ms: float, error: str | None) -> None:
        with self.lock:
            self.total_requests += 1
            if error is not None:
                self.errors += 1
            self.latencies_ms.append(elapsed_ms)
            endpoint = self.endpoints.setdefault(
                label, {"requests": 0, "errors": 0, "latencies_ms": []}
            )
            endpoint["requests"] += 1
            endpoint["latencies_ms"].append(elapsed_ms)
            if error is not None:
                endpoint["errors"] += 1
                if len(self.error_samples) < 10:
                    self.error_samples.append(f"{label}: {error[:160]}")

    def snapshot(self, duration_seconds: float) -> dict[str, Any]:
        endpoints: dict[str, Any] = {}
        for label, data in sorted(self.endpoints.items()):
            latencies = data["latencies_ms"]
            endpoints[label] = {
                "requests": data["requests"],
                "errors": data["errors"],
                "mean_ms": (
                    round(sum(latencies) / len(latencies), 2) if latencies else None
                ),
                "p95_ms": _percentile(latencies, 95),
                "max_ms": round(max(latencies), 2) if latencies else None,
            }
        latencies = self.latencies_ms
        return {
            "duration_seconds": round(duration_seconds, 3),
            "total": self.total_requests,
            "errors": self.errors,
            "requests_per_second": (
                round(self.total_requests / duration_seconds, 2)
                if duration_seconds > 0
                else 0.0
            ),
            "latency_ms": {
                "p50_ms": _percentile(latencies, 50),
                "p95_ms": _percentile(latencies, 95),
                "p99_ms": _percentile(latencies, 99),
                "max_ms": round(max(latencies), 2) if latencies else None,
            },
            "endpoints": endpoints,
            "error_samples": list(self.error_samples),
        }


def run_load_phase(
    base_url: str,
    cookie_header: str | None,
    csrf: str | None,
    tasks: list[tuple[str, list[str]]],
    concurrency: int,
    duration_seconds: float,
    think_time_ms: float,
    containers: dict[str, str],
    sample_interval: float,
) -> tuple[dict[str, Any], dict[str, list[float]], float]:
    recorder = LoadRecorder()
    task_counter = itertools.count()
    counter_lock = threading.Lock()
    start_event = threading.Event()
    start_time = time.monotonic()
    deadline = start_time + duration_seconds

    def next_path() -> tuple[str, str]:
        with counter_lock:
            index = next(task_counter)
        label, paths = tasks[index % len(tasks)]
        path = paths[(index // len(tasks)) % len(paths)]
        return label, path

    def worker() -> None:
        client = HttpClient(
            base_url, cookie_header=cookie_header, csrf=csrf, timeout=10.0
        )
        start_event.wait()
        while time.monotonic() < deadline:
            label, path = next_path()
            started = time.perf_counter()
            error: str | None = None
            try:
                status, _, _, _ = client.request("GET", path)
                error = None if 200 <= status < 300 else f"HTTP {status}"
            except HttpRequestError as exc:
                error = str(exc) or "request failed"
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            recorder.record(label, elapsed_ms, error)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            delay = min(think_time_ms / 1000.0, remaining)
            if delay > 0:
                time.sleep(delay)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(concurrency)]
    for thread in threads:
        thread.start()

    sampler_result: dict[str, Any] = {}

    def sampler() -> None:
        try:
            sampler_result["samples"] = collect_samples_until(
                containers, deadline, sample_interval
            )
        except Exception as exc:  # pragma: no cover - defensive thread boundary
            sampler_result["error"] = exc

    sampler_thread = threading.Thread(target=sampler, daemon=True)
    sampler_thread.start()
    start_event.set()
    for thread in threads:
        thread.join()
    actual_duration = time.monotonic() - start_time
    sampler_thread.join(timeout=30.0)
    if sampler_thread.is_alive():
        raise BenchmarkError("Memory sampler did not stop after the load phase")
    if "error" in sampler_result:
        error = sampler_result["error"]
        if isinstance(error, BenchmarkError):
            raise error
        raise BenchmarkError(str(error))
    samples = sampler_result["samples"]
    return recorder.snapshot(actual_duration), samples, actual_duration


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def _format_number(value: Any, digits: int = 2) -> str:
    if isinstance(value, (int, float)):
        return f"{value:.{digits}f}"
    return "—"


def render_markdown(report: dict[str, Any]) -> str:
    environment = report.get("environment", {})
    images = environment.get("images", {}) if isinstance(environment, dict) else {}
    scenario = report.get("scenario", {})
    results = report.get("results", {})
    checks = report.get("checks", {})

    lines: list[str] = []
    lines.append(
        f"# Dmail RAM benchmark — `{report.get('dmail_version')}` "
        f"({report.get('label')})"
    )
    lines.append("")
    lines.append(f"Generated: `{report.get('generated_at')}`")
    lines.append("")
    lines.append(
        "Measurements are Docker container working-set memory for the "
        "Stalwart and Dmail containers during an idle phase and a read-only "
        "load phase. Budgets are soft investigation limits; Dmail does not "
        "enforce hard runtime RAM caps."
    )
    lines.append("")
    lines.append("## Environment")
    lines.append("")
    lines.append("| Item | Value |")
    lines.append("|---|---|")
    lines.append(
        f"| Docker Engine | {environment.get('docker_version') or 'unknown'} "
        f"(rootless: {environment.get('docker_rootless')}) |"
    )
    lines.append(
        f"| Docker Compose | {environment.get('compose_version') or 'unknown'} |"
    )
    lines.append(f"| OS | {environment.get('os') or 'unknown'} |")
    lines.append(
        f"| Kernel / architecture | {environment.get('kernel') or 'unknown'} / "
        f"{environment.get('architecture') or 'unknown'} |"
    )
    lines.append(
        f"| CPU | {environment.get('cpu_count') or 'unknown'} × "
        f"{environment.get('cpu_model') or 'unknown'} |"
    )
    lines.append(
        f"| Host memory | {_format_number(environment.get('memory_total_mib'), 1)} MiB |"
    )
    lines.append(
        f"| cgroup version | {environment.get('cgroup_version') or 'unknown'} |"
    )
    for service in SERVICES:
        image = images.get(service, {})
        image_id = str(image.get("image_id") or "")
        short_id = image_id[:19] if image_id else "unknown"
        lines.append(
            f"| {service.capitalize()} image | `{image.get('image')}` "
            f"(`{short_id}`) |"
        )
    lines.append("")
    lines.append("## Scenario")
    lines.append("")
    lines.append("| Phase | Settings |")
    lines.append("|---|---|")
    idle_scenario = scenario.get("idle")
    if isinstance(idle_scenario, dict):
        lines.append(
            f"| Idle | warmup {_format_number(idle_scenario.get('warmup_seconds'), 1)}s, "
            f"sample window {_format_number(idle_scenario.get('duration_seconds'), 1)}s, "
            f"every {_format_number(idle_scenario.get('sample_interval_seconds'), 1)}s |"
        )
    load_scenario = scenario.get("load")
    if isinstance(load_scenario, dict):
        seed = (
            f", inbox {load_scenario.get('inbox_messages')} messages "
            f"({load_scenario.get('inbox_unread')} unread), "
            f"{load_scenario.get('available_message_ids')} detail IDs, "
            f"{load_scenario.get('available_thread_ids')} thread IDs"
            if load_scenario.get("mode") == "webmail"
            else ""
        )
        lines.append(
            f"| Load | {load_scenario.get('mode')} mode, "
            f"{load_scenario.get('concurrency')} concurrent workers, "
            f"{_format_number(load_scenario.get('think_time_ms'), 0)}ms think time, "
            f"{_format_number(load_scenario.get('duration_seconds'), 1)}s{seed} |"
        )
    lines.append("")
    lines.append("## Memory results")
    lines.append("")
    lines.append(
        "| Phase | Component | Mean MiB | Peak MiB | Min MiB | Median MiB | Samples |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|")
    for phase in ("idle", "load"):
        phase_results = results.get(phase)
        if not isinstance(phase_results, dict):
            continue
        summary = phase_results.get("summary", {})
        for component in COMPONENTS:
            item = summary.get(component, {})
            lines.append(
                f"| {phase} | {component} | "
                f"{_format_number(item.get('mean_mib'))} | "
                f"{_format_number(item.get('peak_mib'))} | "
                f"{_format_number(item.get('min_mib'))} | "
                f"{_format_number(item.get('median_mib'))} | "
                f"{item.get('count', '—')} |"
            )
    lines.append("")
    lines.append("## Budget checks")
    lines.append("")
    budget_checks = checks.get("budgets", [])
    if budget_checks:
        lines.append("| Metric | Measured MiB | Budget MiB | Status |")
        lines.append("|---|---:|---:|---|")
        for item in budget_checks:
            lines.append(
                f"| `{item.get('metric')}` | {_format_number(item.get('value_mib'))} | "
                f"{_format_number(item.get('budget_mib'))} | {item.get('status')} |"
            )
    else:
        lines.append("No budget checks were applicable to this report.")
    lines.append("")
    lines.append("## Regression check")
    lines.append("")
    baseline = checks.get("baseline", {})
    lines.append(
        f"Threshold: **{_format_number(checks.get('regression_threshold_percent'), 1)}%** "
        f"vs baseline. Baseline status: **{baseline.get('status')}**"
        + (
            f" (`{baseline.get('source_report')}`)"
            if baseline.get("source_report")
            else ""
        )
        + "."
    )
    lines.append("")
    comparisons = checks.get("regression", [])
    if comparisons:
        lines.append(
            "| Metric | Baseline MiB | Current MiB | Change | Status |"
        )
        lines.append("|---|---:|---:|---:|---|")
        for item in comparisons:
            change = item.get("change_percent")
            change_text = (
                f"{change:+.2f}%"
                if isinstance(change, (int, float))
                else "—"
            )
            lines.append(
                f"| `{item.get('metric')}` | "
                f"{_format_number(item.get('baseline_mib'))} | "
                f"{_format_number(item.get('current_mib'))} | "
                f"{change_text} | {item.get('status')} |"
            )
    else:
        lines.append("No baseline metrics were available to compare.")
    lines.append("")
    load_results = results.get("load")
    if isinstance(load_results, dict):
        requests = load_results.get("requests", {})
        lines.append("## Load profile")
        lines.append("")
        latency = requests.get("latency_ms", {})
        lines.append(
            f"- Mode: **{load_scenario.get('mode') if isinstance(load_scenario, dict) else 'unknown'}**"
        )
        lines.append(
            f"- Duration: {_format_number(requests.get('duration_seconds'), 1)}s"
        )
        lines.append(
            f"- Requests: {requests.get('total', 0)} "
            f"({_format_number(requests.get('requests_per_second'))} req/s), "
            f"errors: {requests.get('errors', 0)}"
        )
        lines.append(
            f"- Latency ms: p50 {_format_number(latency.get('p50_ms'))}, "
            f"p95 {_format_number(latency.get('p95_ms'))}, "
            f"p99 {_format_number(latency.get('p99_ms'))}, "
            f"max {_format_number(latency.get('max_ms'))}"
        )
        lines.append("")
        endpoints = requests.get("endpoints", {})
        if endpoints:
            lines.append(
                "| Endpoint | Requests | Errors | Mean ms | p95 ms | Max ms |"
            )
            lines.append("|---|---:|---:|---:|---:|---:|")
            for label, item in endpoints.items():
                lines.append(
                    f"| `{label}` | {item.get('requests', 0)} | "
                    f"{item.get('errors', 0)} | "
                    f"{_format_number(item.get('mean_ms'))} | "
                    f"{_format_number(item.get('p95_ms'))} | "
                    f"{_format_number(item.get('max_ms'))} |"
                )
            lines.append("")
        error_samples = requests.get("error_samples", [])
        if error_samples:
            lines.append("Error samples:")
            for sample in error_samples:
                lines.append(f"- `{sample}`")
            lines.append("")
    lines.append("## Checks summary")
    lines.append("")
    if checks.get("passed"):
        lines.append("**Passed:** all budget, regression, and load checks succeeded.")
    else:
        lines.append("**Failed:**")
        for failure in checks.get("failures", []):
            lines.append(f"- {failure}")
    lines.append("")
    lines.append("## Method")
    lines.append("")
    lines.append(
        "- Memory is sampled with `docker stats --no-stream --format '{{json .}}'` "
        "`MemUsage`, which reports each container's working set (inactive file "
        "cache excluded by the Docker CLI). `total` is Stalwart + Dmail."
    )
    lines.append(
        "- Idle samples are collected after the configured warmup with no "
        "benchmark traffic. Load runs read-only requests through Dmail's webmail "
        "BFF (folders, grouped/ungrouped lists, search, message/thread details, "
        "preferences, account) against a dedicated mailbox without TOTP; when no "
        "mailbox credentials are supplied, the harness uses public health/meta/"
        "SPA endpoints instead."
    )
    lines.append(
        "- Reports contain no mailbox content, credentials, cookies, or "
        "environment secrets. Reproduce with `scripts/benchmark.py` and see "
        "`docs/benchmarks/README.md`."
    )
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def load_json_file(path: Path, description: str) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BenchmarkError(f"Could not read {description} {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BenchmarkError(f"{description} {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise BenchmarkError(f"{description} {path} must contain a JSON object")
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Measure Dmail + Stalwart RAM on a running Docker Compose stack and "
            "check budgets and >10% baseline regressions."
        )
    )
    subparsers = parser.add_subparsers(dest="command")
    run = subparsers.add_parser(
        "run", help="measure a running stack and write JSON/Markdown reports"
    )
    run.add_argument(
        "--project",
        default=os.environ.get("DMAIL_COMPOSE_PROJECT", "dmail"),
        help="Docker Compose project name (default: dmail or DMAIL_COMPOSE_PROJECT)",
    )
    run.add_argument(
        "--dmail-url",
        default=os.environ.get("DMAIL_BENCH_URL", "http://127.0.0.1:8080"),
        help="Dmail base URL (default: http://127.0.0.1:8080 or DMAIL_BENCH_URL)",
    )
    run.add_argument(
        "--label",
        default="local",
        help="environment label used in report names and metadata",
    )
    run.add_argument(
        "--output",
        type=Path,
        default=None,
        help="output base path (writes PATH.json and PATH.md)",
    )
    run.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="directory for default report names (default: docs/benchmarks)",
    )
    run.add_argument(
        "--budgets",
        type=Path,
        default=DEFAULT_BUDGETS,
        help="budget JSON path (default: docs/benchmarks/budgets.json)",
    )
    run.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="baseline JSON path (default: docs/benchmarks/baseline.json)",
    )
    run.add_argument(
        "--save-baseline",
        type=Path,
        default=None,
        help="write this passing run's metrics as the new baseline at PATH",
    )
    run.add_argument(
        "--phase",
        choices=("both", "idle", "load"),
        default="both",
        help="phase(s) to run (default: both)",
    )
    run.add_argument(
        "--idle-warmup",
        type=float,
        default=10.0,
        help="seconds to settle before idle sampling (default: 10)",
    )
    run.add_argument(
        "--idle-seconds",
        type=float,
        default=30.0,
        help="idle sampling window in seconds (default: 30)",
    )
    run.add_argument(
        "--load-seconds",
        type=float,
        default=30.0,
        help="load phase duration in seconds (default: 30)",
    )
    run.add_argument(
        "--sample-interval",
        type=float,
        default=2.0,
        help="memory sample interval in seconds (default: 2)",
    )
    run.add_argument(
        "--load-concurrency",
        type=int,
        default=4,
        help="concurrent read-only load workers (default: 4)",
    )
    run.add_argument(
        "--think-time-ms",
        type=float,
        default=1000.0,
        help=(
            "pause per worker between requests in milliseconds (default: 1000; "
            "keeps normal webmail load within Stalwart's default HTTP request "
            "limits)"
        ),
    )
    run.add_argument(
        "--mailbox-email",
        default=os.environ.get("DMAIL_BENCH_EMAIL"),
        help="mailbox login email for webmail load (or DMAIL_BENCH_EMAIL)",
    )
    run.add_argument(
        "--mailbox-password",
        default=os.environ.get("DMAIL_BENCH_PASSWORD"),
        help="mailbox password for webmail load (or DMAIL_BENCH_PASSWORD)",
    )
    run.add_argument(
        "--regression-threshold",
        type=float,
        default=None,
        help="override >threshold regression detection (default: budgets file value)",
    )

    check = subparsers.add_parser(
        "check", help="evaluate an existing JSON report against baseline and budgets"
    )
    check.add_argument("--report", type=Path, required=True)
    check.add_argument(
        "--budgets", type=Path, default=DEFAULT_BUDGETS
    )
    check.add_argument(
        "--baseline", type=Path, default=DEFAULT_BASELINE
    )
    check.add_argument("--regression-threshold", type=float, default=None)
    return parser


def _report_paths(args: argparse.Namespace, version: str) -> tuple[Path, Path]:
    if args.output is not None:
        text = str(args.output)
        if text.endswith(".json"):
            stem = text[: -len(".json")]
        elif text.endswith(".md"):
            stem = text[: -len(".md")]
        else:
            stem = text
        return Path(stem + ".json"), Path(stem + ".md")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = (
        f"{sanitize_label(version)}-{sanitize_label(args.label)}-{timestamp}"
    )
    return args.output_dir / f"{stem}.json", args.output_dir / f"{stem}.md"


def _threshold_from_args(args: argparse.Namespace, budgets: dict[str, Any]) -> float:
    raw = getattr(args, "regression_threshold", None)
    if raw is None:
        raw = budgets.get(
            "regression_threshold_percent", DEFAULT_REGRESSION_THRESHOLD_PERCENT
        )
    try:
        threshold = float(raw)
    except (TypeError, ValueError) as exc:
        raise BenchmarkError("Regression threshold must be a number") from exc
    if threshold <= 0:
        raise BenchmarkError("Regression threshold must be greater than zero")
    return threshold


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _print_failures(checks: dict[str, Any]) -> None:
    for failure in checks.get("failures", []):
        print(f"  - {failure}")


def command_run(args: argparse.Namespace) -> int:
    if args.idle_seconds <= 0 or args.load_seconds <= 0:
        raise BenchmarkError("Idle and load durations must be greater than zero")
    if args.sample_interval <= 0:
        raise BenchmarkError("Sample interval must be greater than zero")
    if args.idle_warmup < 0:
        raise BenchmarkError("Idle warmup must not be negative")
    if args.load_concurrency < 1:
        raise BenchmarkError("Load concurrency must be at least 1")
    if args.think_time_ms < 0:
        raise BenchmarkError("Think time must not be negative")
    email = (args.mailbox_email or "").strip()
    password = args.mailbox_password or ""
    if bool(email) != bool(password):
        raise BenchmarkError(
            "Provide both --mailbox-email and --mailbox-password (or neither "
            "for public-endpoint load)."
        )
    load_mode = "webmail" if email else "public"
    budgets_config = load_json_file(args.budgets, "Budget file")
    threshold = _threshold_from_args(args, budgets_config)
    baseline = (
        load_json_file(args.baseline, "Baseline file")
        if args.baseline.is_file()
        else None
    )

    print(
        f"[benchmark] Discovering Compose project `{args.project}` and checking "
        f"{args.dmail_url}",
        flush=True,
    )
    containers = find_containers(args.project)
    container_metadata = {
        service: inspect_container(containers[service]) for service in SERVICES
    }
    version = preflight_dmail(args.dmail_url)
    environment = collect_environment(containers, container_metadata)

    load_client: HttpClient | None = None
    targets: dict[str, Any] | None = None
    if args.phase in ("both", "load"):
        if load_mode == "webmail":
            print(
                f"[benchmark] Signing in benchmark mailbox for read-only load "
                f"({args.load_concurrency} workers)",
                flush=True,
            )
            load_client, _ = login_webmail(args.dmail_url, email, password)
            targets = discover_webmail_targets(load_client)
        else:
            load_client = HttpClient(args.dmail_url)

    scenario: dict[str, Any] = {}
    results: dict[str, Any] = {}
    try:
        if args.phase in ("both", "idle"):
            scenario["idle"] = {
                "warmup_seconds": args.idle_warmup,
                "duration_seconds": args.idle_seconds,
                "sample_interval_seconds": args.sample_interval,
            }
            if args.idle_warmup > 0:
                print(
                    f"[benchmark] Idle warmup {args.idle_warmup:.1f}s",
                    flush=True,
                )
                time.sleep(args.idle_warmup)
            print(
                f"[benchmark] Sampling idle memory for {args.idle_seconds:.1f}s",
                flush=True,
            )
            idle_started = time.monotonic()
            idle_samples = collect_samples_for(
                containers, args.idle_seconds, args.sample_interval
            )
            idle_result = build_memory_result(idle_samples)
            idle_result["measured_seconds"] = round(
                time.monotonic() - idle_started, 3
            )
            results["idle"] = idle_result

        if args.phase in ("both", "load"):
            assert load_client is not None
            tasks = build_task_list(load_mode, targets)
            if not tasks:
                raise BenchmarkError("No load tasks could be constructed")
            load_scenario: dict[str, Any] = {
                "mode": load_mode,
                "duration_seconds": args.load_seconds,
                "concurrency": args.load_concurrency,
                "think_time_ms": args.think_time_ms,
                "sample_interval_seconds": args.sample_interval,
            }
            if targets is not None:
                load_scenario.update(
                    {
                        "inbox_messages": targets["inbox_total"],
                        "inbox_unread": targets["inbox_unread"],
                        "available_message_ids": len(targets["message_ids"]),
                        "available_thread_ids": len(targets["thread_ids"]),
                    }
                )
            scenario["load"] = load_scenario
            print(
                f"[benchmark] Running {load_mode} load for "
                f"{args.load_seconds:.1f}s with {args.load_concurrency} workers",
                flush=True,
            )
            request_summary, load_samples, actual_duration = run_load_phase(
                args.dmail_url,
                load_client.cookie_header,
                load_client.csrf,
                tasks,
                args.load_concurrency,
                args.load_seconds,
                args.think_time_ms,
                containers,
                args.sample_interval,
            )
            load_result = build_memory_result(load_samples)
            load_result["measured_seconds"] = round(actual_duration, 3)
            load_result["requests"] = request_summary
            results["load"] = load_result
    finally:
        if load_client is not None and load_mode == "webmail":
            logout_webmail(load_client)

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": utc_now(),
        "dmail_version": version,
        "label": args.label,
        "environment": environment,
        "scenario": scenario,
        "results": results,
    }
    checks = evaluate_report(report, baseline, budgets_config, threshold)
    report["checks"] = checks

    json_path, markdown_path = _report_paths(args, version)
    _write_json(json_path, report)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(render_markdown(report), encoding="utf-8")

    if args.save_baseline is not None:
        if checks["passed"]:
            baseline_payload = build_baseline(report, display_path(json_path))
            _write_json(args.save_baseline, baseline_payload)
            print(f"[benchmark] Saved baseline: {args.save_baseline}", flush=True)
        else:
            print(
                "[benchmark] Baseline not saved because checks failed.",
                flush=True,
            )

    print(f"[benchmark] JSON report: {json_path}")
    print(f"[benchmark] Markdown report: {markdown_path}")
    if checks["passed"]:
        print("[benchmark] Checks passed.")
        return 0
    print("[benchmark] Checks FAILED:")
    _print_failures(checks)
    return 2


def command_check(args: argparse.Namespace) -> int:
    if not args.baseline.is_file():
        raise BenchmarkError(f"Baseline file not found: {args.baseline}")
    budgets_config = load_json_file(args.budgets, "Budget file")
    baseline = load_json_file(args.baseline, "Baseline file")
    report = load_json_file(args.report, "Report file")
    threshold = _threshold_from_args(args, budgets_config)
    checks = evaluate_report(report, baseline, budgets_config, threshold)
    if checks["passed"]:
        print(
            f"Checks passed for {args.report} against baseline {args.baseline} "
            f"(threshold {threshold:.1f}%)."
        )
        return 0
    print(
        f"Checks FAILED for {args.report} against baseline {args.baseline} "
        f"(threshold {threshold:.1f}%):"
    )
    _print_failures(checks)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2
    try:
        if args.command == "run":
            return command_run(args)
        if args.command == "check":
            return command_check(args)
        parser.print_help()
        return 2
    except BenchmarkError as exc:
        print(f"benchmark: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("benchmark: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
