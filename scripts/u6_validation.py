#!/usr/bin/env python3
"""Repeatable U6 local soak and limited-team pilot simulation.

Runs against a fresh local Compose stack: creates an admin, a test domain and
several pilot mailboxes, starts concurrent webmail read sessions, sends
periodic local pilot mail between team mailboxes, and samples container
memory, CPU, PIDs, named-volume disk usage, host free space, and health/admin
endpoints throughout the soak. Results are written as JSON and Markdown with
pass/fail stability checks.

This is a local simulation only. A real 24-72 hour VPS soak, real team pilot,
and MX cutover remain real-server validation steps. Generated passwords, TOTP
secrets, recovery codes, cookies, and message content stay in memory and are
never written to the report.
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import pathlib
import re
import secrets
import shutil
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import benchmark  # noqa: E402
from u2_validation import (  # noqa: E402
    LOOPBACK_HOSTS,
    ApiClient,
    Check,
    ValidationError,
    normalize_host,
    parse_env_file,
)
from u3_validation import create_mailbox  # noqa: E402
from u4_validation import compose_container, docker_inspect  # noqa: E402
from u5_validation import setup_fresh_admin  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_BUDGETS = REPO_ROOT / "docs" / "benchmarks" / "budgets.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "docs" / "validation"
DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([smhd]?)\s*$", re.IGNORECASE)
def parse_duration(value: str | float) -> float:
    """Parse a positive duration such as ``120``, ``2m``, ``24h``, or ``3d``."""
    if isinstance(value, (int, float)):
        seconds = float(value)
    else:
        match = DURATION_RE.match(value)
        if not match:
            raise ValidationError(f"invalid duration: {value!r}")
        number = float(match.group(1))
        unit = match.group(2).lower() or "s"
        factor = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
        seconds = number * factor
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValidationError(f"duration must be greater than zero: {value!r}")
    return seconds


def parse_percent(value: object) -> float:
    """Parse a Docker stats percentage field (``1.25%``)."""
    text = str(value).strip()
    if text.endswith("%"):
        text = text[:-1]
    try:
        parsed = float(text)
    except ValueError as error:
        raise ValidationError(f"invalid percentage value: {value!r}") from error
    if not math.isfinite(parsed) or parsed < 0:
        raise ValidationError(f"percentage must be non-negative: {value!r}")
    return round(parsed, 3)


def parse_stats_row(row: dict) -> dict:
    """Extract memory, CPU, PID, and I/O metrics from one `docker stats` row."""
    try:
        memory_mib = benchmark.parse_mem_usage(str(row["MemUsage"]))
        cpu_percent = parse_percent(row["CPUPerc"])
        pids = int(row["PIDs"])
    except (KeyError, ValueError) as error:
        raise ValidationError(f"invalid docker stats row: {error}") from error
    if pids < 0:
        raise ValidationError("docker stats returned a negative PID count")
    return {
        "name": str(row.get("Name", "")).lstrip("/"),
        "memory_mib": memory_mib,
        "cpu_percent": cpu_percent,
        "pids": pids,
        "net_io": str(row.get("NetIO", "")),
        "block_io": str(row.get("BlockIO", "")),
    }


def summarize_values(values: list[float]) -> dict:
    if not values:
        raise ValueError("at least one value is required")
    ordered = sorted(float(value) for value in values)
    return {
        "count": len(ordered),
        "min": round(ordered[0], 2),
        "median": round(statistics.median(ordered), 2),
        "mean": round(sum(ordered) / len(ordered), 2),
        "peak": round(ordered[-1], 2),
    }


def growth_summary(values: list[float]) -> dict:
    """Compare the first and last quarters to detect sustained memory growth."""
    if not values:
        return {
            "first_mean": None,
            "last_mean": None,
            "delta": None,
            "percent": None,
        }
    window = max(1, len(values) // 4)
    first = values[:window]
    last = values[-window:]
    first_mean = sum(first) / len(first)
    last_mean = sum(last) / len(last)
    delta = last_mean - first_mean
    percent = (delta / first_mean * 100.0) if first_mean > 0 else None
    return {
        "first_mean": round(first_mean, 2),
        "last_mean": round(last_mean, 2),
        "delta": round(delta, 2),
        "percent": round(percent, 2) if percent is not None else None,
    }


def directory_size_bytes(root: pathlib.Path) -> int:
    """Recursively total regular file sizes below ``root`` without following links."""
    total = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [name for name in dirnames if not (pathlib.Path(directory) / name).is_symlink()]
        for filename in filenames:
            path = pathlib.Path(directory) / filename
            try:
                if path.is_symlink():
                    continue
                total += path.stat().st_size
            except OSError:
                continue
    return total


def extract_mount_source(inspect_data: dict, destination: str) -> pathlib.Path | None:
    mounts = inspect_data.get("Mounts")
    if not isinstance(mounts, list):
        return None
    for mount in mounts:
        if (
            isinstance(mount, dict)
            and mount.get("Destination") == destination
            and isinstance(mount.get("Source"), str)
            and mount.get("Source")
        ):
            return pathlib.Path(mount["Source"])
    return None


def summarize_container_state(inspect_data: dict) -> dict:
    state = inspect_data.get("State") if isinstance(inspect_data.get("State"), dict) else {}
    health = (state.get("Health") or {}).get("Status") if isinstance(state.get("Health"), dict) else None
    return {
        "id": str(inspect_data.get("Id", ""))[:12] or None,
        "running": state.get("Status") == "running",
        "status": state.get("Status"),
        "restart_count": int(inspect_data.get("RestartCount") or 0),
        "oom_killed": bool(state.get("OOMKilled")),
        "health": health,
    }


def container_stability(start: dict, end: dict) -> dict:
    services: dict[str, dict] = {}
    stable = True
    for service in ("stalwart", "dmail"):
        before = start[service]
        after = end[service]
        reasons: list[str] = []
        if before["id"] != after["id"]:
            reasons.append("container id changed")
        if not after["running"]:
            reasons.append("container not running")
        if after["restart_count"] != before["restart_count"]:
            reasons.append("restart count changed")
        if after["oom_killed"]:
            reasons.append("OOMKilled")
        if after["health"] == "unhealthy":
            reasons.append("healthcheck unhealthy")
        if reasons:
            stable = False
        services[service] = {
            "start": before,
            "end": after,
            "reasons": reasons,
        }
    return {"stable": stable, "services": services}


def sample_container_stats(containers: dict[str, str]) -> dict[str, dict]:
    output = benchmark.run_command(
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
    by_name = {name: service for service, name in containers.items()}
    parsed: dict[str, dict] = {}
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name", "")).lstrip("/")
        service = by_name.get(name)
        if service is None:
            continue
        parsed[service] = parse_stats_row(row)
    for service in ("stalwart", "dmail"):
        if service not in parsed:
            raise ValidationError(f"docker stats did not return metrics for {service}")
    return parsed


def sample_volume_usage(volume_paths: dict[str, pathlib.Path | None]) -> dict[str, int | None]:
    sizes: dict[str, int | None] = {}
    for name, path in volume_paths.items():
        if path is None:
            sizes[name] = None
            continue
        try:
            sizes[name] = directory_size_bytes(path)
        except OSError:
            sizes[name] = None
    return sizes


def sample_host_disk(path: pathlib.Path) -> dict:
    usage = shutil.disk_usage(path)
    free_percent = usage.free / usage.total * 100.0 if usage.total else 0.0
    return {
        "total_mib": round(usage.total / (1024.0 * 1024.0), 2),
        "free_mib": round(usage.free / (1024.0 * 1024.0), 2),
        "free_percent": round(free_percent, 2),
    }


def _mib(value: int | None) -> float | None:
    if value is None:
        return None
    return round(value / (1024.0 * 1024.0), 2)


def _wait_for_message(
    client: benchmark.HttpClient,
    inbox_id: str,
    subject: str,
    *,
    timeout: float = 20.0,
) -> dict:
    deadline = time.monotonic() + timeout
    query = urllib.parse.urlencode(
        {
            "mailbox_id": inbox_id,
            "limit": 50,
            "group_threads": "false",
            "search": subject,
        }
    )
    while time.monotonic() < deadline:
        status, _, body, _ = client.request("GET", f"/api/v1/mail/messages?{query}")
        if status == 200:
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = {}
            items = payload.get("items") if isinstance(payload, dict) else None
            for item in items or []:
                if isinstance(item, dict) and item.get("subject") == subject:
                    return item
        time.sleep(0.5)
    raise ValidationError("pilot message was not delivered before timeout")


def _send_pilot_message(
    sender: benchmark.HttpClient,
    recipient: benchmark.HttpClient,
    recipient_email: str,
    recipient_inbox_id: str,
    sender_email: str,
    round_index: int,
    *,
    timeout: float = 20.0,
) -> None:
    token = secrets.token_hex(4)
    subject = f"U6 pilot probe {round_index} {token}"
    body_text = f"U6 local pilot delivery marker {token}"
    status, _, body, _ = sender.request(
        "POST",
        "/api/v1/mail/messages",
        {"to": recipient_email, "subject": subject, "text_body": body_text},
    )
    if status != 200:
        raise ValidationError(f"pilot send returned HTTP {status}")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = {}
    if not isinstance(payload, dict) or payload.get("message") != "Message sent.":
        raise ValidationError("pilot send did not return the success response")
    item = _wait_for_message(recipient, recipient_inbox_id, subject, timeout=timeout)
    message_id = item.get("id")
    if not isinstance(message_id, str) or not message_id:
        raise ValidationError("delivered pilot message has no id")
    detail_status, _, detail_body, _ = recipient.request(
        "GET", f"/api/v1/mail/messages/{urllib.parse.quote(message_id, safe='')}"
    )
    if detail_status != 200:
        raise ValidationError(f"pilot message detail returned HTTP {detail_status}")
    try:
        detail = json.loads(detail_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        detail = {}
    if not isinstance(detail, dict):
        raise ValidationError("pilot message detail is not a JSON object")
    from_addresses = detail.get("from")
    from_ok = isinstance(from_addresses, list) and any(
        isinstance(item, dict) and str(item.get("email", "")).lower() == sender_email.lower()
        for item in from_addresses
    )
    if detail.get("subject") != subject or body_text not in str(detail.get("text_body") or "") or not from_ok:
        raise ValidationError("delivered pilot message did not match sender/subject/body")


def wait_for_stalwart_admin_api(admin: ApiClient, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    last_status: int | None = None
    while time.monotonic() < deadline:
        try:
            last_status, _ = admin.request("GET", "/api/v1/admin/domains", expected=None)
            if last_status == 200:
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.5)
    raise ValidationError(f"Stalwart-dependent admin API was not ready (HTTP {last_status})")


def soak_session_hours(duration_seconds: float) -> int:
    """Session lifetime needed by static validation sessions, capped at 168h."""
    return min(168, max(1, int(math.ceil(duration_seconds / 3600.0)) + 1))


def extend_soak_session_policy(admin: ApiClient, duration_seconds: float) -> None:
    """Raise only admin/mailbox session hours on the disposable test stack.

    Workers keep sessions active, but the default 12-hour absolute session
    lifetime would expire during a 24-72 hour soak. Idle timeouts and all other
    security settings stay unchanged; nothing is relaxed on production stacks.
    """
    _, response = admin.request("GET", "/api/v1/admin/security", expected={200})
    if not isinstance(response, dict):
        raise ValidationError("security policy response is not a JSON object")
    fields = (
        "admin_session_hours",
        "admin_idle_minutes",
        "admin_max_failed_attempts",
        "admin_lockout_minutes",
        "mailbox_session_hours",
        "mailbox_idle_minutes",
        "mailbox_max_failed_attempts",
        "mailbox_lockout_minutes",
        "min_admin_password_length",
        "min_mailbox_password_length",
    )
    payload = {field: response.get(field) for field in fields}
    if not all(isinstance(value, int) for value in payload.values()):
        raise ValidationError("security policy response is missing numeric policy fields")
    target = soak_session_hours(duration_seconds)
    admin_hours = max(int(payload["admin_session_hours"]), target)
    mailbox_hours = max(int(payload["mailbox_session_hours"]), target)
    if (
        admin_hours == payload["admin_session_hours"]
        and mailbox_hours == payload["mailbox_session_hours"]
    ):
        return
    payload["admin_session_hours"] = admin_hours
    payload["mailbox_session_hours"] = mailbox_hours
    admin.request(
        "PUT",
        "/api/v1/admin/security",
        payload,
        csrf_cookie="dmail_csrf",
        expected={200},
    )


def evaluate_soak_report(
    report: dict,
    *,
    budgets_config: dict,
    max_memory_growth_percent: float,
    max_memory_growth_mib: float,
    min_disk_free_percent: float,
) -> list[Check]:
    checks: list[Check] = []
    scenario = report.get("scenario", {})
    requested = float(scenario.get("requested_duration_seconds") or 0)
    measured = float(scenario.get("measured_duration_seconds") or 0)
    duration_ok = requested > 0 and measured + 1.0 >= requested
    checks.append(
        Check(
            "soak_duration",
            duration_ok,
            f"soak ran {measured:.1f}s of requested {requested:.1f}s",
        )
    )

    samples = report.get("samples") if isinstance(report.get("samples"), list) else []
    sample_count = len(samples)
    checks.append(
        Check(
            "soak_samples",
            sample_count >= 2,
            f"collected {sample_count} container resource sample(s)",
        )
    )

    workload = report.get("workload") if isinstance(report.get("workload"), dict) else {}
    requests_total = int(workload.get("total") or 0)
    request_errors = int(workload.get("errors") or 0)
    checks.append(
        Check(
            "workload_requests",
            requests_total > 0 and request_errors == 0,
            f"{requests_total} concurrent webmail/pilot requests with {request_errors} error(s)",
        )
    )

    health = report.get("health") if isinstance(report.get("health"), dict) else {}
    health_total = int(health.get("total") or 0)
    health_errors = int(health.get("errors") or 0)
    checks.append(
        Check(
            "health_probes",
            health_total > 0 and health_errors == 0,
            f"{health_total} health/admin probes with {health_errors} error(s)",
        )
    )

    pilot = report.get("pilot") if isinstance(report.get("pilot"), dict) else {}
    probes_total = int(pilot.get("probes_total") or 0)
    probes_failed = int(pilot.get("probes_failed") or 0)
    checks.append(
        Check(
            "pilot_mail_probes",
            probes_total > 0 and probes_failed == 0,
            f"{probes_total} periodic pilot mail send/delivery probe(s), {probes_failed} failed",
        )
    )

    containers = report.get("containers") if isinstance(report.get("containers"), dict) else {}
    stable = bool(containers.get("stable"))
    unstable = []
    for service, item in (containers.get("services") or {}).items():
        if isinstance(item, dict) and item.get("reasons"):
            unstable.append(f"{service}: {', '.join(str(reason) for reason in item['reasons'])}")
    checks.append(
        Check(
            "container_stability",
            stable,
            "both containers kept the same IDs, stayed running, had no restarts/OOM, and stayed healthy"
            if stable
            else "; ".join(unstable) or "container stability check failed",
        )
    )

    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    memory = summary.get("memory_mib") if isinstance(summary.get("memory_mib"), dict) else {}
    load_budgets = ((budgets_config.get("budgets") or {}).get("load") or {}) if isinstance(budgets_config, dict) else {}
    budget_failures: list[str] = []
    budget_checked = 0
    for component in ("stalwart", "dmail", "total"):
        component_summary = memory.get(component) if isinstance(memory.get(component), dict) else {}
        component_budget = load_budgets.get(component) if isinstance(load_budgets.get(component), dict) else {}
        for stat, budget_key in (("mean", "mean_mib"), ("peak", "peak_mib")):
            value = component_summary.get(stat)
            budget = component_budget.get(budget_key)
            if isinstance(value, (int, float)) and isinstance(budget, (int, float)):
                budget_checked += 1
                if value > budget:
                    budget_failures.append(f"{component}.{stat} {value:.2f} > {budget:.2f} MiB")
    checks.append(
        Check(
            "ram_budgets",
            budget_checked > 0 and not budget_failures,
            (
                f"all {budget_checked} soak memory mean/peak values within soft load budgets"
                if budget_checked > 0 and not budget_failures
                else "; ".join(budget_failures) or "no soak memory budget metrics available"
            ),
        )
    )

    growth = report.get("memory_growth") if isinstance(report.get("memory_growth"), dict) else {}
    total_growth = growth.get("total") if isinstance(growth.get("total"), dict) else {}
    delta = total_growth.get("delta")
    percent = total_growth.get("percent")
    growth_ok = True
    if isinstance(delta, (int, float)):
        if delta > max_memory_growth_mib and (
            percent is None or (isinstance(percent, (int, float)) and percent > max_memory_growth_percent)
        ):
            growth_ok = False
    else:
        growth_ok = False
    checks.append(
        Check(
            "memory_growth",
            growth_ok,
            (
                f"total memory first/last quarter delta {delta:+.2f} MiB ({percent:+.2f}%)"
                if isinstance(delta, (int, float)) and isinstance(percent, (int, float))
                else "memory growth could not be computed"
            ),
        )
    )

    disk = report.get("disk") if isinstance(report.get("disk"), dict) else {}
    host_free = disk.get("host_free") if isinstance(disk.get("host_free"), dict) else {}
    min_free = host_free.get("min_percent")
    disk_ok = isinstance(min_free, (int, float)) and min_free >= min_disk_free_percent
    checks.append(
        Check(
            "disk_free",
            disk_ok,
            (
                f"host filesystem minimum free space {min_free:.2f}% (threshold {min_disk_free_percent:.2f}%)"
                if isinstance(min_free, (int, float))
                else "host disk free space was not measured"
            ),
        )
    )
    return checks


def render_markdown(report: dict) -> str:
    environment = report.get("environment", {})
    images = environment.get("images", {}) if isinstance(environment, dict) else {}
    scenario = report.get("scenario", {})
    summary = report.get("summary", {})
    memory = summary.get("memory_mib", {}) if isinstance(summary, dict) else {}
    cpu = summary.get("cpu_percent", {}) if isinstance(summary, dict) else {}
    pids = summary.get("pids", {}) if isinstance(summary, dict) else {}
    growth = report.get("memory_growth", {})
    disk = report.get("disk", {})
    workload = report.get("workload", {})
    pilot = report.get("pilot", {})
    containers = report.get("containers", {})
    checks = report.get("checks", [])

    def fmt(value: object, digits: int = 2) -> str:
        return f"{value:.{digits}f}" if isinstance(value, (int, float)) else "—"

    lines: list[str] = []
    lines.append(
        f"# Dmail soak & pilot report — `{report.get('dmail_version')}` "
        f"({report.get('label')})"
    )
    lines.append("")
    lines.append(f"Generated: `{report.get('generated_at')}`")
    lines.append("")
    result = "PASS" if report.get("passed") else "FAIL"
    lines.append(f"**Result:** **{result}** — {len(checks)} checks")
    lines.append("")
    lines.append(
        "Local soak and limited-team pilot simulation on a fresh Docker Compose stack. "
        "It measures container memory, CPU, PIDs, named-volume disk usage, host free space, "
        "pilot mail delivery, health probes, and container stability. It is not a "
        "24-72 hour VPS soak or a public MX cutover."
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
        f"| Host memory | {fmt(environment.get('memory_total_mib'), 1)} MiB |"
    )
    for service in ("stalwart", "dmail"):
        image = images.get(service, {})
        short_id = str(image.get("image_id") or "")[:19] or "unknown"
        lines.append(
            f"| {service.capitalize()} image | `{image.get('image')}` (`{short_id}`) |"
        )
    lines.append("")
    lines.append("## Scenario")
    lines.append("")
    lines.append("| Setting | Value |")
    lines.append("|---|---|")
    lines.append(
        f"| Duration | requested {fmt(scenario.get('requested_duration_seconds'), 1)}s, "
        f"measured {fmt(scenario.get('measured_duration_seconds'), 1)}s |"
    )
    lines.append(
        f"| Resource sample interval | {fmt(scenario.get('sample_interval_seconds'), 1)}s |"
    )
    lines.append(
        f"| Disk sample interval | {fmt(scenario.get('disk_interval_seconds'), 1)}s |"
    )
    lines.append(
        f"| Pilot mailboxes / webmail workers | {scenario.get('mailboxes', '—')} / "
        f"{scenario.get('workers', '—')} |"
    )
    lines.append(
        f"| Worker think time | {fmt(scenario.get('think_time_ms'), 0)} ms |"
    )
    lines.append(
        f"| Pilot mail probe interval | {fmt(scenario.get('mail_probe_interval_seconds'), 1)}s |"
    )
    thresholds = report.get("thresholds", {}) if isinstance(report.get("thresholds"), dict) else {}
    if thresholds:
        lines.append(
            f"| Stability thresholds | memory growth > {fmt(thresholds.get('max_memory_growth_percent'))}% "
            f"and > {fmt(thresholds.get('max_memory_growth_mib'))} MiB fails; "
            f"host free space >= {fmt(thresholds.get('min_disk_free_percent'))}% |"
        )
    lines.append("")
    lines.append("## Resource summary")
    lines.append("")
    lines.append("| Component | Memory mean MiB | Peak MiB | CPU mean % | CPU peak % | PIDs peak |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    for component in ("stalwart", "dmail", "total"):
        mem = memory.get(component, {}) if isinstance(memory, dict) else {}
        cpu_item = cpu.get(component, {}) if component != "total" and isinstance(cpu, dict) else {}
        pid_item = pids.get(component, {}) if component != "total" and isinstance(pids, dict) else {}
        lines.append(
            f"| {component} | {fmt(mem.get('mean'))} | {fmt(mem.get('peak'))} | "
            f"{fmt(cpu_item.get('mean'))} | {fmt(cpu_item.get('peak'))} | "
            f"{fmt(pid_item.get('peak'), 0)} |"
        )
    lines.append("")
    lines.append("## Memory growth (first vs last quarter)")
    lines.append("")
    lines.append("| Component | First mean MiB | Last mean MiB | Delta MiB | Delta % |")
    lines.append("|---|---:|---:|---:|---:|")
    for component in ("stalwart", "dmail", "total"):
        item = growth.get(component, {}) if isinstance(growth, dict) else {}
        lines.append(
            f"| {component} | {fmt(item.get('first_mean'))} | {fmt(item.get('last_mean'))} | "
            f"{fmt(item.get('delta'))} | {fmt(item.get('percent'))} |"
        )
    lines.append("")
    lines.append("## Disk usage")
    lines.append("")
    lines.append("| Volume | Start MiB | End MiB | Delta MiB |")
    lines.append("|---|---:|---:|---:|")
    volumes = disk.get("volumes", {}) if isinstance(disk, dict) else {}
    for name, item in volumes.items():
        if not isinstance(item, dict):
            continue
        lines.append(
            f"| {name} | {fmt(item.get('start_mib'))} | {fmt(item.get('end_mib'))} | "
            f"{fmt(item.get('delta_mib'))} |"
        )
    host_free = disk.get("host_free", {}) if isinstance(disk, dict) else {}
    lines.append("")
    lines.append(
        f"Host filesystem free space: start **{fmt(host_free.get('start_mib'), 1)} MiB** "
        f"({fmt(host_free.get('start_percent'))}%), minimum **{fmt(host_free.get('min_mib'), 1)} MiB** "
        f"({fmt(host_free.get('min_percent'))}%), end **{fmt(host_free.get('end_mib'), 1)} MiB** "
        f"({fmt(host_free.get('end_percent'))}%)."
    )
    lines.append("")
    lines.append("## Pilot workload")
    lines.append("")
    lines.append(
        f"- Webmail web requests: **{workload.get('total', 0)}** "
        f"({fmt(workload.get('requests_per_second'))} req/s), errors: **{workload.get('errors', 0)}**"
    )
    latency = workload.get("latency_ms", {}) if isinstance(workload, dict) else {}
    lines.append(
        f"- Request latency ms: p50 {fmt(latency.get('p50_ms'))}, "
        f"p95 {fmt(latency.get('p95_ms'))}, p99 {fmt(latency.get('p99_ms'))}, "
        f"max {fmt(latency.get('max_ms'))}"
    )
    lines.append(
        f"- Pilot mailboxes seeded: **{pilot.get('seeded_messages', 0)}** local messages; "
        f"periodic send/delivery probes: **{pilot.get('probes_succeeded', 0)}/"
        f"{pilot.get('probes_total', 0)}** succeeded"
    )
    endpoints = workload.get("endpoints", {}) if isinstance(workload, dict) else {}
    if isinstance(endpoints, dict) and endpoints:
        lines.append("")
        lines.append("| Endpoint | Requests | Errors | Mean ms | p95 ms | Max ms |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for label, item in endpoints.items():
            if not isinstance(item, dict):
                continue
            lines.append(
                f"| `{label}` | {item.get('requests', 0)} | {item.get('errors', 0)} | "
                f"{fmt(item.get('mean_ms'))} | {fmt(item.get('p95_ms'))} | {fmt(item.get('max_ms'))} |"
            )
    lines.append("")
    lines.append("## Container stability")
    lines.append("")
    services = containers.get("services", {}) if isinstance(containers, dict) else {}
    for service, item in services.items():
        if not isinstance(item, dict):
            continue
        end = item.get("end", {}) if isinstance(item.get("end"), dict) else {}
        lines.append(
            f"- **{service}**: id `{end.get('id')}`, running={end.get('running')}, "
            f"restarts={end.get('restart_count')}, oom_killed={end.get('oom_killed')}, "
            f"health={end.get('health')}"
        )
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    lines.append("| Check | Status | Detail |")
    lines.append("|---|---|---|")
    for check in checks:
        if not isinstance(check, dict):
            continue
        lines.append(
            f"| `{check.get('name')}` | {'pass' if check.get('ok') else 'fail'} | "
            f"{check.get('detail')} |"
        )
    lines.append("")
    lines.append("## Notes and limits")
    lines.append("")
    for note in report.get("notes", []):
        lines.append(f"- {note}")
    lines.append("")
    lines.append("## Method")
    lines.append("")
    lines.append(
        "- Memory, CPU, and PIDs are sampled with `docker stats --no-stream --format '{{json .}}'` "
        "for both containers; memory is Docker working-set memory in MiB."
    )
    lines.append(
        "- Named-volume and host disk usage are sampled from the Docker volume mount paths on "
        "the host; free bytes are checked against the configured threshold. The full raw sample "
        "series is in the JSON report."
    )
    lines.append(
        "- Concurrent webmail workers use real webmail BFF sessions for each pilot mailbox; the "
        "pilot thread sends real local mail and verifies recipient delivery/detail. No mailbox "
        "content, credentials, cookies, or secrets are stored in reports."
    )
    lines.append("")
    return "\n".join(lines)


def _report_paths(output: pathlib.Path | str | None, version: str, label: str) -> tuple[pathlib.Path, pathlib.Path]:
    if output is None:
        stem = DEFAULT_OUTPUT_DIR / f"{version}-{benchmark.sanitize_label(label)}-soak"
    else:
        text = str(output)
        if text.endswith(".json"):
            text = text[: -len(".json")]
        elif text.endswith(".md"):
            text = text[: -len(".md")]
        stem = pathlib.Path(text)
    return pathlib.Path(str(stem) + ".json"), pathlib.Path(str(stem) + ".md")


def run_validation(
    *,
    base_url: str,
    env: dict[str, str],
    project: str,
    domain: str,
    duration: float,
    sample_interval: float,
    disk_interval: float,
    workers: int,
    think_time_ms: float,
    mail_probe_interval: float,
    mailbox_count: int,
    max_memory_growth_percent: float,
    max_memory_growth_mib: float,
    min_disk_free_percent: float,
    budgets_config: dict,
    allow_non_loopback: bool = False,
) -> tuple[dict, list[Check], list[str]]:
    parsed_url = urllib.parse.urlparse(base_url)
    if not parsed_url.scheme.startswith("http") or not parsed_url.hostname:
        raise ValidationError("--base-url must be an http:// or https:// URL")
    if parsed_url.hostname not in LOOPBACK_HOSTS and not allow_non_loopback:
        raise ValidationError(
            "refusing to initialize a non-loopback host; pass --allow-non-loopback explicitly if intentional"
        )
    if mailbox_count < 2:
        raise ValidationError("--mailboxes must be at least 2")
    if workers < 1:
        raise ValidationError("--workers must be at least 1")
    if sample_interval <= 0 or disk_interval <= 0 or mail_probe_interval <= 0:
        raise ValidationError("sample, disk, and mail-probe intervals must be greater than zero")
    if think_time_ms < 0:
        raise ValidationError("--think-ms must not be negative")

    checks: list[Check] = []
    session_hours = soak_session_hours(duration)
    notes = [
        "Local validation only: a real 24-72 hour VPS soak, real limited-team pilot, and MX cutover remain real-server U6 steps requiring access/permission.",
        "Resource figures are Docker working-set/CPU/PID/volume measurements on the local host; Stalwart active file cache can affect working-set memory. No hard RAM ceiling is enforced; soft load budgets from docs/benchmarks/budgets.json and growth thresholds are reported.",
        "No external network traffic, public DNS/PTR verification, TLS certificate trust validation, or destructive disk-full testing is performed by this script.",
    ]
    if session_hours > 12:
        notes.append(
            f"Disposable-stack admin/mailbox session-hour policy was raised to cover at least "
            f"{session_hours}h for the long soak (capped at 168h); idle timeouts and other "
            "security settings remain unchanged."
        )

    admin, _admin_email, _admin_password, _recovery_codes = setup_fresh_admin(
        base_url=base_url, env=env, domain=domain
    )
    checks.append(Check("admin_setup", True, "fresh setup, TOTP, and recovery codes created"))
    wait_for_stalwart_admin_api(admin)
    extend_soak_session_policy(admin, duration)
    checks.append(Check("stalwart_ready", True, "Stalwart management API reachable through Dmail"))

    _, created_domain = admin.request(
        "POST",
        "/api/v1/admin/domains",
        {"name": domain},
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    domain_obj = created_domain if isinstance(created_domain, dict) else {}
    domain_id = domain_obj.get("id")
    if not isinstance(domain_id, str) or not domain_id:
        raise ValidationError("domain creation did not return an id")
    checks.append(Check("pilot_domain", True, "test domain created for the local pilot"))

    mailboxes: list[dict] = []
    for index in range(mailbox_count):
        mailbox_id, email_address, password = create_mailbox(
            admin,
            domain_id,
            f"u6-team-{index + 1}",
            f"U6 Pilot Team {index + 1}",
        )
        mailboxes.append(
            {
                "id": mailbox_id,
                "email": email_address,
                "password": password,
            }
        )
    checks.append(
        Check(
            "pilot_mailboxes",
            True,
            f"{len(mailboxes)} pilot mailboxes created for concurrent team simulation",
        )
    )

    for mailbox in mailboxes:
        client, _ = benchmark.login_webmail(
            base_url, mailbox["email"], mailbox["password"]
        )
        mailbox["client"] = client
    checks.append(
        Check(
            "pilot_sessions",
            True,
            f"{len(mailboxes)} concurrent webmail password sessions established",
        )
    )

    for index, mailbox in enumerate(mailboxes):
        targets = benchmark.discover_webmail_targets(mailbox["client"])
        mailbox["inbox_id"] = targets["inbox_id"]

    seeded = 0
    for index, sender in enumerate(mailboxes):
        recipient = mailboxes[(index + 1) % len(mailboxes)]
        _send_pilot_message(
            sender["client"],
            recipient["client"],
            recipient["email"],
            recipient["inbox_id"],
            sender["email"],
            index + 1,
            timeout=30.0,
        )
        seeded += 1
    checks.append(
        Check(
            "pilot_seed_delivery",
            True,
            f"{seeded} initial local pilot messages delivered and verified between team mailboxes",
        )
    )

    for mailbox in mailboxes:
        targets = benchmark.discover_webmail_targets(mailbox["client"])
        mailbox["targets"] = targets
        mailbox["tasks"] = benchmark.build_task_list("webmail", targets)

    dmail_container = compose_container(project, "dmail")
    stalwart_container = compose_container(project, "stalwart")
    containers = {"stalwart": stalwart_container, "dmail": dmail_container}
    container_metadata = {
        service: benchmark.inspect_container(containers[service])
        for service in ("stalwart", "dmail")
    }
    version = benchmark.preflight_dmail(base_url)
    environment = benchmark.collect_environment(containers, container_metadata)

    dmail_inspect = docker_inspect(dmail_container)
    stalwart_inspect = docker_inspect(stalwart_container)
    start_containers = {
        "dmail": summarize_container_state(dmail_inspect),
        "stalwart": summarize_container_state(stalwart_inspect),
    }
    volume_paths = {
        "dmail_data": extract_mount_source(dmail_inspect, "/data"),
        "stalwart_data": extract_mount_source(stalwart_inspect, "/var/lib/stalwart"),
        "backups": extract_mount_source(dmail_inspect, "/backups"),
    }
    host_disk_path = next(
        (
            path
            for path in volume_paths.values()
            if path is not None and path.exists()
        ),
        REPO_ROOT,
    )

    stop_event = threading.Event()
    recorder = benchmark.LoadRecorder()
    pilot_lock = threading.Lock()
    pilot_state = {
        "seeded_messages": seeded,
        "seed_failures": 0,
        "probes_total": 0,
        "probes_succeeded": 0,
        "probes_failed": 0,
        "error_samples": [],
    }

    def worker(index: int) -> None:
        mailbox = mailboxes[index % len(mailboxes)]
        client = benchmark.HttpClient(
            base_url,
            cookie_header=mailbox["client"].cookie_header,
            csrf=mailbox["client"].csrf,
            timeout=10.0,
        )
        tasks = mailbox["tasks"]
        task_index = index
        while not stop_event.is_set():
            label, paths = tasks[task_index % len(tasks)]
            path = paths[(task_index // len(tasks)) % len(paths)]
            task_index += 1
            started = time.perf_counter()
            error: str | None = None
            try:
                status, _, _, _ = client.request("GET", path)
                if not 200 <= status < 300:
                    error = f"HTTP {status}"
            except benchmark.HttpRequestError as exc:
                error = str(exc) or "request failed"
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            recorder.record(label, elapsed_ms, error)
            if think_time_ms > 0:
                stop_event.wait(think_time_ms / 1000.0)

    def pilot_probe() -> None:
        round_index = 0
        next_probe = time.monotonic()
        deadline = run_started + duration - 1.0
        while not stop_event.is_set():
            now = time.monotonic()
            if now >= deadline:
                break
            if now < next_probe:
                stop_event.wait(min(0.5, next_probe - now))
                continue
            round_index += 1
            sender_index = (round_index - 1) % len(mailboxes)
            recipient = mailboxes[(sender_index + 1) % len(mailboxes)]
            started = time.perf_counter()
            error: str | None = None
            try:
                _send_pilot_message(
                    mailboxes[sender_index]["client"],
                    recipient["client"],
                    recipient["email"],
                    recipient["inbox_id"],
                    mailboxes[sender_index]["email"],
                    round_index,
                    timeout=15.0,
                )
            except (ValidationError, benchmark.HttpRequestError, OSError) as exc:
                error = str(exc)[:160] or "pilot probe failed"
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            with pilot_lock:
                pilot_state["probes_total"] = int(pilot_state["probes_total"]) + 1
                if error is None:
                    pilot_state["probes_succeeded"] = int(pilot_state["probes_succeeded"]) + 1
                else:
                    pilot_state["probes_failed"] = int(pilot_state["probes_failed"]) + 1
                    if len(pilot_state["error_samples"]) < 10:
                        pilot_state["error_samples"].append(
                            f"probe {round_index}: {error} ({elapsed_ms:.0f} ms)"
                        )
            next_probe = time.monotonic() + mail_probe_interval

    run_started = time.monotonic()
    deadline = run_started + duration
    threads = [
        threading.Thread(target=worker, args=(index,), daemon=True)
        for index in range(workers)
    ]
    for thread in threads:
        thread.start()
    probe_thread = threading.Thread(target=pilot_probe, daemon=True)
    probe_thread.start()

    samples: list[dict] = []
    disk_samples: list[dict] = []
    health_total = 0
    health_errors = 0
    health_error_samples: list[str] = []

    def take_health_probe() -> None:
        nonlocal health_total, health_errors
        health_total += 1
        try:
            health_status, _ = admin.request("GET", "/healthz", expected=None)
            domains_status, _ = admin.request("GET", "/api/v1/admin/domains", expected=None)
            if health_status != 200 or domains_status != 200:
                health_errors += 1
                if len(health_error_samples) < 10:
                    health_error_samples.append(
                        f"healthz HTTP {health_status}, admin domains HTTP {domains_status}"
                    )
        except (ValidationError, OSError, urllib.error.URLError) as error:
            health_errors += 1
            if len(health_error_samples) < 10:
                health_error_samples.append(str(error)[:160])

    def take_disk_sample(offset: float) -> None:
        volumes = sample_volume_usage(volume_paths)
        host = sample_host_disk(host_disk_path)
        disk_samples.append(
            {
                "offset_seconds": round(offset, 2),
                "volumes_bytes": volumes,
                "host_free_mib": host["free_mib"],
                "host_free_percent": host["free_percent"],
                "host_total_mib": host["total_mib"],
            }
        )

    next_sample = run_started
    next_disk = run_started
    while True:
        now = time.monotonic()
        if now >= deadline:
            break
        if now >= next_sample:
            stats = sample_container_stats(containers)
            take_health_probe()
            offset = now - run_started
            samples.append(
                {
                    "offset_seconds": round(offset, 2),
                    "memory_mib": {
                        "stalwart": stats["stalwart"]["memory_mib"],
                        "dmail": stats["dmail"]["memory_mib"],
                        "total": round(
                            stats["stalwart"]["memory_mib"]
                            + stats["dmail"]["memory_mib"],
                            3,
                        ),
                    },
                    "cpu_percent": {
                        "stalwart": stats["stalwart"]["cpu_percent"],
                        "dmail": stats["dmail"]["cpu_percent"],
                    },
                    "pids": {
                        "stalwart": stats["stalwart"]["pids"],
                        "dmail": stats["dmail"]["pids"],
                    },
                }
            )
            next_sample = time.monotonic() + sample_interval
            if now >= next_disk:
                take_disk_sample(offset)
                next_disk = time.monotonic() + disk_interval
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.25, remaining))

    measured_duration = time.monotonic() - run_started
    stop_event.set()
    for thread in threads:
        thread.join(timeout=5.0)
    probe_thread.join(timeout=45.0)
    take_disk_sample(measured_duration)
    if not samples:
        stats = sample_container_stats(containers)
        samples.append(
            {
                "offset_seconds": round(measured_duration, 2),
                "memory_mib": {
                    "stalwart": stats["stalwart"]["memory_mib"],
                    "dmail": stats["dmail"]["memory_mib"],
                    "total": round(
                        stats["stalwart"]["memory_mib"]
                        + stats["dmail"]["memory_mib"],
                        3,
                    ),
                },
                "cpu_percent": {
                    "stalwart": stats["stalwart"]["cpu_percent"],
                    "dmail": stats["dmail"]["cpu_percent"],
                },
                "pids": {
                    "stalwart": stats["stalwart"]["pids"],
                    "dmail": stats["dmail"]["pids"],
                },
            }
        )

    for mailbox in mailboxes:
        benchmark.logout_webmail(mailbox["client"])

    end_containers = {
        "dmail": summarize_container_state(docker_inspect(dmail_container)),
        "stalwart": summarize_container_state(docker_inspect(stalwart_container)),
    }
    stability = container_stability(start_containers, end_containers)

    memory_series = {
        component: [sample["memory_mib"][component] for sample in samples]
        for component in ("stalwart", "dmail", "total")
    }
    cpu_series = {
        component: [sample["cpu_percent"][component] for sample in samples]
        for component in ("stalwart", "dmail")
    }
    pids_series = {
        component: [sample["pids"][component] for sample in samples]
        for component in ("stalwart", "dmail")
    }
    workload = recorder.snapshot(measured_duration)
    workload["mode"] = "webmail-pilot"

    first_disk = disk_samples[0]
    last_disk = disk_samples[-1]
    volume_summary: dict[str, dict] = {}
    for name in ("dmail_data", "stalwart_data", "backups"):
        start_bytes = first_disk["volumes_bytes"].get(name)
        end_bytes = last_disk["volumes_bytes"].get(name)
        volume_summary[name] = {
            "start_bytes": start_bytes,
            "end_bytes": end_bytes,
            "start_mib": _mib(start_bytes),
            "end_mib": _mib(end_bytes),
            "delta_mib": (
                round(_mib(end_bytes) - _mib(start_bytes), 2)
                if start_bytes is not None and end_bytes is not None
                else None
            ),
        }
    host_free_values = [item["host_free_mib"] for item in disk_samples]
    min_disk_index = min(
        range(len(disk_samples)), key=lambda index: disk_samples[index]["host_free_percent"]
    )
    disk = {
        "volumes": volume_summary,
        "host_free": {
            "start_mib": first_disk["host_free_mib"],
            "min_mib": host_free_values[min_disk_index],
            "end_mib": last_disk["host_free_mib"],
            "start_percent": first_disk["host_free_percent"],
            "min_percent": disk_samples[min_disk_index]["host_free_percent"],
            "end_percent": last_disk["host_free_percent"],
            "total_mib": first_disk["host_total_mib"],
            "samples": len(disk_samples),
        },
        "samples": disk_samples,
    }

    with pilot_lock:
        pilot = {
            "seeded_messages": int(pilot_state["seeded_messages"]),
            "seed_failures": int(pilot_state["seed_failures"]),
            "probes_total": int(pilot_state["probes_total"]),
            "probes_succeeded": int(pilot_state["probes_succeeded"]),
            "probes_failed": int(pilot_state["probes_failed"]),
            "error_samples": list(pilot_state["error_samples"]),
        }

    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": benchmark.utc_now(),
        "dmail_version": version,
        "label": "local",
        "environment": environment,
        "thresholds": {
            "max_memory_growth_percent": max_memory_growth_percent,
            "max_memory_growth_mib": max_memory_growth_mib,
            "min_disk_free_percent": min_disk_free_percent,
        },
        "scenario": {
            "requested_duration_seconds": round(duration, 3),
            "measured_duration_seconds": round(measured_duration, 3),
            "sample_interval_seconds": sample_interval,
            "disk_interval_seconds": disk_interval,
            "workers": workers,
            "think_time_ms": think_time_ms,
            "mail_probe_interval_seconds": mail_probe_interval,
            "mailboxes": mailbox_count,
        },
        "summary": {
            "memory_mib": {
                component: summarize_values(memory_series[component])
                for component in ("stalwart", "dmail", "total")
            },
            "cpu_percent": {
                component: summarize_values(cpu_series[component])
                for component in ("stalwart", "dmail")
            },
            "pids": {
                component: summarize_values(
                    [float(value) for value in pids_series[component]]
                )
                for component in ("stalwart", "dmail")
            },
        },
        "memory_growth": {
            component: growth_summary(memory_series[component])
            for component in ("stalwart", "dmail", "total")
        },
        "samples": samples,
        "disk": disk,
        "workload": workload,
        "health": {
            "total": health_total,
            "errors": health_errors,
            "error_samples": health_error_samples,
        },
        "pilot": pilot,
        "containers": stability,
        "notes": notes,
    }
    checks.extend(
        evaluate_soak_report(
            report,
            budgets_config=budgets_config,
            max_memory_growth_percent=max_memory_growth_percent,
            max_memory_growth_mib=max_memory_growth_mib,
            min_disk_free_percent=min_disk_free_percent,
        )
    )
    report["checks"] = [
        {"name": check.name, "ok": check.ok, "detail": check.detail}
        for check in checks
    ]
    report["passed"] = all(check.ok for check in checks)
    return report, checks, notes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run a local U6 soak and limited-team pilot simulation against a fresh Dmail stack"
    )
    parser.add_argument("--env-file", default=".env", help="Dmail env file (default: .env)")
    parser.add_argument("--project", default="dmail", help="Docker Compose project name (default: dmail)")
    parser.add_argument("--base-url", help="Dmail base URL (default: http://127.0.0.1:<DMAIL_HTTP_PORT>)")
    parser.add_argument("--domain", help="Test domain (default: u6.<DMAIL_PRIMARY_DOMAIN>)")
    parser.add_argument("--duration", default="120s", help="Soak duration, e.g. 120s, 2m, 24h (default: 120s)")
    parser.add_argument("--sample-interval", type=float, default=5.0, help="Resource sample interval seconds (default: 5)")
    parser.add_argument("--disk-interval", type=float, default=60.0, help="Disk sample interval seconds (default: 60)")
    parser.add_argument("--workers", type=int, default=4, help="Concurrent webmail workers (default: 4)")
    parser.add_argument("--think-ms", type=float, default=1000.0, help="Worker think time milliseconds (default: 1000)")
    parser.add_argument("--mail-probe-interval", type=float, default=300.0, help="Pilot mail probe interval seconds (default: 300)")
    parser.add_argument("--mailboxes", type=int, default=3, help="Pilot mailbox count (default: 3)")
    parser.add_argument("--max-memory-growth-percent", type=float, default=20.0, help="Allowed first/last quarter memory growth percent with absolute cap (default: 20)")
    parser.add_argument("--max-memory-growth-mib", type=float, default=24.0, help="Allowed first/last quarter memory growth MiB (default: 24)")
    parser.add_argument("--min-disk-free-percent", type=float, default=5.0, help="Minimum host disk free percent (default: 5)")
    parser.add_argument("--ram-budgets", type=pathlib.Path, default=DEFAULT_BUDGETS, help="Soft RAM budget file (default: docs/benchmarks/budgets.json)")
    parser.add_argument("--output", help="Report base path (writes .json and .md)")
    parser.add_argument("--label", default="local", help="Report label (default: local)")
    parser.add_argument("--json", action="store_true", help="Print a JSON summary")
    parser.add_argument("--allow-non-loopback", action="store_true", help="Allow initializing a non-loopback host")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    env_path = pathlib.Path(args.env_file)
    if not env_path.is_file():
        print(f"error: env file not found: {env_path}", file=sys.stderr)
        return 2
    try:
        env = parse_env_file(env_path)
        base_url = args.base_url or f"http://127.0.0.1:{env.get('DMAIL_HTTP_PORT', '8080')}"
        primary_domain = normalize_host(env.get("DMAIL_PRIMARY_DOMAIN", "example.test")) or "example.test"
        domain = normalize_host(args.domain or f"u6.{primary_domain}")
        duration = parse_duration(args.duration)
        budgets_config = benchmark.load_json_file(args.ram_budgets, "RAM budget file")
        report, checks, _notes = run_validation(
            base_url=base_url,
            env=env,
            project=args.project,
            domain=domain,
            duration=duration,
            sample_interval=args.sample_interval,
            disk_interval=args.disk_interval,
            workers=args.workers,
            think_time_ms=args.think_ms,
            mail_probe_interval=args.mail_probe_interval,
            mailbox_count=args.mailboxes,
            max_memory_growth_percent=args.max_memory_growth_percent,
            max_memory_growth_mib=args.max_memory_growth_mib,
            min_disk_free_percent=args.min_disk_free_percent,
            budgets_config=budgets_config,
            allow_non_loopback=args.allow_non_loopback,
        )
        report["label"] = args.label
        json_path, markdown_path = _report_paths(args.output, str(report["dmail_version"]), args.label)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(render_markdown(report), encoding="utf-8")
    except (ValidationError, benchmark.BenchmarkError, OSError, subprocess.SubprocessError) as error:
        if args.json:
            print(json.dumps({"success": False, "error": str(error)}, ensure_ascii=False))
        else:
            print(f"U6 VALIDATION FAILED: {error}", file=sys.stderr)
        return 1

    success = all(check.ok for check in checks)
    summary = {
        "success": success,
        "base_url": base_url,
        "project": args.project,
        "report_json": str(json_path),
        "report_markdown": str(markdown_path),
        "checks": [
            {"name": check.name, "ok": check.ok, "detail": check.detail}
            for check in checks
        ],
        "summary": report["summary"],
        "memory_growth": report["memory_growth"],
        "workload": {
            "total": report["workload"].get("total"),
            "errors": report["workload"].get("errors"),
        },
        "pilot": report["pilot"],
    }
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"U6 local soak & pilot for {base_url} (project {args.project})")
        print(
            f"Duration: {report['scenario']['measured_duration_seconds']:.1f}s "
            f"({args.duration}) · workers: {args.workers} · mailboxes: {args.mailboxes}"
        )
        for check in checks:
            print(f"[{'ok' if check.ok else 'fail'}] {check.name}: {check.detail}")
        print(f"Report: {markdown_path} · {json_path}")
        print("U6 VALIDATION PASSED" if success else "U6 VALIDATION FAILED")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
