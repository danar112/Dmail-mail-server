#!/usr/bin/env python3
"""Tests for the repeatable U6 soak and pilot validation helpers."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "u6_validation.py"


def load_module():
    spec = importlib.util.spec_from_file_location("u6_validation", SCRIPT_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["u6_validation"] = module
    script_dir = str(pathlib.Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    spec.loader.exec_module(module)
    return module


u6 = load_module()

SOAK_BUDGETS = {
    "budgets": {
        "load": {
            "stalwart": {"mean_mib": 448.0, "peak_mib": 512.0},
            "dmail": {"mean_mib": 224.0, "peak_mib": 256.0},
            "total": {"mean_mib": 640.0, "peak_mib": 768.0},
        }
    }
}


def make_soak_report() -> dict:
    return {
        "schema_version": 1,
        "generated_at": "2026-12-31T00:00:00Z",
        "dmail_version": "0.4.0-alpha.35",
        "label": "unit",
        "environment": {
            "docker_version": "29.1.3",
            "docker_rootless": True,
            "compose_version": "5.8.1",
            "os": "Linux Mint 27",
            "kernel": "7.0.0",
            "architecture": "x86_64",
            "cpu_count": 12,
            "cpu_model": "Test CPU",
            "memory_total_mib": 15722.9,
            "images": {
                "stalwart": {
                    "image": "stalwartlabs/stalwart:v1.3.2",
                    "image_id": "sha256:111111111111111111111111",
                },
                "dmail": {
                    "image": "dmail-mail-server:local",
                    "image_id": "sha256:222222222222222222222222",
                },
            },
        },
        "scenario": {
            "requested_duration_seconds": 60.0,
            "measured_duration_seconds": 60.2,
            "sample_interval_seconds": 5.0,
            "disk_interval_seconds": 30.0,
            "workers": 4,
            "think_time_ms": 1000.0,
            "mail_probe_interval_seconds": 30.0,
            "mailboxes": 3,
        },
        "summary": {
            "memory_mib": {
                "stalwart": {"count": 5, "min": 110.0, "median": 112.0, "mean": 112.0, "peak": 115.0},
                "dmail": {"count": 5, "min": 5.5, "median": 6.0, "mean": 6.0, "peak": 7.0},
                "total": {"count": 5, "min": 115.5, "median": 118.0, "mean": 118.0, "peak": 122.0},
            },
            "cpu_percent": {
                "stalwart": {"count": 5, "min": 0.1, "median": 0.2, "mean": 0.25, "peak": 0.5},
                "dmail": {"count": 5, "min": 0.1, "median": 0.2, "mean": 0.3, "peak": 0.7},
            },
            "pids": {
                "stalwart": {"count": 5, "min": 20.0, "median": 21.0, "mean": 21.0, "peak": 22.0},
                "dmail": {"count": 5, "min": 5.0, "median": 5.0, "mean": 5.0, "peak": 5.0},
            },
        },
        "memory_growth": {
            "stalwart": {"first_mean": 111.0, "last_mean": 112.0, "delta": 1.0, "percent": 0.9},
            "dmail": {"first_mean": 5.8, "last_mean": 6.0, "delta": 0.2, "percent": 3.45},
            "total": {"first_mean": 116.8, "last_mean": 118.0, "delta": 1.2, "percent": 1.03},
        },
        "samples": [
            {
                "offset_seconds": 0.0,
                "memory_mib": {"stalwart": 111.0, "dmail": 5.8, "total": 116.8},
                "cpu_percent": {"stalwart": 0.2, "dmail": 0.3},
                "pids": {"stalwart": 21, "dmail": 5},
            },
            {
                "offset_seconds": 5.0,
                "memory_mib": {"stalwart": 112.0, "dmail": 6.0, "total": 118.0},
                "cpu_percent": {"stalwart": 0.3, "dmail": 0.4},
                "pids": {"stalwart": 21, "dmail": 5},
            },
        ],
        "disk": {
            "volumes": {
                "dmail_data": {"start_mib": 1.0, "end_mib": 1.2, "delta_mib": 0.2},
                "stalwart_data": {"start_mib": 2.0, "end_mib": 2.5, "delta_mib": 0.5},
                "backups": {"start_mib": 0.5, "end_mib": 0.5, "delta_mib": 0.0},
            },
            "host_free": {
                "start_mib": 50000.0,
                "min_mib": 49990.0,
                "end_mib": 49995.0,
                "start_percent": 60.0,
                "min_percent": 59.9,
                "end_percent": 59.95,
                "samples": 3,
            },
        },
        "workload": {
            "duration_seconds": 60.2,
            "total": 120,
            "errors": 0,
            "requests_per_second": 1.99,
            "latency_ms": {"p50_ms": 20.0, "p95_ms": 40.0, "p99_ms": 45.0, "max_ms": 60.0},
            "endpoints": {
                "folders": {"requests": 30, "errors": 0, "mean_ms": 18.0, "p95_ms": 35.0, "max_ms": 45.0}
            },
            "error_samples": [],
        },
        "health": {"total": 12, "errors": 0, "error_samples": []},
        "pilot": {
            "seeded_messages": 3,
            "seed_failures": 0,
            "probes_total": 2,
            "probes_succeeded": 2,
            "probes_failed": 0,
            "error_samples": [],
        },
        "containers": {
            "stable": True,
            "services": {
                "stalwart": {
                    "start": {"id": "abc", "running": True, "restart_count": 0, "oom_killed": False, "health": "healthy"},
                    "end": {"id": "abc", "running": True, "restart_count": 0, "oom_killed": False, "health": "healthy"},
                    "reasons": [],
                },
                "dmail": {
                    "start": {"id": "def", "running": True, "restart_count": 0, "oom_killed": False, "health": "healthy"},
                    "end": {"id": "def", "running": True, "restart_count": 0, "oom_killed": False, "health": "healthy"},
                    "reasons": [],
                },
            },
        },
        "notes": ["Local validation only."],
        "checks": [
            {"name": "soak_duration", "ok": True, "detail": "soak ran 60.2s of requested 60.0s"},
            {"name": "workload_requests", "ok": True, "detail": "120 requests"},
        ],
        "passed": True,
    }


class U6ValidationHelperTests(unittest.TestCase):
    def test_parse_duration_units_and_reject_invalid(self) -> None:
        self.assertEqual(u6.parse_duration("120"), 120.0)
        self.assertEqual(u6.parse_duration("2m"), 120.0)
        self.assertEqual(u6.parse_duration("1.5h"), 5400.0)
        self.assertEqual(u6.parse_duration("2d"), 172800.0)
        for value in ("0", "-1h", "1w", "nonsense", ""):
            with self.assertRaises(u6.ValidationError):
                u6.parse_duration(value)

    def test_soak_session_hours_covers_long_runs_and_caps_at_168(self) -> None:
        self.assertEqual(u6.soak_session_hours(120), 2)
        self.assertEqual(u6.soak_session_hours(12 * 3600), 13)
        self.assertEqual(u6.soak_session_hours(24 * 3600), 25)
        self.assertEqual(u6.soak_session_hours(72 * 3600), 73)
        self.assertEqual(u6.soak_session_hours(200 * 3600), 168)

    def test_parse_percent_and_docker_stats_row(self) -> None:
        self.assertEqual(u6.parse_percent("12.5%"), 12.5)
        self.assertEqual(u6.parse_percent("0.00%"), 0.0)
        with self.assertRaises(u6.ValidationError):
            u6.parse_percent("-1%")
        with self.assertRaises(u6.ValidationError):
            u6.parse_percent("nan")
        row = {
            "Name": "/project-stalwart-1",
            "MemUsage": "112.5MiB / 1GiB",
            "CPUPerc": "0.25%",
            "PIDs": "21",
            "NetIO": "1kB / 2kB",
            "BlockIO": "0B / 0B",
        }
        parsed = u6.parse_stats_row(row)
        self.assertEqual(parsed["name"], "project-stalwart-1")
        self.assertEqual(parsed["memory_mib"], 112.5)
        self.assertEqual(parsed["cpu_percent"], 0.25)
        self.assertEqual(parsed["pids"], 21)
        with self.assertRaises(u6.ValidationError):
            u6.parse_stats_row({"MemUsage": "112.5MiB / 1GiB"})

    def test_directory_size_bytes_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            root = pathlib.Path(directory)
            target = pathlib.Path(outside) / "outside.bin"
            (root / "data").mkdir()
            (root / "top.bin").write_bytes(b"12345")
            (root / "data" / "inner.bin").write_bytes(b"1234567")
            target.write_bytes(b"x" * 100)
            (root / "link.bin").symlink_to(target)
            self.assertEqual(u6.directory_size_bytes(root), 12)

    def test_growth_summary_compares_first_and_last_quarter(self) -> None:
        steady = u6.growth_summary([100.0, 100.0, 120.0, 80.0, 80.0, 120.0, 100.0, 100.0])
        self.assertEqual(steady["delta"], 0.0)
        self.assertEqual(steady["percent"], 0.0)
        growing = u6.growth_summary([100.0, 100.0, 100.0, 100.0, 120.0, 120.0, 120.0, 120.0])
        self.assertEqual(growing["first_mean"], 100.0)
        self.assertEqual(growing["last_mean"], 120.0)
        self.assertEqual(growing["delta"], 20.0)
        self.assertEqual(growing["percent"], 20.0)

    def test_container_stability_detects_changes(self) -> None:
        start = {
            "stalwart": {"id": "s", "running": True, "restart_count": 0, "oom_killed": False, "health": "healthy"},
            "dmail": {"id": "d", "running": True, "restart_count": 0, "oom_killed": False, "health": "healthy"},
        }
        end = {service: dict(value) for service, value in start.items()}
        self.assertTrue(u6.container_stability(start, end)["stable"])
        restarted = {service: dict(value) for service, value in start.items()}
        restarted["dmail"]["restart_count"] = 1
        result = u6.container_stability(start, restarted)
        self.assertFalse(result["stable"])
        self.assertIn("restart count changed", result["services"]["dmail"]["reasons"])
        replaced = {service: dict(value) for service, value in start.items()}
        replaced["stalwart"]["id"] = "other"
        replaced["stalwart"]["oom_killed"] = True
        result = u6.container_stability(start, replaced)
        self.assertFalse(result["stable"])
        self.assertIn("container id changed", result["services"]["stalwart"]["reasons"])
        self.assertIn("OOMKilled", result["services"]["stalwart"]["reasons"])

    def test_evaluate_soak_report_passes_and_detects_failures(self) -> None:
        report = make_soak_report()
        checks = u6.evaluate_soak_report(
            report,
            budgets_config=SOAK_BUDGETS,
            max_memory_growth_percent=20.0,
            max_memory_growth_mib=24.0,
            min_disk_free_percent=5.0,
        )
        self.assertTrue(all(check.ok for check in checks))
        self.assertEqual(len(checks), 9)

        failing = make_soak_report()
        failing["scenario"]["measured_duration_seconds"] = 30.0
        failing["samples"] = []
        failing["workload"]["errors"] = 2
        failing["health"]["errors"] = 1
        failing["pilot"]["probes_failed"] = 1
        failing["containers"]["stable"] = False
        failing["summary"]["memory_mib"]["total"]["peak"] = 900.0
        failing["memory_growth"]["total"] = {"first_mean": 100.0, "last_mean": 130.0, "delta": 30.0, "percent": 30.0}
        failing["disk"]["host_free"]["min_percent"] = 1.0
        bad_checks = u6.evaluate_soak_report(
            failing,
            budgets_config=SOAK_BUDGETS,
            max_memory_growth_percent=20.0,
            max_memory_growth_mib=24.0,
            min_disk_free_percent=5.0,
        )
        failed_names = {check.name for check in bad_checks if not check.ok}
        self.assertEqual(
            failed_names,
            {
                "soak_duration",
                "soak_samples",
                "workload_requests",
                "health_probes",
                "pilot_mail_probes",
                "container_stability",
                "ram_budgets",
                "memory_growth",
                "disk_free",
            },
        )

    def test_render_markdown_contains_sections_without_secrets(self) -> None:
        report = make_soak_report()
        markdown = u6.render_markdown(report)
        self.assertIn("# Dmail soak & pilot report", markdown)
        self.assertIn("**Result:** **PASS**", markdown)
        for heading in (
            "## Environment",
            "## Scenario",
            "## Resource summary",
            "## Memory growth",
            "## Disk usage",
            "## Pilot workload",
            "## Container stability",
            "## Checks",
            "## Notes and limits",
        ):
            self.assertIn(heading, markdown)
        self.assertNotIn("BEGIN PRIVATE KEY", markdown)
        self.assertNotIn("dmail_mail_session", markdown)
        self.assertNotIn("password", markdown.lower())

    def test_missing_env_file_exits_with_usage_error(self) -> None:
        missing = pathlib.Path(tempfile.gettempdir()) / "dmail-u6-missing.env"
        if missing.exists():
            missing.unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(u6.main(["--env-file", str(missing)]), 2)


if __name__ == "__main__":
    unittest.main()
