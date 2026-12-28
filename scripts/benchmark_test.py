#!/usr/bin/env python3
"""Unit tests for the Dmail RAM benchmark harness."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import benchmark


def make_phase(summary: dict[str, tuple[float, float]], load: bool = False) -> dict:
    phase: dict = {
        "summary": {},
        "samples_mib": {},
    }
    for component, (mean_mib, peak_mib) in summary.items():
        phase["summary"][component] = {
            "count": 3,
            "min_mib": round(mean_mib * 0.9, 2),
            "median_mib": round(mean_mib, 2),
            "mean_mib": round(mean_mib, 2),
            "peak_mib": round(peak_mib, 2),
        }
        phase["samples_mib"][component] = [
            round(mean_mib * 0.9, 2),
            round(mean_mib, 2),
            round(peak_mib, 2),
        ]
    if load:
        phase["requests"] = {
            "duration_seconds": 30.0,
            "total": 1200,
            "errors": 0,
            "requests_per_second": 40.0,
            "latency_ms": {
                "p50_ms": 8.0,
                "p95_ms": 20.0,
                "p99_ms": 30.0,
                "max_ms": 40.0,
            },
            "endpoints": {
                "folders": {
                    "requests": 100,
                    "errors": 0,
                    "mean_ms": 5.0,
                    "p95_ms": 9.0,
                    "max_ms": 12.0,
                }
            },
            "error_samples": [],
        }
    return phase


def make_report(
    idle: dict[str, tuple[float, float]] | None = None,
    load: dict[str, tuple[float, float]] | None = None,
    load_errors: int = 0,
) -> dict:
    results: dict = {}
    if idle is not None:
        results["idle"] = make_phase(idle)
    if load is not None:
        results["load"] = make_phase(load, load=True)
        results["load"]["requests"]["errors"] = load_errors
    return {
        "schema_version": 1,
        "generated_at": "2026-12-28T00:00:00Z",
        "dmail_version": "0.4.0-alpha.9",
        "label": "unit",
        "environment": {
            "docker_version": "29.1.3",
            "compose_version": "v5.8.1",
            "docker_rootless": True,
            "os": "Linux Mint 27",
            "kernel": "7.0.0",
            "architecture": "x86_64",
            "cpu_count": 8,
            "cpu_model": "Test CPU",
            "memory_total_mib": 16384.0,
            "cgroup_version": 2,
            "images": {
                "stalwart": {
                    "image": "stalwartlabs/stalwart:v1.3.2",
                    "image_id": "sha256:111111111111111111111111",
                    "image_digests": [],
                    "container": "unit-stalwart-1",
                    "container_id": "111111111111",
                    "health": None,
                },
                "dmail": {
                    "image": "dmail-mail-server:local",
                    "image_id": "sha256:222222222222222222222222",
                    "image_digests": [],
                    "container": "unit-dmail-1",
                    "container_id": "222222222222",
                    "health": "healthy",
                },
            },
        },
        "scenario": {
            "idle": {
                "warmup_seconds": 10.0,
                "duration_seconds": 30.0,
                "sample_interval_seconds": 2.0,
            },
            "load": {
                "mode": "webmail",
                "duration_seconds": 30.0,
                "concurrency": 4,
                "think_time_ms": 150.0,
                "sample_interval_seconds": 2.0,
                "inbox_messages": 40,
                "inbox_unread": 12,
                "available_message_ids": 10,
                "available_thread_ids": 10,
            },
        },
        "results": results,
    }


SAMPLE_BUDGETS = {
    "schema_version": 1,
    "regression_threshold_percent": 10.0,
    "budgets": {
        "idle": {
            "stalwart": {"mean_mib": 300.0, "peak_mib": 350.0},
            "dmail": {"mean_mib": 150.0, "peak_mib": 200.0},
            "total": {"mean_mib": 450.0, "peak_mib": 550.0},
        },
        "load": {
            "stalwart": {"mean_mib": 350.0, "peak_mib": 400.0},
            "dmail": {"mean_mib": 200.0, "peak_mib": 250.0},
            "total": {"mean_mib": 550.0, "peak_mib": 650.0},
        },
    },
}


class MemoryParsingTests(unittest.TestCase):
    def test_parse_docker_mem_usage_units(self) -> None:
        self.assertEqual(benchmark.parse_mem_usage("82.5MiB / 15.3GiB"), 82.5)
        self.assertEqual(benchmark.parse_mem_usage("0B / 1GiB"), 0.0)
        self.assertEqual(benchmark.parse_mem_usage("1.5GiB / 4GiB"), 1536.0)
        self.assertEqual(benchmark.parse_mem_usage("512KiB / 1GiB"), 0.5)
        self.assertAlmostEqual(
            benchmark.parse_mem_usage("1kB / 1GiB"), 1000.0 / (1024.0**2), places=3
        )

    def test_parse_mem_usage_rejects_invalid_values(self) -> None:
        with self.assertRaises(ValueError):
            benchmark.parse_mem_usage("not-a-size")
        with self.assertRaises(ValueError):
            benchmark.parse_mem_usage("12XB / 1GiB")

    def test_summarize_samples(self) -> None:
        summary = benchmark.summarize_samples([10.0, 20.0, 30.0])
        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["min_mib"], 10.0)
        self.assertEqual(summary["median_mib"], 20.0)
        self.assertEqual(summary["mean_mib"], 20.0)
        self.assertEqual(summary["peak_mib"], 30.0)
        with self.assertRaises(ValueError):
            benchmark.summarize_samples([])


class BudgetAndBaselineTests(unittest.TestCase):
    def test_flatten_budgets_supports_nested_and_flat_keys(self) -> None:
        flat = benchmark.flatten_budgets(SAMPLE_BUDGETS)
        self.assertEqual(flat["idle.stalwart.mean_mib"], 300.0)
        self.assertEqual(flat["load.total.peak_mib"], 650.0)
        direct = benchmark.flatten_budgets(
            {"budgets": {"idle.stalwart.mean_mib": 123}}
        )
        self.assertEqual(direct, {"idle.stalwart.mean_mib": 123.0})
        with self.assertRaises(benchmark.BenchmarkError):
            benchmark.flatten_budgets({"budgets": []})

    def test_no_baseline_and_budget_pass(self) -> None:
        report = make_report(
            idle={"stalwart": (150.0, 180.0), "dmail": (75.0, 90.0), "total": (225.0, 270.0)},
            load={"stalwart": (200.0, 240.0), "dmail": (100.0, 130.0), "total": (300.0, 370.0)},
        )
        checks = benchmark.evaluate_report(report, None, SAMPLE_BUDGETS, 10.0)
        self.assertTrue(checks["passed"])
        self.assertEqual(checks["baseline"]["status"], "no_baseline")
        self.assertTrue(all(item["status"] == "ok" for item in checks["budgets"]))
        self.assertEqual(checks["regression"], [])
        self.assertEqual(checks["load_errors"]["status"], "ok")
        self.assertEqual(checks["failures"], [])

    def test_budget_exceeded_fails(self) -> None:
        report = make_report(
            idle={"stalwart": (150.0, 500.0), "dmail": (75.0, 90.0), "total": (225.0, 590.0)}
        )
        checks = benchmark.evaluate_report(report, None, SAMPLE_BUDGETS, 10.0)
        self.assertFalse(checks["passed"])
        exceeded = [item for item in checks["budgets"] if item["status"] == "exceeded"]
        metrics = {item["metric"] for item in exceeded}
        self.assertIn("idle.stalwart.peak_mib", metrics)
        self.assertIn("idle.total.peak_mib", metrics)
        self.assertTrue(
            any("exceeds budget" in failure for failure in checks["failures"])
        )

    def test_regression_detects_greater_than_ten_percent(self) -> None:
        report = make_report(
            idle={"stalwart": (111.0, 130.0), "dmail": (89.0, 100.0), "total": (200.0, 230.0)}
        )
        baseline = {
            "dmail_version": "0.4.0-alpha.8",
            "source_report": "docs/benchmarks/previous.json",
            "updated_at": "2026-12-27T00:00:00Z",
            "metrics": {
                "idle.stalwart.mean_mib": 100.0,
                "idle.dmail.mean_mib": 100.0,
                "idle.total.mean_mib": 200.0,
            },
        }
        checks = benchmark.evaluate_report(report, baseline, SAMPLE_BUDGETS, 10.0)
        self.assertFalse(checks["passed"])
        self.assertEqual(checks["baseline"]["status"], "regression")
        by_metric = {item["metric"]: item for item in checks["regression"]}
        self.assertEqual(by_metric["idle.stalwart.mean_mib"]["status"], "regression")
        self.assertEqual(by_metric["idle.stalwart.mean_mib"]["change_percent"], 11.0)
        self.assertEqual(by_metric["idle.dmail.mean_mib"]["status"], "improvement")
        self.assertEqual(by_metric["idle.total.mean_mib"]["status"], "ok")
        self.assertTrue(
            any("idle.stalwart.mean_mib" in failure for failure in checks["failures"])
        )

    def test_exact_threshold_is_not_a_regression(self) -> None:
        report = make_report(
            idle={"stalwart": (110.0, 120.0), "dmail": (50.0, 60.0), "total": (160.0, 180.0)}
        )
        baseline = {"metrics": {"idle.stalwart.mean_mib": 100.0}}
        checks = benchmark.evaluate_report(report, baseline, SAMPLE_BUDGETS, 10.0)
        by_metric = {item["metric"]: item for item in checks["regression"]}
        self.assertEqual(by_metric["idle.stalwart.mean_mib"]["status"], "ok")
        self.assertEqual(checks["baseline"]["status"], "ok")
        self.assertTrue(checks["passed"])

    def test_load_errors_fail_checks(self) -> None:
        report = make_report(
            load={"stalwart": (200.0, 240.0), "dmail": (100.0, 130.0), "total": (300.0, 370.0)},
            load_errors=3,
        )
        checks = benchmark.evaluate_report(report, None, SAMPLE_BUDGETS, 10.0)
        self.assertFalse(checks["passed"])
        self.assertEqual(checks["load_errors"]["status"], "failed")
        self.assertEqual(checks["load_errors"]["errors"], 3)
        self.assertTrue(any("3 request error" in item for item in checks["failures"]))

    def test_build_baseline_extracts_metrics(self) -> None:
        report = make_report(
            idle={"stalwart": (150.0, 180.0), "dmail": (75.0, 90.0), "total": (225.0, 270.0)},
            load={"stalwart": (200.0, 240.0), "dmail": (100.0, 130.0), "total": (300.0, 370.0)},
        )
        baseline = benchmark.build_baseline(
            report, "docs/benchmarks/0.4.0-alpha.9.json"
        )
        self.assertEqual(baseline["schema_version"], 1)
        self.assertEqual(baseline["dmail_version"], "0.4.0-alpha.9")
        self.assertEqual(
            baseline["source_report"], "docs/benchmarks/0.4.0-alpha.9.json"
        )
        self.assertEqual(baseline["metrics"]["idle.stalwart.mean_mib"], 150.0)
        self.assertEqual(baseline["metrics"]["load.total.peak_mib"], 370.0)
        self.assertEqual(len(baseline["metrics"]), 12)


class RepositoryAssetTests(unittest.TestCase):
    def test_repository_benchmark_assets_are_valid_and_passing(self) -> None:
        root = Path(__file__).resolve().parent.parent
        budgets_path = root / "docs" / "benchmarks" / "budgets.json"
        baseline_path = root / "docs" / "benchmarks" / "baseline.json"
        budgets = json.loads(budgets_path.read_text(encoding="utf-8"))
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        report_path = root / baseline["source_report"]
        self.assertTrue(report_path.is_file(), report_path)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        threshold = float(budgets.get("regression_threshold_percent", 10.0))
        checks = benchmark.evaluate_report(report, baseline, budgets, threshold)
        self.assertTrue(checks["passed"], checks["failures"])
        self.assertEqual(report["dmail_version"], baseline["dmail_version"])
        self.assertEqual(len(baseline["metrics"]), 12)
        self.assertTrue((report_path.with_suffix(".md")).is_file())


class RenderingTests(unittest.TestCase):
    def test_render_markdown_contains_expected_sections(self) -> None:
        report = make_report(
            idle={"stalwart": (150.0, 180.0), "dmail": (75.0, 90.0), "total": (225.0, 270.0)},
            load={"stalwart": (200.0, 240.0), "dmail": (100.0, 130.0), "total": (300.0, 370.0)},
        )
        checks = benchmark.evaluate_report(report, None, SAMPLE_BUDGETS, 10.0)
        report["checks"] = checks
        markdown = benchmark.render_markdown(report)
        self.assertIn("# Dmail RAM benchmark", markdown)
        self.assertIn("## Environment", markdown)
        self.assertIn("## Memory results", markdown)
        self.assertIn("## Budget checks", markdown)
        self.assertIn("## Regression check", markdown)
        self.assertIn("## Load profile", markdown)
        self.assertIn("## Checks summary", markdown)
        self.assertIn("150.00", markdown)
        self.assertIn("225.00", markdown)
        self.assertIn("folders", markdown)
        self.assertNotIn("dmail_mail_session", markdown)
        self.assertNotIn("password", markdown.lower())


if __name__ == "__main__":
    unittest.main()
