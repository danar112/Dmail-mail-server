# ADR 0004: Soft RAM budgets with a reproducible benchmark harness

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

Dmail targets small VPS deployments, but RAM use must not be reduced by
disabling planned safety/security/backup/webmail features or by imposing an
arbitrary hard cap that causes OOMs. Measurement must be repeatable across
releases and detect regressions >10% while allowing normal runtime variance
(notably Stalwart's active file cache).

## Decision

Optimize memory continuously and publish a reproducible benchmark report for
each release:

- `scripts/benchmark.py` discovers the Compose `stalwart`/`dmail` containers,
  samples working-set memory during an idle phase and a paced read-only
  webmail load phase, records environment/image/scenario metadata, and writes
  JSON + Markdown reports.
- Budgets in `docs/benchmarks/budgets.json` are **soft investigation
  thresholds**, not hard runtime limits. Planned features stay enabled.
- Each report is compared against `docs/benchmarks/baseline.json`; any metric
  >10% worse than baseline, or any load error/budget breach, fails the check
  with exit status 2. A passing run may replace the baseline.
- Load pacing defaults to 4 workers with 1000 ms think time to avoid
  Stalwart's HTTP listener request-limit throttling. Idle measurements are
  taken after a controlled restart when comparing Stalwart's file-cache
  variance (~112–162 MiB observed across fresh/post-restart runs).

## Consequences

- Positive: regressions are visible before release; results include raw
  samples, environment, and request latency/error stats; no secrets included.
- Positive: feature teams are not forced to remove functionality to meet an
  arbitrary capacity number.
- Negative: local lab measurements are not a substitute for a 24-hour soak or
  real VPS capacity test; those remain pre-1.0 validation gates.
- Negative: Docker/Stalwart cache behavior can vary between runs; reports
  document methodology and variance.

## Alternatives considered

- **Hard <500 MB idle / <1 GB load ceiling:** rejected by PRD; could force
  disabling security/backup/notification features and mask leaks.
- **Only ad-hoc `docker stats`:** rejected; lacks reproducibility, load
  coverage, baseline comparison, and artifacts.
- **Detailed runtime profiling in production:** deferred to targeted
  investigation; benchmark harness is intentionally dependency-free outside
  Docker/Stalwart.
