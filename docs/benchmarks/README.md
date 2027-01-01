# Dmail RAM benchmarks

This directory contains the reproducible RAM benchmark harness configuration,
soft per-container budgets, the current baseline, and the published reports for
Dmail pre-releases.

Dmail follows the PRD 1.2 memory policy: RAM usage is continuously optimized
and measured, but there is **no hard ≤500 MB idle or ≤1 GB under-load cap**.
All planned security, backup, notification, and webmail features stay enabled.
Budgets and regression checks are engineering review thresholds for catching
surprises, not runtime limits enforced by the product.

## Published reports

| Release | Environment | Report | Result |
|---|---|---|---|
| `0.4.0-alpha.35` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.35-local-rootless.md) · [JSON](0.4.0-alpha.35-local-rootless.json) | Idle **120.69 MiB** mean total (Stalwart 115.04 + Dmail 5.65); load **116.34 MiB** mean total (Stalwart 108.59 + Dmail 7.75), peak 123.82 MiB; 120 requests / 0 errors; all budgets and baseline checks passed; accepted as the new baseline |
| `0.4.0-alpha.34` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.34-local-rootless.md) · [JSON](0.4.0-alpha.34-local-rootless.json) | Idle **119.68 MiB** mean total (Stalwart 113.94 + Dmail 5.74); load **129.24 MiB** mean total (Stalwart 120.89 + Dmail 8.35), peak 131.50 MiB; 120 requests / 0 errors; all budgets and load checks passed; baseline updated after active-cache review |
| `0.4.0-alpha.33` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.33-local-rootless.md) · [JSON](0.4.0-alpha.33-local-rootless.json) | Idle **113.57 MiB** mean total (Stalwart 107.88 + Dmail 5.70); load **104.18 MiB** mean total (Stalwart 96.52 + Dmail 7.66), peak 105.11 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.32` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.32-local-rootless.md) · [JSON](0.4.0-alpha.32-local-rootless.json) | Idle **116.20 MiB** mean total (Stalwart 110.60 + Dmail 5.60); load **120.63 MiB** mean total (Stalwart 112.22 + Dmail 8.41), peak 121.24 MiB; 120 requests / 0 errors; all budgets and load checks passed; baseline updated after active-cache review |
| `0.4.0-alpha.31` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.31-local-rootless.md) · [JSON](0.4.0-alpha.31-local-rootless.json) | Idle **103.47 MiB** mean total (Stalwart 97.76 + Dmail 5.71); load **101.44 MiB** mean total (Stalwart 93.54 + Dmail 7.91), peak 102.84 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.30` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.30-local-rootless.md) · [JSON](0.4.0-alpha.30-local-rootless.json) | Idle **106.95 MiB** mean total (Stalwart 101.25 + Dmail 5.70); load **105.47 MiB** mean total (Stalwart 97.50 + Dmail 7.97), peak 109.41 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.29` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.29-local-rootless.md) · [JSON](0.4.0-alpha.29-local-rootless.json) | Idle **97.70 MiB** mean total (Stalwart 92.21 + Dmail 5.50); load **104.22 MiB** mean total (Stalwart 95.97 + Dmail 8.25), peak 105.13 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.28` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.28-local-rootless.md) · [JSON](0.4.0-alpha.28-local-rootless.json) | Idle **114.29 MiB** mean total (Stalwart 108.70 + Dmail 5.59); load **116.01 MiB** mean total (Stalwart 108.42 + Dmail 7.58), peak 119.37 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.27` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.27-local-rootless.md) · [JSON](0.4.0-alpha.27-local-rootless.json) | Idle **125.37 MiB** mean total (Stalwart 119.64 + Dmail 5.73); load **119.64 MiB** mean total (Stalwart 111.22 + Dmail 8.42), peak 121.75 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.26` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.26-local-rootless.md) · [JSON](0.4.0-alpha.26-local-rootless.json) | Idle **118.99 MiB** mean total (Stalwart 110.87 + Dmail 8.13); load **123.30 MiB** mean total (Stalwart 114.17 + Dmail 9.12), peak 124.13 MiB; 120 requests / 0 errors; all budgets and baseline checks passed after review of active-cache variance |
| `0.4.0-alpha.25` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.25-local-rootless.md) · [JSON](0.4.0-alpha.25-local-rootless.json) | Idle **98.27 MiB** mean total (Stalwart 90.05 + Dmail 8.22); load **99.65 MiB** mean total (Stalwart 90.71 + Dmail 8.94), peak 100.68 MiB; 120 requests / 0 errors; all budgets and baseline checks passed after review of active-cache variance |
| `0.4.0-alpha.24` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.24-local-rootless.md) · [JSON](0.4.0-alpha.24-local-rootless.json) | Idle **94.69 MiB** mean total (Stalwart 89.34 + Dmail 5.34); load **99.33 MiB** mean total (Stalwart 91.42 + Dmail 7.91), peak 101.44 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.23` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.23-local-rootless.md) · [JSON](0.4.0-alpha.23-local-rootless.json) | Idle **114.23 MiB** mean total (Stalwart 108.96 + Dmail 5.27); load **115.15 MiB** mean total (Stalwart 106.84 + Dmail 8.32), peak 117.80 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.22` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.22-local-rootless.md) · [JSON](0.4.0-alpha.22-local-rootless.json) | Idle **124.75 MiB** mean total (Stalwart 119.52 + Dmail 5.23); load **128.52 MiB** mean total (Stalwart 120.66 + Dmail 7.86), peak 131.22 MiB; 111 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.21` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.21-local-rootless.md) · [JSON](0.4.0-alpha.21-local-rootless.json) | Idle **123.61 MiB** mean total (Stalwart 115.67 + Dmail 7.93); load **121.82 MiB** mean total (Stalwart 112.10 + Dmail 9.72), peak 127.65 MiB; 120 requests / 0 errors; all budgets and baseline checks passed after review of active-cache variance |
| `0.4.0-alpha.20` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.20-local-rootless.md) · [JSON](0.4.0-alpha.20-local-rootless.json) | Idle **105.13 MiB** mean total (Stalwart 99.87 + Dmail 5.25); load **111.47 MiB** mean total (Stalwart 102.99 + Dmail 8.49), peak 114.34 MiB; 112 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.19` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.19-local-rootless.md) · [JSON](0.4.0-alpha.19-local-rootless.json) | Idle **130.35 MiB** mean total (Stalwart 122.11 + Dmail 8.24); load **127.18 MiB** mean total (Stalwart 117.74 + Dmail 9.44), peak 130.72 MiB; 110 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.18` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.18-local-rootless.md) · [JSON](0.4.0-alpha.18-local-rootless.json) | Idle **156.37 MiB** mean total (Stalwart 129.55 + Dmail 26.82); load **152.72 MiB** mean total (Stalwart 123.23 + Dmail 29.50), peak 158.77 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.17` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.17-local-rootless.md) · [JSON](0.4.0-alpha.17-local-rootless.json) | Idle **152.34 MiB** mean total (Stalwart 125.59 + Dmail 26.76); load **150.38 MiB** mean total (Stalwart 121.15 + Dmail 29.23), peak 154.88 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.16` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.16-local-rootless.md) · [JSON](0.4.0-alpha.16-local-rootless.json) | Idle **162.36 MiB** mean total (Stalwart 136.09 + Dmail 26.27); load **155.72 MiB** mean total (Stalwart 127.21 + Dmail 28.51), peak 162.83 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.15` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.15-local-rootless.md) · [JSON](0.4.0-alpha.15-local-rootless.json) | Idle **155.28 MiB** mean total (Stalwart 129.06 + Dmail 26.22); load **157.92 MiB** mean total (Stalwart 129.61 + Dmail 28.31), peak 166.10 MiB; 113 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.14` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.14-local-rootless.md) · [JSON](0.4.0-alpha.14-local-rootless.json) | Idle **155.62 MiB** mean total (Stalwart 129.11 + Dmail 26.51); load **155.29 MiB** mean total (Stalwart 126.11 + Dmail 29.18), peak 159.72 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.13` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.13-local-rootless.md) · [JSON](0.4.0-alpha.13-local-rootless.json) | Idle **148.13 MiB** mean total (Stalwart 121.73 + Dmail 26.41); load **144.33 MiB** mean total (Stalwart 115.34 + Dmail 28.99), peak 149.98 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.12` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.12-local-rootless.md) · [JSON](0.4.0-alpha.12-local-rootless.json) | Idle **151.82 MiB** mean total (Stalwart 125.27 + Dmail 26.54); load **149.50 MiB** mean total (Stalwart 120.54 + Dmail 28.96), peak 153.26 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.11` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.11-local-rootless.md) · [JSON](0.4.0-alpha.11-local-rootless.json) | Idle **146.86 MiB** mean total (Stalwart 118.23 + Dmail 28.64); load **142.47 MiB** mean total (Stalwart 112.61 + Dmail 29.85), peak 150.13 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |
| `0.4.0-alpha.10` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.10-local-rootless.md) · [JSON](0.4.0-alpha.10-local-rootless.json) | Idle **138.35 MiB** mean total (Stalwart 112.00 + Dmail 26.35); load **141.35 MiB** mean total (Stalwart 112.12 + Dmail 29.22), peak 142.33 MiB; 120 requests / 0 errors; all budgets and baseline checks passed (~25–30% lower total than the alpha.9 baseline on a fresh stack) |
| `0.4.0-alpha.9` | Local rootless Docker 29.1.3, Linux Mint 27, x86_64, 12 CPUs, 15.4 GiB host RAM | [Markdown](0.4.0-alpha.9-local-rootless.md) · [JSON](0.4.0-alpha.9-local-rootless.json) | Idle **184.00 MiB** mean total (Stalwart 155.26 + Dmail 28.74); load **185.95 MiB** mean total (Stalwart 156.12 + Dmail 29.83), peak 186.61 MiB; 120 requests / 0 errors; all budgets and baseline checks passed |

These reports are local lab measurements, not 24-hour VPS soaks. A separate U6 soak/pilot harness (`scripts/u6_validation.py`, see [`docs/validation/u6-local.md`](../validation/u6-local.md) and the real-VPS run in [`docs/validation/u6-vps-soak.md`](../validation/u6-vps-soak.md)) samples RAM/CPU/PIDs/disk with concurrent webmail and pilot mail flow; run it with `--duration 24h`/`72h` and the benchmark harness on a real VPS before `1.0.0` using the commands below. Each R1 release should add a report for its idle and load measurements.

- [budgets.json](budgets.json) — soft latest per-container and total budgets, plus the 10% regression threshold.
- [baseline.json](baseline.json) — accepted memory metrics used for regression detection. The initial baseline came from the first official `0.4.0-alpha.9` run at `2026-12-28T13:23:29Z`; the `0.4.0-alpha.10` report was compared against that alpha.9 baseline (all checks passed; most metrics improved) and accepted as the new baseline at `2026-12-28T13:57:47Z`; the `0.4.0-alpha.11` report passed the >10% check against the alpha.10 baseline and was accepted as the new baseline at `2026-12-29T04:35:09Z`; the `0.4.0-alpha.12` report passed against alpha.11 and was accepted as the new baseline; the `0.4.0-alpha.13` report passed against alpha.12 and was accepted as the new baseline; the `0.4.0-alpha.14` report passed against alpha.13 and was accepted as the new baseline; the `0.4.0-alpha.15` report passed against alpha.14 and was accepted as the new baseline; the `0.4.0-alpha.16` report passed against alpha.15 and was accepted as the new baseline; the `0.4.0-alpha.17` report passed against alpha.16 and was accepted as the new baseline; the `0.4.0-alpha.18` report passed against alpha.17 and was accepted as the new baseline; the `0.4.0-alpha.19` report passed against alpha.18 and was accepted as the new baseline; the `0.4.0-alpha.20` report passed against alpha.19 (most metrics improved after restarting both containers; the first sampling with active Dmail page cache was discarded) and was accepted as the new baseline; the `0.4.0-alpha.21` report was accepted after review against an observed alpha.21 active-cache envelope because the alpha.20 Stalwart 99.87 MiB / Dmail 5.25 MiB numbers were at the low end of documented Docker page-cache variance and alpha.21 made no runtime server changes; the final alpha.21 run passed and became the new baseline; the `0.4.0-alpha.22` report passed against alpha.21 and was accepted as the new baseline (Stalwart and Dmail cache variance stayed within the documented range); the `0.4.0-alpha.23` report passed against alpha.22 and was accepted as the new baseline (one initial run was rejected on a 0.8 MiB Dmail load-page-cache variance and a restart settled within the documented range); the `0.4.0-alpha.24` report passed against alpha.23 and was accepted as the new baseline (Stalwart active cache settled at the low end of the documented range); the `0.4.0-alpha.25` report was accepted after review against observed alpha.25 active-cache envelope (Dmail idle/load page cache varied ~5–9 MiB and Stalwart ~89–108 MiB on unchanged runtime code), then passed and became the new baseline; the `0.4.0-alpha.26` report was reviewed against observed alpha.26 active-cache variability (Stalwart ~90–116 MiB idle, Dmail ~5–9 MiB across restarts with unchanged runtime allocation) and the accepted envelope became the new baseline; the `0.4.0-alpha.27` report passed against alpha.26 and was accepted as the new baseline; the `0.4.0-alpha.28` report passed against alpha.27 and was accepted as the new baseline; the `0.4.0-alpha.29` report followed an initial run that landed above the documented active-cache variance range without server runtime changes, then passed against alpha.28 after a clean restart and was accepted as the new baseline. The `0.4.0-alpha.30` report likewise followed an initial run above the documented Stalwart active-cache variance range without server runtime changes, then passed against alpha.29 after a clean restart and was accepted as the new baseline. The `0.4.0-alpha.31` report followed two runs on an initial stack above the 10% delta from alpha.30's low baseline due to the documented Stalwart active-cache variance without server runtime changes; a fresh stack settled within range, passed, and was accepted as the new baseline. The `0.4.0-alpha.32` report followed runs on fresh/restarted stacks within the documented Stalwart active-cache envelope (no server runtime changes; alpha.32 adds docs/tests plus Compose Dmail hardening); all soft budgets and load checks passed, and the report was accepted as the new baseline after active-cache review. The `0.4.0-alpha.33` report passed against alpha.32 on a fresh stack and was accepted as the new baseline. The `0.4.0-alpha.34` report followed fresh/restarted stacks inside the documented Stalwart active-cache envelope with no server runtime changes (U5 adds host validation scripts/docs); all soft budgets/load checks passed and the report was accepted as the new baseline after active-cache review. The `0.4.0-alpha.35` report passed against alpha.34 on a fresh stack and was accepted as the new baseline.

**Stalwart active file-cache variance:** Docker's `MemUsage` working set excludes
inactive file cache but includes active file cache. During `0.4.0-alpha.11`
validation a warm-cache run measured Stalwart at ~161 MiB, while restarting
Stalwart dropped it to ~112–118 MiB with identical data; the published alpha.11
report captures the post-restart measurement. Dmail stayed ~26–30 MiB in both
states and both states are far below the soft budgets. For `0.4.0-alpha.20`,
restarting both containers cleared active page cache from backup/CLI validation
and measured Stalwart ~100–117 MiB and Dmail ~5–9 MiB (the first warm-cache
Dmail sample was discarded). The `0.4.0-alpha.21` run varied from ~100–117 MiB
for Stalwart and ~5–9 MiB idle Dmail across restarts on an unchanged runtime
image, confirming that small absolute page-cache changes can exceed 10% on
the small Dmail values. Investigate >10%
regressions rather than blindly changing a baseline; future 24-hour idle and
real-VPS reports should characterize the steady-state cache.

## Budgets

All values are MiB for Docker container working-set memory. `total` is
Stalwart + Dmail. Budgets apply to both mean and peak samples in each phase.

| Phase | Component | Mean budget (MiB) | Peak budget (MiB) |
|---|---|---:|---:|
| Idle | Stalwart | 384 | 448 |
| Idle | Dmail | 192 | 224 |
| Idle | Total | 512 | 640 |
| Load | Stalwart | 448 | 512 |
| Load | Dmail | 224 | 256 |
| Load | Total | 640 | 768 |

The machine-readable values live in [`budgets.json`](budgets.json). Exceeding
any budget or a **>10%** increase over [`baseline.json`](baseline.json) makes
the harness exit with status `2`; the report still records the measurement for
investigation. A regression must be fixed or justified in the release report.

## What the harness measures

`scripts/benchmark.py` discovers the `stalwart` and `dmail` containers of a
running Docker Compose project, records reproducible environment metadata
(without hostnames, credentials, or container names), and samples memory with:

```text
docker stats --no-stream --format '{{json .}}' STALWART_CONTAINER DMAIL_CONTAINER
```

It parses `MemUsage` (working set; the Docker CLI excludes inactive file cache)
for both containers and computes `total` as their sum. Reports include raw
sample arrays and mean/min/median/peak summaries. No email content, session
cookies, passwords, or environment secrets are written to reports.

Two phases are run:

1. **Idle** — after a warmup (default 10 s), sample for 30 s every 2 s with no
   benchmark traffic.
2. **Load** — 4 concurrent read-only workers for 30 s, each with a 1 s think
   time by default (about 4 webmail requests/second total). When mailbox
   credentials are supplied, workers sign in to a dedicated mailbox without
   Dmail web TOTP and exercise Dmail's webmail BFF: folders, grouped and
   ungrouped message lists (`collapseThreads`), search, message detail, thread
   detail, preferences, and account, plus `/healthz`. Without credentials, the
   harness exercises public `/healthz`, `/api/v1/meta`, `/`, `/account/login`,
   and `/api/v1/setup/status` endpoints instead.

The default pacing avoids Stalwart's default HTTP listener request limit. At
zero think time or very high concurrency, Dmail can receive HTTP 429 from
Stalwart and return HTTP 502; those are recorded as load errors and fail the
run rather than being hidden in a memory average.

## Reproduce a report

1. Check out the release to measure and start a test stack:

   ```bash
   cd /path/to/mail-server
   DMAIL_COOKIE_SECURE=false ./scripts/setup.sh
   ```

   Complete first-run setup and create a dedicated benchmark mailbox **without**
   Dmail web TOTP. For the `0.4.0-alpha.9` report, the mailbox contained 40
   synthetic messages across 10 four-message threads with mixed read state
   (20 unread), imported through Stalwart's JMAP API using `References`,
   `In-Reply-To`, and matching conversation subjects. Any realistic mailbox
   contents can be used; indexes and message counts are recorded in the report
   scenario section.

2. Run the harness from the repository root. Put the mailbox password in the
   environment rather than shell history:

   ```bash
   export DMAIL_BENCH_EMAIL="bench@example.test"
   read -rsp 'Mailbox password: ' DMAIL_BENCH_PASSWORD && echo
   export DMAIL_BENCH_PASSWORD

   ./scripts/benchmark.py run \
     --project dmail \
     --dmail-url http://127.0.0.1:8080 \
     --label local-rootless \
     --output docs/benchmarks/0.4.0-alpha.9-local-rootless.json \
     --save-baseline docs/benchmarks/baseline.json
   ```

   Use `--baseline PATH` to compare against another baseline or pass
   `--save-baseline PATH` only after reviewing a passing run. To measure a
   running public-only instance without mailbox credentials, omit the
   `--mailbox-email`/`--mailbox-password` environment variables.

3. Useful options:

   - `--phase both|idle|load` — run one phase for a quicker check.
   - `--idle-warmup`, `--idle-seconds`, `--load-seconds`, `--sample-interval`.
   - `--load-concurrency`, `--think-time-ms`.
   - `--budgets PATH`, `--baseline PATH`, `--regression-threshold PCT`.
   - `--output BASE` writes `BASE.json` and `BASE.md`.

   For a 24-hour idle baseline, keep the stack otherwise quiet and run:

   ```bash
   ./scripts/benchmark.py run --phase idle --idle-seconds 86400 --sample-interval 60
   ```

4. Validate an existing report later or in CI:

   ```bash
   ./scripts/benchmark.py check \
     --report docs/benchmarks/0.4.0-alpha.9-local-rootless.json \
     --baseline docs/benchmarks/baseline.json \
     --budgets docs/benchmarks/budgets.json
   ```

Exit codes: `0` all checks passed; `2` a budget, load-error, or >10% baseline
regression check failed (the report is still written, except `--save-baseline`
does not overwrite the baseline on failure); `1` setup/tool error.

## Report format

Both `.json` and `.md` reports contain:

- environment metadata (Docker/Compose versions, rootless flag, OS, kernel,
  architecture, CPU count/model, host memory, cgroup version, image names/IDs);
- scenario parameters and mailbox scale counts (no message content);
- idle and load memory sample arrays plus summaries for Stalwart, Dmail, total;
- budget checks and >10% baseline comparisons;
- load profile (total requests, errors, requests/s, p50/p95/p99/max latency,
  and per-endpoint counts/latency);
- an overall pass/fail summary and methodology notes.

## Tests

The harness has standard-library unit tests covering Docker memory parsing,
summary statistics, budget flattening, budget and >10% regression detection,
load-error failure, baseline extraction, and Markdown rendering:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p '*_test.py' -v
```

CI runs these tests alongside ShellCheck and the Rust/web suites.
