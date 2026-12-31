# U6 Local Validation — Soak & Limited-Team Pilot Simulation

- **Date:** 2026-12-31
- **Dmail version:** `0.4.0-alpha.35` (validated on the built local image; Stalwart `v1.3.2`)
- **Environment:** Local rootless Docker 29.1.3 / Compose 5.8.1, Linux Mint 27 x86_64 (12 CPUs, 15.4 GiB host RAM); loopback ports only
- **Command:** `PYTHONDONTWRITEBYTECODE=1 ./scripts/u6_validation.py --env-file <temp-env> --project <project> --duration 120s --sample-interval 5 --disk-interval 30 --workers 4 --think-ms 1000 --mail-probe-interval 30 --mailboxes 3 --output docs/validation/u6-local-soak`
- **Result:** **PASS — 15/15 checks**
- **Machine-readable/full report:** [`u6-local-soak.json`](u6-local-soak.json) · [`u6-local-soak.md`](u6-local-soak.md)
- **Privacy:** generated passwords, TOTP secrets, recovery codes, cookies, and message content stayed in memory; no credentials or mailbox content were written to the reports.

## Verified flow

1. Fresh setup created the superadmin with TOTP + recovery codes; the Stalwart-dependent admin API became ready through Dmail.
2. A local test domain and **3 pilot mailboxes** were created. All 3 webmail sessions were established concurrently, and each mailbox sent a seeded local message to the next mailbox; recipient delivery and message detail (sender, subject, body) were verified.
3. The soak ran for **120.3 s** with **4 concurrent webmail workers** (1 s think time) exercising folders, grouped/ungrouped lists, search, message/thread detail, preferences, account, and `/healthz` across the 3 real sessions. Workers sent **466 requests with 0 errors** (3.87 req/s; latency p50 22.67 ms, p95 161.78 ms, p99 308.58 ms, max 684.72 ms).
4. A pilot thread sent **4 periodic real local messages** between the team mailboxes (every 30 s) and verified delivery/detail; **4/4** succeeded. **18** health/admin probes (including the Stalwart-backed domain listing) completed with **0 errors**.
5. Resource sampling collected **18** container samples at 5 s intervals:
   - Memory mean/peak: Stalwart **147.19/168.20 MiB**, Dmail **29.12/29.97 MiB**, total **176.31/196.41 MiB** — all within the soft load budgets.
   - CPU mean/peak: Stalwart **0.96/4.41%**, Dmail **1.33/4.82%**; peak PIDs: Stalwart **47**, Dmail **21**.
   - Memory growth (first vs last quarter of the soak): total **-25.78 MiB (-14.00%)**, Stalwart **-26.97 MiB (-17.31%)**, Dmail **+1.19 MiB (+4.21%)** — no sustained upward leak signal in this window.
6. Disk sampling (30 s intervals) measured named-volume usage and host free space:
   - `dmail_data`: **1.33 → 3.15 MiB** (+1.82 MiB during pilot setup/mail writes)
   - `stalwart_data`: **2.42 → 2.45 MiB** (+0.03 MiB)
   - `backups`: **1.24 MiB** unchanged
   - Host free space minimum **35.58%** (170,456.52 MiB) vs the 5% threshold.
7. Both containers kept the same container IDs, stayed running, had **0 restarts**, no OOM kill, and remained **healthy** throughout.

## Findings and limits

- This is a **local 120-second soak and simulated limited-team pilot**, not a 24–72 hour VPS soak. A real pilot opening, MX cutover, and 24–72 hour measurement remain real-server U6 steps and require server access/permission.
- The U6 script supports arbitrary durations (`--duration 24h` or `72h`), configurable sample/disk/mail-probe intervals, worker/mailbox counts, soft RAM budgets, memory-growth thresholds, and disk-free thresholds for the real-server soak. It always initializes a fresh local stack, so do not run it against production data.
- Stalwart's active file cache affects working-set memory; the soak's higher numbers than the post-restart benchmark are local Docker working-set behavior, and the dedicated `benchmark.py` idle/load report remains the release-to-release regression baseline.
- No external network traffic, public DNS/PTR checks, trusted public TLS, real GUI clients, or destructive disk-full tests were performed. No P0/P1 issue was observed during this local drill; that does not replace the full real-server U6 pilot sign-off.
