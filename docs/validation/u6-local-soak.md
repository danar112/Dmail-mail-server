# Dmail soak & pilot report — `0.4.0-alpha.35` (local)

Generated: `2026-12-31T14:47:15Z`

**Result:** **PASS** — 15 checks

Local soak and limited-team pilot simulation on a fresh Docker Compose stack. It measures container memory, CPU, PIDs, named-volume disk usage, host free space, pilot mail delivery, health probes, and container stability. It is not a 24-72 hour VPS soak or a public MX cutover.

## Environment

| Item | Value |
|---|---|
| Docker Engine | 29.1.3 (rootless: True) |
| Docker Compose | 5.8.1 |
| OS | Linux Mint 27 |
| Kernel / architecture | 7.0.0-56-generic / x86_64 |
| CPU | 12 × 12th Gen Intel(R) Core(TM) i3-1220P |
| Host memory | 15722.9 MiB |
| Stalwart image | `stalwartlabs/stalwart:v1.3.2` (`sha256:387e8b7a1ff8`) |
| Dmail image | `dmail-mail-server:local` (`sha256:39ba8ea000f4`) |

## Scenario

| Setting | Value |
|---|---|
| Duration | requested 120.0s, measured 120.3s |
| Resource sample interval | 5.0s |
| Disk sample interval | 30.0s |
| Pilot mailboxes / webmail workers | 3 / 4 |
| Worker think time | 1000 ms |
| Pilot mail probe interval | 30.0s |
| Stability thresholds | memory growth > 20.00% and > 24.00 MiB fails; host free space >= 5.00% |

## Resource summary

| Component | Memory mean MiB | Peak MiB | CPU mean % | CPU peak % | PIDs peak |
|---|---:|---:|---:|---:|---:|
| stalwart | 147.19 | 168.20 | 0.96 | 4.41 | 47 |
| dmail | 29.12 | 29.97 | 1.33 | 4.82 | 21 |
| total | 176.31 | 196.41 | — | — | — |

## Memory growth (first vs last quarter)

| Component | First mean MiB | Last mean MiB | Delta MiB | Delta % |
|---|---:|---:|---:|---:|
| stalwart | 155.82 | 128.85 | -26.97 | -17.31 |
| dmail | 28.35 | 29.54 | 1.19 | 4.21 |
| total | 184.17 | 158.39 | -25.78 | -14.00 |

## Disk usage

| Volume | Start MiB | End MiB | Delta MiB |
|---|---:|---:|---:|
| dmail_data | 1.33 | 3.15 | 1.82 |
| stalwart_data | 2.42 | 2.45 | 0.03 |
| backups | 1.24 | 1.24 | 0.00 |

Host filesystem free space: start **170524.4 MiB** (35.59%), minimum **170456.5 MiB** (35.58%), end **170456.5 MiB** (35.58%).

## Pilot workload

- Webmail web requests: **466** (3.87 req/s), errors: **0**
- Request latency ms: p50 22.67, p95 161.78, p99 308.58, max 684.72
- Pilot mailboxes seeded: **3** local messages; periodic send/delivery probes: **4/4** succeeded

| Endpoint | Requests | Errors | Mean ms | p95 ms | Max ms |
|---|---:|---:|---:|---:|---:|
| `account` | 25 | 0 | 56.96 | 199.21 | 518.74 |
| `folders` | 53 | 0 | 32.04 | 150.89 | 367.83 |
| `healthz` | 26 | 0 | 2.51 | 3.89 | 4.11 |
| `message_detail` | 84 | 0 | 39.25 | 168.06 | 195.09 |
| `messages_grouped` | 112 | 0 | 26.59 | 76.10 | 511.10 |
| `messages_search` | 28 | 0 | 39.59 | 162.71 | 308.58 |
| `messages_ungrouped` | 56 | 0 | 43.02 | 152.92 | 684.72 |
| `preferences` | 27 | 0 | 50.63 | 241.62 | 281.85 |
| `thread_detail` | 55 | 0 | 43.33 | 180.09 | 207.58 |

## Container stability

- **stalwart**: id `eda4d9431741`, running=True, restarts=0, oom_killed=False, health=healthy
- **dmail**: id `4240f9b157b3`, running=True, restarts=0, oom_killed=False, health=healthy

## Checks

| Check | Status | Detail |
|---|---|---|
| `admin_setup` | pass | fresh setup, TOTP, and recovery codes created |
| `stalwart_ready` | pass | Stalwart management API reachable through Dmail |
| `pilot_domain` | pass | test domain created for the local pilot |
| `pilot_mailboxes` | pass | 3 pilot mailboxes created for concurrent team simulation |
| `pilot_sessions` | pass | 3 concurrent webmail password sessions established |
| `pilot_seed_delivery` | pass | 3 initial local pilot messages delivered and verified between team mailboxes |
| `soak_duration` | pass | soak ran 120.3s of requested 120.0s |
| `soak_samples` | pass | collected 18 container resource sample(s) |
| `workload_requests` | pass | 466 concurrent webmail/pilot requests with 0 error(s) |
| `health_probes` | pass | 18 health/admin probes with 0 error(s) |
| `pilot_mail_probes` | pass | 4 periodic pilot mail send/delivery probe(s), 0 failed |
| `container_stability` | pass | both containers kept the same IDs, stayed running, had no restarts/OOM, and stayed healthy |
| `ram_budgets` | pass | all 6 soak memory mean/peak values within soft load budgets |
| `memory_growth` | pass | total memory first/last quarter delta -25.78 MiB (-14.00%) |
| `disk_free` | pass | host filesystem minimum free space 35.58% (threshold 5.00%) |

## Notes and limits

- Local validation only: a real 24-72 hour VPS soak, real limited-team pilot, and MX cutover remain real-server U6 steps requiring access/permission.
- Resource figures are Docker working-set/CPU/PID/volume measurements on the local host; Stalwart active file cache can affect working-set memory. No hard RAM ceiling is enforced; soft load budgets from docs/benchmarks/budgets.json and growth thresholds are reported.
- No external network traffic, public DNS/PTR verification, TLS certificate trust validation, or destructive disk-full testing is performed by this script.

## Method

- Memory, CPU, and PIDs are sampled with `docker stats --no-stream --format '{{json .}}'` for both containers; memory is Docker working-set memory in MiB.
- Named-volume and host disk usage are sampled from the Docker volume mount paths on the host; free bytes are checked against the configured threshold. The full raw sample series is in the JSON report.
- Concurrent webmail workers use real webmail BFF sessions for each pilot mailbox; the pilot thread sends real local mail and verifies recipient delivery/detail. No mailbox content, credentials, cookies, or secrets are stored in reports.
