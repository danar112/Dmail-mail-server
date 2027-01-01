# Dmail soak & pilot report — `0.4.0-alpha.35` (vps-aws-ubuntu2604)

Generated: `2027-01-01T04:26:35Z`

**Result:** **PASS** — 15 checks

Local soak and limited-team pilot simulation on a fresh Docker Compose stack. It measures container memory, CPU, PIDs, named-volume disk usage, host free space, pilot mail delivery, health probes, and container stability. It is not a 24-72 hour VPS soak or a public MX cutover.

## Environment

| Item | Value |
|---|---|
| Docker Engine | 29.1.3 (rootless: False) |
| Docker Compose | 2.40.3+ds1-0ubuntu1 |
| OS | Ubuntu 26.04.1 LTS |
| Kernel / architecture | 7.0.0-1021-aws / x86_64 |
| CPU | 2 × Intel(R) Xeon(R) CPU E5-2686 v4 @ 2.30GHz |
| Host memory | 3906.6 MiB |
| Stalwart image | `stalwartlabs/stalwart:v1.3.2` (`sha256:387e8b7a1ff8`) |
| Dmail image | `dmail-mail-server:local` (`sha256:39ba8ea000f4`) |

## Scenario

| Setting | Value |
|---|---|
| Duration | requested 300.0s, measured 300.0s |
| Resource sample interval | 5.0s |
| Disk sample interval | 30.0s |
| Pilot mailboxes / webmail workers | 3 / 4 |
| Worker think time | 1000 ms |
| Pilot mail probe interval | 30.0s |
| Stability thresholds | memory growth > 20.00% and > 24.00 MiB fails; host free space >= 5.00% |

## Resource summary

| Component | Memory mean MiB | Peak MiB | CPU mean % | CPU peak % | PIDs peak |
|---|---:|---:|---:|---:|---:|
| stalwart | 108.13 | 119.00 | 0.48 | 4.49 | 21 |
| dmail | 27.68 | 28.31 | 0.80 | 4.03 | 14 |
| total | 135.80 | 146.00 | — | — | — |

## Memory growth (first vs last quarter)

| Component | First mean MiB | Last mean MiB | Delta MiB | Delta % |
|---|---:|---:|---:|---:|
| stalwart | 114.54 | 97.52 | -17.02 | -14.86 |
| dmail | 27.26 | 28.14 | 0.88 | 3.21 |
| total | 141.80 | 125.65 | -16.15 | -11.39 |

## Disk usage

| Volume | Start MiB | End MiB | Delta MiB |
|---|---:|---:|---:|
| dmail_data | 1.32 | 4.25 | 2.93 |
| stalwart_data | 2.42 | 2.51 | 0.09 |
| backups | 1.52 | 1.52 | 0.00 |

Host filesystem free space: start **44955.2 MiB** (92.72%), minimum **44952.1 MiB** (92.71%), end **44952.1 MiB** (92.71%).

## Pilot workload

- Webmail web requests: **1185** (3.95 req/s), errors: **0**
- Request latency ms: p50 14.71, p95 22.39, p99 31.48, max 51.69
- Pilot mailboxes seeded: **3** local messages; periodic send/delivery probes: **10/10** succeeded

| Endpoint | Requests | Errors | Mean ms | p95 ms | Max ms |
|---|---:|---:|---:|---:|---:|
| `account` | 68 | 0 | 15.19 | 23.32 | 33.14 |
| `folders` | 141 | 0 | 15.07 | 22.62 | 38.32 |
| `healthz` | 69 | 0 | 8.75 | 12.17 | 16.60 |
| `message_detail` | 204 | 0 | 15.46 | 23.69 | 51.69 |
| `messages_grouped` | 288 | 0 | 16.19 | 24.44 | 36.80 |
| `messages_search` | 69 | 0 | 15.56 | 24.28 | 32.52 |
| `messages_ungrouped` | 142 | 0 | 15.57 | 21.48 | 30.50 |
| `preferences` | 68 | 0 | 13.98 | 17.86 | 22.12 |
| `thread_detail` | 136 | 0 | 15.23 | 21.25 | 33.74 |

## Container stability

- **stalwart**: id `a8bd75e278a1`, running=True, restarts=0, oom_killed=False, health=healthy
- **dmail**: id `195d21445451`, running=True, restarts=0, oom_killed=False, health=healthy

## Checks

| Check | Status | Detail |
|---|---|---|
| `admin_setup` | pass | fresh setup, TOTP, and recovery codes created |
| `stalwart_ready` | pass | Stalwart management API reachable through Dmail |
| `pilot_domain` | pass | test domain created for the local pilot |
| `pilot_mailboxes` | pass | 3 pilot mailboxes created for concurrent team simulation |
| `pilot_sessions` | pass | 3 concurrent webmail password sessions established |
| `pilot_seed_delivery` | pass | 3 initial local pilot messages delivered and verified between team mailboxes |
| `soak_duration` | pass | soak ran 300.0s of requested 300.0s |
| `soak_samples` | pass | collected 43 container resource sample(s) |
| `workload_requests` | pass | 1185 concurrent webmail/pilot requests with 0 error(s) |
| `health_probes` | pass | 43 health/admin probes with 0 error(s) |
| `pilot_mail_probes` | pass | 10 periodic pilot mail send/delivery probe(s), 0 failed |
| `container_stability` | pass | both containers kept the same IDs, stayed running, had no restarts/OOM, and stayed healthy |
| `ram_budgets` | pass | all 6 soak memory mean/peak values within soft load budgets |
| `memory_growth` | pass | total memory first/last quarter delta -16.15 MiB (-11.39%) |
| `disk_free` | pass | host filesystem minimum free space 92.71% (threshold 5.00%) |

## Notes and limits

- Local validation only: a real 24-72 hour VPS soak, real limited-team pilot, and MX cutover remain real-server U6 steps requiring access/permission.
- Resource figures are Docker working-set/CPU/PID/volume measurements on the local host; Stalwart active file cache can affect working-set memory. No hard RAM ceiling is enforced; soft load budgets from docs/benchmarks/budgets.json and growth thresholds are reported.
- No external network traffic, public DNS/PTR verification, TLS certificate trust validation, or destructive disk-full testing is performed by this script.

## Method

- Memory, CPU, and PIDs are sampled with `docker stats --no-stream --format '{{json .}}'` for both containers; memory is Docker working-set memory in MiB.
- Named-volume and host disk usage are sampled from the Docker volume mount paths on the host; free bytes are checked against the configured threshold. The full raw sample series is in the JSON report.
- Concurrent webmail workers use real webmail BFF sessions for each pilot mailbox; the pilot thread sends real local mail and verifies recipient delivery/detail. No mailbox content, credentials, cookies, or secrets are stored in reports.
