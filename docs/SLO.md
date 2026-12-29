# Service Level Objectives (SLO) and Pre-Run Test Declarations

Status: **DECLARED BEFORE FIRST RUN (P0, 2026-12-29)**. Per `AGENTS.md` HR-F1 and `docs/BRIEF.md` L-1 / E-2, these targets and test profiles must NOT be altered after viewing measurement results. Any future change requires a new versioned section and recorded reason.

## 1. Declared SLOs (Version `v1`)

| ID | Indicator (SLI) | Target (SLO) | Measurement Source | Alert / Gate Link |
|---|---|---|---|---|
| SLO-1 | `POST /api/generate` latency (enqueue + reserve, HTTP 202) | p95 < 500 ms across 3 runs (median and min–max range reported; p99 informational) | k6 L-2 run + API histogram `http_request_duration_seconds` | Load report (L-1..L-4), M-3 |
| SLO-2 | HTTP request error rate (**all** responses with status >= 400 **including `429 Too Many Requests`**, plus `5xx`, network errors, and timeouts) | < 1.0% on each run (median and min–max range across 3 runs) | k6 L-2 run + `http_requests_total` | Dashboard (O-2), M-3 |
| SLO-3 | Accepted job loss (jobs returning `202` not reaching terminal state `succeeded`/`failed`/`cancelled` after drain window) | 0 lost jobs (reported as `0 in N`, upper bound `3/N` per E-4) | Independent SQL check against `jobs` + `outbox` | INV-5, M-2 |
| SLO-4 | Double charges or unbacked captures | 0 duplicate captures; 0 captures without succeeded job + stored output (reported as `0 in N`) | Independent SQL check against `credit_ledger` | INV-1, INV-2, INV-3, M-1 |
| SLO-5 | Ledger drift (`sum(credit_ledger)` != cached `credit_accounts.balance`, or negative available balance) | 0 drift rows; 0 negative balances | Independent SQL check + reconciler metric `credit_ledger_drift_accounts` | INV-4, O-4, M-1 |
| SLO-6 | Incident detection time (synthetic journey failure after localhost-API DRILL deploy) | Alert fires within 5 minutes (<= 300 s) of faulty deploy becoming live | Deploy timestamp vs Alertmanager firing timestamp (`outputs/` + `evidence/`) | O-7, M-4 |
| SLO-7 | Queue wait time (enqueued -> running start) | Tracked and reported (baseline established at L-2; **no target pass/fail threshold fabricated pre-baseline** — target set post-baseline only in a new SLO version `v2` if needed) | `job_queue_wait_seconds` + SQL `started_at - created_at` | L-3, M-3 |
| SLO-8 | Rollback duration (`ops.py rollback` start -> healthy synthetic journey) | Tracked over 3 runs (median and range reported; no fabricated pre-run number) | `ops.py rollback` timestamps | D-6, M-9 |
| SLO-9 | Database restore duration (empty instance -> verified row counts & ledger invariants) | Tracked over 3 runs (median and range reported) | Restore drill script timestamps | D-8, M-9 |

## 2. Declared Load Test Profiles (L-2, L-4, L-5)

Every load test run records exact host CPU, RAM, container resource limits, worker concurrency, git commit, and traffic path (`direct-api` vs `via-edge`). Baseline and final runs use identical profile parameters (HR-F2).

**Canonical L-2 / M-3 rule (single unambiguous definition across `docs/SLO.md` and `evals/v1/suite.json`):**
- **Concurrency & volume:** 50 concurrent virtual users (VUs), **3 jobs per VU**, **150 jobs total**, then wait for full queue drain (up to 10 minutes after last `202`).
- **Repetitions:** **3 runs**; report median and min–max range for timing and latency metrics (E-4).
- **Test-user credits:** 50 distinct `FICTIONAL` user accounts, **freshly seeded per run with 100 credits each** (3 jobs × 10 credits = 30 credits consumed per VU, leaving 70 credits headroom so `402` does not confound capacity runs; zero balance carry-over across runs).
- **Error definition:** Every HTTP status `>= 400` (**explicitly including `429 Too Many Requests`** and `5xx`), network error, or timeout counts in `request_error_rate_pct`. Do not exclude `429` silently; if `via-edge` rate limits trigger `429`, report the exact rate and count.
- **Hard invariants (each run, verified by independent direct SQL):** **0 lost jobs** (all accepted `202` jobs reach terminal state `{succeeded, failed, cancelled}` after drain), **0 double charges** (at most one `capture` and one `release` per job, capture only on succeeded + stored output), and **0 ledger drift** (`SUM(credit_ledger)` == `credit_accounts.balance`, zero negative balances).

| Profile | Traffic Path | VUs / Volume / Runs | Generator Mode | Test-User Credits | Purpose |
|---|---|---|---|---|---|
| `load-v1-baseline-direct` | `direct-api` — internal Docker network to API (explicitly bypasses edge WAF and rate limits per L-5) | 50 VUs × 3 jobs = 150 jobs total, then drain (up to 10 min); **3 runs** | `simulator` (30–90 s deterministic sleep from job ID) | 50 distinct `FICTIONAL` users, 100 credits each per run | Capacity baseline (L-2, L-3, L-4, M-3) |
| `load-v1-edge` | `via-edge` — through TLS + OWASP CRS WAF + edge rate-limiting reverse proxy | 50 VUs × 3 jobs = 150 jobs total, then drain (up to 10 min); **3 runs** | `simulator` (30–90 s) | 50 distinct `FICTIONAL` users, 100 credits each per run | Protection-path verification (L-5, M-6; any `429` counts as error and is reported separately too) |
| `load-v1-stress-direct` | `direct-api` — internal Docker network | Stepped: 50 -> 100 -> 150 -> 200 VUs (3 jobs/VU, stopping at first bottleneck or host limit) | `simulator` (30–90 s) | Distinct `FICTIONAL` users, 100 credits each | Find first bottleneck if 50 VUs shows none (L-4) |

## 3. Measurement Discipline Rules

1. **Before/after integrity:** Both baseline (P1) and final (P3) runs use `evals/v1/` and identical load profile definitions.
2. **Repetitions:** Timing/load benchmarks run at least 3 times; report median and min–max range (E-4).
3. **Zero-failure reporting:** Always state `0 in N` (approximate 95% upper bound `3/N` if trials are independent), never `"never"` or `"100% safe"` (E-4, HR-A7).
4. **Honesty on baseline gaps:** If a metric cannot be measured on the baseline build, report the final value only with no improvement claim (E-3).
5. **Independent SQL verification:** Credit and isolation invariants (INV-1..INV-6) are checked by a separate direct SQL query, not solely via application APIs (HR-F3).
6. **Non-overwrite:** Every run saves raw output to a new directory under `outputs/<task_id>/<run_timestamp>/` (HR-A5).

## 4. Known Limits of These SLOs

- Single-host Docker Compose measurements reflect local workstation contention, not multi-AZ cloud production latency or disk IOPS.
- The simulator sleeps without real GPU/FFmpeg encoding load, so CPU/GPU encoding bottlenecks are NOT tested.
- Alert detection timing assumes Prometheus scrape interval and Alertmanager evaluation/group_wait settings declared in P1/P2 observability config.
