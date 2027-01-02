# Alert Runbook (`O-4`, `O-5`, `O-6`, `O-7`)

Thresholds and expected detection times were pre-declared in [alert_thresholds_declared.json](../../evidence/p2c-fix/alert_thresholds_declared.json) (superseding `evidence/p2c/alert_thresholds_declared.json` for changed rules). Alert rules live in [alerts.yml](../../infra/prometheus/alerts.yml), `promtool` unit tests live in [alerts_test.yml](../../infra/prometheus/tests/alerts_test.yml), routing lives in [alertmanager.yml](../../infra/alertmanager/alertmanager.yml), and local webhook events are saved to `obs-hub` (`http://127.0.0.1:9104/api/alerts`). Zero `or vector(0)` expressions are used (`AGENTS.md` HR-A2).

Every alert below has a real trigger mode in `scripts/trigger_alert.py <AlertName>`.

> **Counter initialization note (from real rehearsal `evidence/p2c/alert-triggers-rehearsal/`):** First rehearsal missed `5/8` alerts (`AuthFailureBurst`, `RateLimitSpike`, `RateLimiterUnavailable`, `UnexpectedAdminActivity`, `JobFailureRatioHigh`) because Prometheus `increase()`/`rate()` returns `0` (or `9.976` from scrape-interval extrapolation) when a label series jumps from `absent` to `N`. `backend/app/metrics.py` now pre-initializes known low-cardinality Counter labels to `0` at startup and the exact-count alert rules wrap `sum(increase(...))` in `round(...)` while keeping every declared threshold unchanged.

## Operational Alerts (`O-4`)

### `SyntheticJourneyFailing` {#syntheticjourneyfailing}
- **Severity / Owner:** `critical` / `platform-oncall`
- **Trigger:** `sas_synthetic_journey_success{job="obs_hub"} == 0` (`for: 0s`)
- **Measured `O-7` `generate-only` DRILL (`n=3` on `68adf42338bc`, `evidence/p2c-fix2/o7-drill-measured/`, `evidence/p2c-fix2/o7-drill-measured-2/`, `evidence/p2c-fix2/o7-drill-measured-3/`):** detection median **`42.47s`** (range **`28.47s–43.38s`**, all `<= 300s`); rollback recovery median **`27.77s`** (range **`27.38s–28.66s`**); failure reason `off_origin_request:http://localhost:8000/api/generate` in `3/3` runs.
- **Action:** Check `http://127.0.0.1:9104/api/journey` for `failure_reason` (the journey logs in, ensures a fictional probe product, clicks `Generate`, verifies HTTP `202`, clicks `Cancel`, verifies `cancelled` and reservation released, then logs out). If `off_origin_request` mentions `localhost` or `127.0.0.1:8000` (even on `POST /api/generate` alone), immediately roll back via `ops.py rollback --to-tag <last-good-tag>`. Check `edge`, `frontend`, `api`, `postgres`, `redis` logs.
- **Cannot detect:** Subtle visual regressions or defects inside output download/rendering (since synthetic jobs cancel before reaching the worker).

### `SyntheticJourneyMissing` {#syntheticjourneymissing}
- **Severity / Owner:** `critical` / `platform-oncall`
- **Trigger:** `absent(sas_synthetic_journey_success{job="obs_hub"}) or (time() - sas_synthetic_journey_last_run_timestamp_seconds{job="obs_hub"} > 180)` (`for: 30s`)
- **Action:** Inspect `docker ps` and `docker logs secure-ad-studio-synthetic-monitor-1` and `obs-hub`. Restart the monitor and confirm `sas_synthetic_journey_last_run_timestamp_seconds` advances.
- **Cannot detect:** Host-level total power loss (requires external uptime check).

### `JobFailureRatioHigh` {#jobfailureratiohigh}
- **Severity / Owner:** `warning` / `platform-oncall`
- **Trigger:** `> 10%` failures over `5m` completed jobs (`for: 30s`)
- **Action:** Check `sas_job_failures_total` by `reason`, inspect worker logs with `job_id`, verify storage/DB connectivity, and check [reconciliation.md](reconciliation.md) for any orphaned reservations.
- **Cannot detect:** Zero-volume outages where no jobs finish (covered by `QueueAgeHigh` / `ActiveSessionsNoJobsCreated`).

### `QueueAgeHigh` {#queueagehigh}
- **Severity / Owner:** `warning` / `platform-oncall`
- **Trigger:** `sas_oldest_queued_job_age_seconds{job="reconciler"} > 120` (`for: 30s`)
- **Action:** Verify `worker` and `dispatcher` are running, check Redis queue depth (`sas_queue_length`), and check if concurrency (`2`) is saturated by legitimate load.
- **Cannot detect:** Slow execution *after* a job is claimed (track `sas_job_duration_seconds`).

### `NoHealthyWorker` {#nohealthyworker}
- **Severity / Owner:** `critical` / `platform-oncall`
- **Trigger:** `up{job="worker"} == 0` (`for: 30s`)
- **Action:** Inspect `docker ps`, `docker logs secure-ad-studio-worker-1`, OOM events, and Redis/Postgres reachability; restart worker.
- **Cannot detect:** Wedged worker process that still answers `:9101/metrics` (covered by `QueueAgeHigh`).

### `WorkerMetricsAbsent` {#workermetricsabsent}
- **Severity / Owner:** `critical` / `platform-oncall`
- **Trigger:** `absent(up{job="worker"})` (`for: 30s`)
- **Measured detection delay:** **`~5m35s`** (`335.42s` from `triggered_since_utc` `2027-01-02T13:26:33.815778+00:00` to `startsAt` `2027-01-02T13:32:09.233Z`, `evidence/p2c-fix2/worker-metrics-absent-v2/stdout.txt`) because removing the `worker` scrape pool leaves Prometheus's default `5m` lookback delta holding the prior `up{job="worker"}` sample with no active scrape to emit a staleness marker, plus `for: 30s`.
- **Action:** Check `infra/prometheus/prometheus.yml` scrape config and Prometheus target list (`http://127.0.0.1:9090/targets`).
- **Cannot detect:** Application errors inside a running worker.

### `CreditInvariantViolated` {#creditinvariantviolated}
- **Severity / Owner:** `critical` / `billing-oncall`
- **Trigger:** `sas_credit_ledger_drift_accounts{job="reconciler"} > 0` (`for: 0s`)
- **Action:** Halt mutations if widespread, preserve DB snapshot, run read-only ledger audit SQL from [reconciliation.md](reconciliation.md), and trace offending `user_id` / `audit_log`.
- **Cannot detect:** Incorrect pricing logic that writes balanced ledger entries.

### `ReconcilerMetricsAbsent` {#reconcilermetricsabsent}
- **Severity / Owner:** `critical` / `platform-oncall`
- **Trigger:** `absent(sas_credit_ledger_drift_accounts{job="reconciler"})` (`for: 30s`)
- **Action:** Check `secure-ad-studio-reconciler-1` status/logs and `:9103/metrics` reachability.
- **Cannot detect:** Drift while reconciler is stopped — restore reconciler immediately.

### `ActiveSessionsNoJobsCreated` {#activesessionsnojobscreated}
- **Severity / Owner:** `warning` / `platform-oncall`
- **Trigger:** `(sum(sas_active_sessions_count{job="reconciler"}) > 0) and on() (absent(sas_jobs_created_total{job="api",traffic_class="user"}) or round(sum(increase(sas_jobs_created_total{job="api",traffic_class="user"}[10m]))) == 0)` (`for: 1m`) — counts only non-synthetic sessions with `last_seen_at <= 300s` (server-side `users.is_synthetic = false`), so idle 8-hour sessions and synthetic runs do not trigger false alarms.
- **Action:** Confirm whether users are merely browsing or failing on `Generate` (check `SyntheticJourneyFailing`, `edge` logs, and `sas_http_requests_total{path="/api/generate",traffic_class="user"}`).
- **Cannot detect:** Silent client-side drop when zero active non-synthetic sessions exist.

### `ApiTrafficAbsentWhileSessionsActive` {#apitrafficabsentwhilesessionsactive}
- **Severity / Owner:** `critical` / `platform-oncall`
- **Trigger:** `(sum(sas_active_sessions_count{job="reconciler"}) > 0) and on() (absent(sas_http_requests_total{job="api",path="/api/jobs",traffic_class="user"}) or round(sum(increase(sas_http_requests_total{job="api",path="/api/jobs",traffic_class="user"}[5m]))) == 0)` (`for: 30s`) — excludes synthetic sessions and synthetic `/api/jobs` calls server-side.
- **Action:** Primary reference-incident traffic-absence signal. Check whether the deployed frontend points at `localhost`/`127.0.0.1` or whether `edge` routing broke; run `ops.py rollback` if broken.
- **Cannot detect:** Partial failure affecting only `POST /api/generate` while polling succeeds (covered by `SyntheticJourneyFailing` now clicking Generate).

## Security Alerts (`O-5` + `P2c`)

### `AuthFailureBurst` {#authfailureburst}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `>= 10` `sas_auth_failures_total` in `2m` (`for: 0s`)
- **Action:** Inspect `edge` logs and `sas_auth_failures_total` by `reason` (`invalid_credentials` vs `bot_challenge`); confirm `api_auth_zone` and Redis auth limits are returning `429`.
- **Cannot detect:** Slow credential stuffing distributed below 10 failures per 2m.

### `AuthzDenialBurst` {#authzdenialburst}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `>= 10` `sas_authz_denials_total` in `2m` (`for: 0s`)
- **Action:** Check `reason` label (`rbac`, `csrf`, `origin`, `unauthenticated`) and `audit_log` for user enumeration or horizontal probing.
- **Cannot detect:** Authorized user accessing their own data (or an AI browser agent acting as the user).

### `AbnormalApiVolume` {#abnormalapivolume}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `sum(rate(sas_http_requests_total{job="api"}[1m])) > 6` (`for: 30s`) — lowered from `15 r/s` so a single source staying under the `10 r/s` edge `api_data_zone` limit can trigger it, while remaining `~8.3x` above the measured 3-tab active user peak (`43/60s = 0.72 r/s` in `evidence/p2b-fe-fix/browser-run/stdout.txt`).
- **Action:** Distinguish legitimate load tests from abuse using `path` and `edge` logs; confirm rate limits and WAF are active.
- **Cannot detect:** Low-and-slow scraping under `6 r/s` (`KL-07`), or > 8 simultaneous 3-tab legitimate users without false positives.

### `UnexpectedAdminActivity` {#unexpectedadminactivity}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `>= 2` `credits_adjust` or `>= 10` total admin actions in `5m` (`for: 0s`)
- **Action:** Review `audit_log` entries for actor, target, reason, and `request_id`; revoke compromised admin session immediately if unauthorized.
- **Cannot detect:** A single fraudulent admin credit adjustment (`1 < 2`).

### `RateLimitSpike` {#ratelimitspike}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `>= 10` `sas_rate_limit_hits_total` in `2m` (`for: 0s`)
- **Action:** Check `action` label (`read`, `write`, `logout`, `login`, `admin`); verify whether a real user hit polling regressions or an automated scraper is running.
- **Cannot detect:** Edge-only `limit_req` `429`s that never reached Python (check `edge` JSON access logs).

### `RateLimiterUnavailable` {#ratelimiterunavailable}
- **Severity / Owner:** `critical` / `security-oncall`
- **Trigger:** `>= 1` `sas_rate_limit_unavailable_total` in `2m` (`for: 0s`)
- **Action:** Check `secure-ad-studio-redis-1` health and `mode` label (`fail_closed`, `degraded_allow_outbox`, `degraded_allow_logout`). Restore Redis immediately; edge `limit_req` stays active meanwhile.
- **Cannot detect:** Edge Nginx zone exhaustion.

### `CriticalDependencyVulnerability` {#criticaldependencyvulnerability}
- **Severity / Owner:** `critical` / `security-oncall`
- **Trigger:** `sas_dependency_critical_vulns_count{job="obs_hub"} > 0` (`for: 0s`) — counts unwaived advisories returned by `pip-audit` (or advisories whose waiver in `infra/dep-scanner/dep_waivers.json` expired). Note: `pip-audit` JSON omits CVSS severity strings on some entries, so this is a conservative upper bound.
- **Action:** Inspect `http://127.0.0.1:9104/api/dep-scan` and latest `pip-audit` / `npm audit` output, check `docs/CI_POLICY.md` for fixable-critical blocking rules, patch/upgrade or record a time-boxed human-approved waiver.
- **Cannot detect:** Zero-days not yet published to PyPI/npm advisory databases.

### `DependencyVulnerabilityWaived` {#dependencyvulnerabilitywaived}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `sas_dependency_waiver_info{job="obs_hub"} == 1` (`for: 0s`) — emits one warning alert per active waived advisory carrying `advisory_id`, `package`, `owner`, and `expires` labels.
- **Action:** Review `infra/dep-scanner/dep_waivers.json`, check whether an upstream fix version has been released, and ensure removal/remediation before `expires`.
- **Cannot detect:** Expired waivers (those automatically move back to `CriticalDependencyVulnerability`).

### `DependencyWaiverExpiringSoon` {#dependencywaiverexpiringsoon}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `sas_dependency_waived_earliest_expiry_timestamp_seconds{job="obs_hub"} - time() < 604800` (`for: 0s`, 7 days).
- **Action:** Upgrade the affected package or obtain renewed time-boxed human approval before expiry.
- **Cannot detect:** Waivers added manually outside `infra/dep-scanner/dep_waivers.json`.

### `DependencyScanStaleOrAbsent` {#dependencyscanstaleorabsent}
- **Severity / Owner:** `warning` / `security-oncall`
- **Trigger:** `absent(sas_dependency_critical_vulns_count{job="obs_hub"})` or age `> 93600s` (26h) (`for: 1m`)
- **Action:** Check `.github/workflows/dep-scan.yml` schedule and run `scripts/run_dep_scan_metrics.py` locally to refresh metrics.
- **Cannot detect:** Vulnerabilities introduced between daily scheduled scans.
