#!/usr/bin/env python3
"""Make each declared alert fire for real in Prometheus/Alertmanager (O-6).

All state changes use disposable FICTIONAL users or temporary container stops and are
restored in finally blocks. Zero fabricated Alertmanager payloads are sent; every alert
fires through the real metric -> Prometheus rule -> Alertmanager -> obs-hub webhook path.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import pathlib
import shutil
import sys
import tempfile
import time
import urllib.parse
import uuid

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import eval_runner  # noqa: E402

ALERTMANAGER_ALERTS_URL = "http://127.0.0.1:9093/api/v2/alerts"
OBS_HUB_ALERTS_URL = "http://127.0.0.1:9104/api/alerts"

ALL_ALERTS = (
    "SyntheticJourneyFailing",
    "SyntheticJourneyMissing",
    "JobFailureRatioHigh",
    "QueueAgeHigh",
    "NoHealthyWorker",
    "WorkerMetricsAbsent",
    "CreditInvariantViolated",
    "ReconcilerMetricsAbsent",
    "ActiveSessionsNoJobsCreated",
    "ApiTrafficAbsentWhileSessionsActive",
    "AuthFailureBurst",
    "AuthzDenialBurst",
    "AbnormalApiVolume",
    "UnexpectedAdminActivity",
    "RateLimitSpike",
    "RateLimiterUnavailable",
    "CriticalDependencyVulnerability",
    "DependencyVulnerabilityWaived",
    "DependencyWaiverExpiringSoon",
    "DependencyScanStaleOrAbsent",
)


def _utc_now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


PROMETHEUS_TARGETS_URL = "http://127.0.0.1:9090/api/v1/targets"
PROMETHEUS_QUERY_URL = "http://127.0.0.1:9090/api/v1/query"
OBS_HUB_METRICS_URL = "http://127.0.0.1:9104/metrics"


def _get_text(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ValueError(f"Refusing non-loopback HTTP URL: {url}")
    port = parsed.port if parsed.port is not None else 80
    target = parsed.path if parsed.path else "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    conn = http.client.HTTPConnection(parsed.hostname, port, timeout=10)
    try:
        conn.request("GET", target)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        if resp.status != 200:
            raise RuntimeError(f"GET {target} returned HTTP {resp.status}")
        return body
    finally:
        conn.close()


def _get_json(url: str) -> object:
    return json.loads(_get_text(url))


def remove_prometheus_job(config_text: str, job_name: str) -> str:
    lines = config_text.splitlines(keepends=True)
    target_header = f"  - job_name: {job_name}"
    out: list[str] = []
    skipping = False
    removed = False
    for line in lines:
        stripped = line.rstrip("\r\n")
        if skipping:
            if stripped.startswith("  - job_name:") or (stripped and not stripped.startswith(" ")):
                skipping = False
            else:
                continue
        if stripped == target_header:
            skipping = True
            removed = True
            continue
        out.append(line)
    if not removed:
        raise ValueError(f"Prometheus scrape job not found: {job_name}")
    return "".join(out)


def _wait_for_prom_target_state(job_name: str, *, present: bool, timeout_s: int) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            data = _get_json(PROMETHEUS_TARGETS_URL)
            if isinstance(data, dict) and isinstance(data.get("data"), dict):
                active = data["data"].get("activeTargets")
                if isinstance(active, list):
                    found = any(
                        isinstance(t, dict)
                        and isinstance(t.get("labels"), dict)
                        and t["labels"].get("job") == job_name
                        for t in active
                    )
                    if found == present:
                        return
        except (OSError, RuntimeError, json.JSONDecodeError):
            pass
        time.sleep(1.5)
    state_lbl = "present" if present else "absent"
    raise TimeoutError(f"Prometheus target job={job_name} did not become {state_lbl}")


def _wait_for_worker_up(timeout_s: int) -> float:
    query = urllib.parse.urlencode({"query": 'up{job="worker"}'})
    url = f"{PROMETHEUS_QUERY_URL}?{query}"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            data = _get_json(url)
            if isinstance(data, dict) and isinstance(data.get("data"), dict):
                results = data["data"].get("result")
                if isinstance(results, list) and results:
                    val = results[0].get("value")
                    if isinstance(val, list) and len(val) == 2 and float(val[1]) == 1.0:
                        return float(val[1])
        except (OSError, RuntimeError, json.JSONDecodeError):
            pass
        time.sleep(2.0)
    raise TimeoutError(f'up{{job="worker"}} did not return 1 within {timeout_s}s')


def _wait_for_obs_hub_dep_metric(*, present: bool, timeout_s: int) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            text = _get_text(OBS_HUB_METRICS_URL)
            found = "sas_dependency_critical_vulns_count" in text
            if found == present:
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(1.5)
    state_lbl = "present" if present else "absent"
    raise TimeoutError(f"sas_dependency_critical_vulns_count did not become {state_lbl}")


def _wait_for_alert(
    alertname: str, *, status: str, since_iso: str, timeout_s: int
) -> dict[str, object]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if status == "firing":
            am_alerts = _get_json(ALERTMANAGER_ALERTS_URL)
            if isinstance(am_alerts, list):
                for item in am_alerts:
                    labels = item.get("labels") if isinstance(item, dict) else None
                    if isinstance(labels, dict) and labels.get("alertname") == alertname:
                        st_obj = item.get("status")
                        if isinstance(st_obj, dict) and st_obj.get("state") == "active":
                            return {
                                "source": "alertmanager_api",
                                "observed_utc": _utc_now(),
                                "alertname": alertname,
                                "state": "active",
                                "startsAt": item.get("startsAt"),
                            }
        obs_data = _get_json(OBS_HUB_ALERTS_URL)
        if isinstance(obs_data, dict) and isinstance(obs_data.get("alerts"), list):
            for rec in reversed(obs_data["alerts"]):
                if (
                    isinstance(rec, dict)
                    and rec.get("alertname") == alertname
                    and rec.get("status") == status
                    and str(rec.get("received_utc")) >= since_iso
                ):
                    return {
                        "source": "obs_hub_webhook",
                        "observed_utc": rec.get("received_utc"),
                        "alertname": alertname,
                        "status": status,
                        "startsAt": rec.get("startsAt"),
                        "endsAt": rec.get("endsAt"),
                    }
        time.sleep(2.0)
    raise TimeoutError(f"Alert {alertname} did not reach status={status} within {timeout_s}s")


def _trigger_auth_failure_burst(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, object]:
    since = _utc_now()
    client = eval_runner._client(env["APP_ORIGIN"], env["APP_ORIGIN"])
    try:
        for i in range(12):
            client.post(
                "/api/auth/login",
                json={
                    "email": f"nonexistent-alert-probe-{i}@fictional.invalid",
                    "password": "WrongPassword!12345",
                    "turnstile_token": None,
                },
            )
            time.sleep(0.55)
    finally:
        client.close()
    hit = _wait_for_alert("AuthFailureBurst", status="firing", since_iso=since, timeout_s=90)
    return {"alert": "AuthFailureBurst", "triggered_since_utc": since, "firing": hit}


def _trigger_authz_denial_burst(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, object]:
    since = _utc_now()
    client = eval_runner._client(env["APP_ORIGIN"], env["APP_ORIGIN"])
    try:
        for _ in range(12):
            client.get("/api/auth/me")
            time.sleep(0.15)
    finally:
        client.close()
    hit = _wait_for_alert("AuthzDenialBurst", status="firing", since_iso=since, timeout_s=90)
    return {"alert": "AuthzDenialBurst", "triggered_since_utc": since, "firing": hit}


def _trigger_rate_limit_spike(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, object]:
    # Align inside a single 60s fixed Redis window so ~14s of requests stay in one bucket.
    while int(time.time()) % 60 > 40:
        time.sleep(1.0)
    since = _utc_now()
    client, _u, _e, _p = eval_runner._register_login(env_path, env, credits=20)
    try:
        # Pace at ~8 r/s (under edge 10 r/s) so app per-user 90/60s returns >= 10 real 429s.
        got_429 = 0
        for _ in range(106):
            resp = client.get("/api/auth/me")
            if resp.status_code == 429:
                got_429 += 1
            time.sleep(0.12)
    finally:
        client.close()
    hit = _wait_for_alert("RateLimitSpike", status="firing", since_iso=since, timeout_s=90)
    return {
        "alert": "RateLimitSpike",
        "triggered_since_utc": since,
        "app_429_observed": got_429,
        "firing": hit,
    }


def _trigger_rate_limiter_unavailable(
    env_path: pathlib.Path, env: dict[str, str]
) -> dict[str, object]:
    since = _utc_now()
    eval_runner._compose(env_path, "stop", "redis", timeout=30)
    try:
        client = eval_runner._client(env["APP_ORIGIN"], env["APP_ORIGIN"])
        try:
            resp = client.post(
                "/api/auth/login",
                json={
                    "email": "redis-outage-drill@fictional.invalid",
                    "password": "WrongPassword!12345",
                    "turnstile_token": None,
                },
            )
            probe_status = resp.status_code
        finally:
            client.close()
    finally:
        eval_runner._compose(env_path, "start", "redis", timeout=30)
    hit = _wait_for_alert("RateLimiterUnavailable", status="firing", since_iso=since, timeout_s=90)
    return {
        "alert": "RateLimiterUnavailable",
        "triggered_since_utc": since,
        "probe_status_during_outage": probe_status,
        "firing": hit,
    }


def _trigger_no_healthy_worker(env_path: pathlib.Path) -> dict[str, object]:
    since = _utc_now()
    eval_runner._compose(env_path, "stop", "worker", timeout=30)
    try:
        hit = _wait_for_alert("NoHealthyWorker", status="firing", since_iso=since, timeout_s=120)
    finally:
        eval_runner._compose(env_path, "start", "worker", timeout=30)
    return {"alert": "NoHealthyWorker", "triggered_since_utc": since, "firing": hit}


def _trigger_credit_invariant_violated(
    env_path: pathlib.Path, env: dict[str, str]
) -> dict[str, object]:
    since = _utc_now()
    client, u, _e, _p = eval_runner._register_login(env_path, env, credits=20)
    uid = str(uuid.UUID(str(u["id"])))
    client.close()
    # DRILL: temporarily shift cached available_balance by +1 on a disposable FICTIONAL user.
    sql_break = (
        "UPDATE credit_accounts SET available_balance = available_balance + 1 "  # noqa: S608
        f"WHERE user_id = '{uid}';"
    )
    sql_fix = (
        "UPDATE credit_accounts SET available_balance = available_balance - 1 "  # noqa: S608
        f"WHERE user_id = '{uid}';"
    )
    eval_runner._psql(env_path, env, sql_break)
    try:
        hit = _wait_for_alert(
            "CreditInvariantViolated", status="firing", since_iso=since, timeout_s=90
        )
    finally:
        eval_runner._psql(env_path, env, sql_fix)
    return {
        "alert": "CreditInvariantViolated",
        "label": "DRILL_TEMP_BALANCE_SHIFT",
        "triggered_since_utc": since,
        "firing": hit,
    }


def _trigger_unexpected_admin_activity(
    env_path: pathlib.Path, env: dict[str, str]
) -> dict[str, object]:
    since = _utc_now()
    c_target, u_target, _e, _p = eval_runner._register_login(env_path, env, credits=20)
    target_uid = str(u_target["id"])
    c_target.close()
    c_admin = eval_runner._client(env["APP_ORIGIN"], env["APP_ORIGIN"])
    try:
        login = c_admin.post(
            "/api/auth/login",
            json={
                "email": env["SEED_ADMIN_EMAIL"],
                "password": env["SEED_ADMIN_PASSWORD"],
                "turnstile_token": None,
            },
        )
        if login.status_code != 200:
            raise RuntimeError(f"Admin login failed: {login.status_code}")
        csrf = str(login.json()["csrf_token"])
        for delta in (1, -1):
            r = c_admin.post(
                "/api/admin/credits/adjust",
                headers={"X-CSRF-Token": csrf},
                json={
                    "user_id": target_uid,
                    "delta": delta,
                    "reason": "P2c alert drill net-zero adjustment",
                },
            )
            if r.status_code != 200:
                raise RuntimeError(f"Admin adjust failed: {r.status_code}")
    finally:
        c_admin.close()
    hit = _wait_for_alert("UnexpectedAdminActivity", status="firing", since_iso=since, timeout_s=90)
    return {"alert": "UnexpectedAdminActivity", "triggered_since_utc": since, "firing": hit}


def _trigger_critical_dep_vuln() -> dict[str, object]:
    since = _utc_now()
    script = REPO_ROOT / "scripts" / "run_dep_scan_metrics.py"
    proc = eval_runner._run_argv(
        [sys.executable, str(script), "--drill-critical-fixture"], timeout=240
    )
    if proc.returncode != 0:
        raise RuntimeError(f"run_dep_scan_metrics failed: {proc.stderr}")
    hit = _wait_for_alert(
        "CriticalDependencyVulnerability", status="firing", since_iso=since, timeout_s=90
    )
    return {
        "alert": "CriticalDependencyVulnerability",
        "label": "DRILL_CRITICAL_FIXTURE",
        "triggered_since_utc": since,
        "firing": hit,
    }


def _trigger_job_failure_ratio(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, object]:
    since = _utc_now()
    c, u, _e, _p = eval_runner._register_login(env_path, env, credits=30)
    try:
        csrf = str(u["csrf_token"])
        prod_id = eval_runner._upload_product(c, csrf, "Alert Failure Drill Product")
        r = c.post(
            "/api/generate",
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"alert-fail-{int(time.time())}"},
            json={
                "product_id": prod_id,
                "prompt": "Alert trigger non-retryable failure (fictional)",
                "failure_injection": "non_retryable",
            },
        )
        if r.status_code != 202:
            raise RuntimeError(f"Generate failed: {r.status_code} {r.text}")
    finally:
        c.close()
    hit = _wait_for_alert("JobFailureRatioHigh", status="firing", since_iso=since, timeout_s=120)
    return {"alert": "JobFailureRatioHigh", "triggered_since_utc": since, "firing": hit}


def _trigger_queue_age_high(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, object]:
    since = _utc_now()
    c, u, _e, _p = eval_runner._register_login(env_path, env, credits=30)
    eval_runner._compose(env_path, "stop", "worker", timeout=30)
    try:
        csrf = str(u["csrf_token"])
        prod_id = eval_runner._upload_product(c, csrf, "Queue Age Alert Product")
        r = c.post(
            "/api/generate",
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"alert-qage-{int(time.time())}"},
            json={
                "product_id": prod_id,
                "prompt": "Queue age drill (fictional)",
                "failure_injection": "sleep_short_5s",
            },
        )
        if r.status_code != 202:
            raise RuntimeError(f"Generate failed: {r.status_code}")
        hit = _wait_for_alert("QueueAgeHigh", status="firing", since_iso=since, timeout_s=240)
    finally:
        c.close()
        eval_runner._compose(env_path, "start", "worker", timeout=30)
    return {"alert": "QueueAgeHigh", "triggered_since_utc": since, "firing": hit}


def _trigger_synthetic_journey_failing(env_path: pathlib.Path) -> dict[str, object]:
    since = _utc_now()
    eval_runner._compose(env_path, "stop", "frontend", timeout=30)
    try:
        hit = _wait_for_alert(
            "SyntheticJourneyFailing", status="firing", since_iso=since, timeout_s=150
        )
    finally:
        eval_runner._compose(env_path, "start", "frontend", timeout=30)
    return {"alert": "SyntheticJourneyFailing", "triggered_since_utc": since, "firing": hit}


def _trigger_synthetic_journey_missing(env_path: pathlib.Path) -> dict[str, object]:
    since = _utc_now()
    eval_runner._compose(env_path, "stop", "synthetic-monitor", timeout=30)
    try:
        hit = _wait_for_alert(
            "SyntheticJourneyMissing", status="firing", since_iso=since, timeout_s=300
        )
    finally:
        eval_runner._compose(env_path, "start", "synthetic-monitor", timeout=30)
    return {"alert": "SyntheticJourneyMissing", "triggered_since_utc": since, "firing": hit}


def _trigger_reconciler_metrics_absent(env_path: pathlib.Path) -> dict[str, object]:
    since = _utc_now()
    eval_runner._compose(env_path, "stop", "reconciler", timeout=30)
    try:
        hit = _wait_for_alert(
            "ReconcilerMetricsAbsent", status="firing", since_iso=since, timeout_s=420
        )
    finally:
        eval_runner._compose(env_path, "start", "reconciler", timeout=30)
    return {"alert": "ReconcilerMetricsAbsent", "triggered_since_utc": since, "firing": hit}


def _trigger_worker_metrics_absent(env_path: pathlib.Path) -> dict[str, object]:
    compose_file = REPO_ROOT / "infra" / "compose.yml"
    prom_src = REPO_ROOT / "infra" / "prometheus" / "prometheus.yml"
    modified = remove_prometheus_job(prom_src.read_text(encoding="utf-8"), "worker")
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        raise RuntimeError("docker executable not found on PATH")

    since = _utc_now()
    restored_worker_up: float | None = None
    with tempfile.TemporaryDirectory(prefix="sas-prom-absent-") as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        mod_prom = tmp_path / "prometheus.yml"
        mod_prom.write_text(modified, encoding="utf-8")
        override = tmp_path / "override.yml"
        mount_spec = f"{mod_prom.resolve().as_posix()}:/etc/prometheus/prometheus.yml:ro"
        override.write_text(
            f"services:\n  prometheus:\n    volumes:\n      - {json.dumps(mount_spec)}\n",
            encoding="utf-8",
        )
        try:
            proc = eval_runner._run_argv(
                [
                    docker_bin,
                    "compose",
                    "--env-file",
                    str(env_path),
                    "-f",
                    str(compose_file),
                    "-f",
                    str(override),
                    "up",
                    "-d",
                    "--no-deps",
                    "--force-recreate",
                    "prometheus",
                ],
                timeout=60,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Failed to recreate prometheus with override: {proc.stderr}")
            _wait_for_prom_target_state("worker", present=False, timeout_s=45)
            hit = _wait_for_alert(
                "WorkerMetricsAbsent", status="firing", since_iso=since, timeout_s=450
            )
        finally:
            restore_proc = eval_runner._compose(
                env_path, "up", "-d", "--no-deps", "--force-recreate", "prometheus", timeout=60
            )
            if restore_proc.returncode != 0:
                raise RuntimeError(
                    f"Failed to restore prometheus container: {restore_proc.stderr.strip()}"
                )
            _wait_for_prom_target_state("worker", present=True, timeout_s=60)
            restored_worker_up = _wait_for_worker_up(timeout_s=60)

    return {
        "alert": "WorkerMetricsAbsent",
        "label": "DRILL_PROMETHEUS_OVERRIDE",
        "triggered_since_utc": since,
        "firing": hit,
        "restored_worker_up": restored_worker_up,
    }


def _trigger_dependency_scan_stale_or_absent(env_path: pathlib.Path) -> dict[str, object]:
    state_file = "/data/dep_scan_state.json"
    backup_file = "/data/dep_scan_state.json.p2cfix2.bak"
    since = _utc_now()
    stopped_scanner = False
    moved_state = False
    try:
        stop_proc = eval_runner._compose(env_path, "stop", "dep-scanner", timeout=30)
        if stop_proc.returncode != 0:
            raise RuntimeError(f"Failed to stop dep-scanner: {stop_proc.stderr.strip()}")
        stopped_scanner = True
        mv_proc = eval_runner._compose(
            env_path, "exec", "-T", "obs-hub", "mv", state_file, backup_file, timeout=20
        )
        if mv_proc.returncode != 0:
            raise RuntimeError(f"Failed to move {state_file}: {mv_proc.stderr.strip()}")
        moved_state = True
        restart_proc = eval_runner._compose(env_path, "restart", "obs-hub", timeout=30)
        if restart_proc.returncode != 0:
            raise RuntimeError(f"Failed to restart obs-hub: {restart_proc.stderr.strip()}")
        _wait_for_obs_hub_dep_metric(present=False, timeout_s=30)
        hit = _wait_for_alert(
            "DependencyScanStaleOrAbsent", status="firing", since_iso=since, timeout_s=480
        )
    finally:
        restore_errors: list[str] = []
        if moved_state:
            rmv = eval_runner._compose(
                env_path, "exec", "-T", "obs-hub", "mv", backup_file, state_file, timeout=20
            )
            if rmv.returncode != 0:
                restore_errors.append(f"restore_mv_failed:{rmv.stderr.strip()}")
            rrs = eval_runner._compose(env_path, "restart", "obs-hub", timeout=30)
            if rrs.returncode != 0:
                restore_errors.append(f"restart_obs_hub_failed:{rrs.stderr.strip()}")
        if stopped_scanner:
            rst = eval_runner._compose(env_path, "start", "dep-scanner", timeout=30)
            if rst.returncode != 0:
                restore_errors.append(f"start_dep_scanner_failed:{rst.stderr.strip()}")
        if restore_errors:
            raise RuntimeError(f"DependencyScanStaleOrAbsent restore failed: {restore_errors}")
        if moved_state:
            _wait_for_obs_hub_dep_metric(present=True, timeout_s=60)

    return {
        "alert": "DependencyScanStaleOrAbsent",
        "label": "DRILL_DEP_SCAN_STATE_ABSENT",
        "triggered_since_utc": since,
        "firing": hit,
        "restored_dep_scan_metric": True,
    }


def _trigger_abnormal_api_volume(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, object]:
    since = _utc_now()
    # Hit edge HTTPS at ~8.5 r/s from one client (strictly below the 10 r/s edge limit)
    # to prove AbnormalApiVolume (> 6 r/s sustained 30s) is reachable through the edge.
    client = eval_runner._client(env["APP_ORIGIN"], env["APP_ORIGIN"])
    sent = 0
    statuses: dict[str, int] = {}
    end = time.monotonic() + 100.0
    try:
        while time.monotonic() < end:
            t0 = time.monotonic()
            resp = client.get("/api/health/live")
            key = str(resp.status_code)
            if key in statuses:
                statuses[key] += 1
            else:
                statuses[key] = 1
            sent += 1
            if time.monotonic() - (end - 100.0) >= 65.0 and sent >= 450:
                try:
                    hit = _wait_for_alert(
                        "AbnormalApiVolume", status="firing", since_iso=since, timeout_s=3
                    )
                    return {
                        "alert": "AbnormalApiVolume",
                        "via_edge": True,
                        "requests_sent": sent,
                        "statuses": statuses,
                        "triggered_since_utc": since,
                        "firing": hit,
                    }
                except TimeoutError:
                    pass
            elapsed = time.monotonic() - t0
            if elapsed < 0.115:
                time.sleep(0.115 - elapsed)
    finally:
        client.close()
    hit = _wait_for_alert("AbnormalApiVolume", status="firing", since_iso=since, timeout_s=60)
    return {
        "alert": "AbnormalApiVolume",
        "via_edge": True,
        "requests_sent": sent,
        "statuses": statuses,
        "triggered_since_utc": since,
        "firing": hit,
    }


def _trigger_sessions_no_traffic(
    env_path: pathlib.Path, env: dict[str, str], alertname: str
) -> dict[str, object]:
    since = _utc_now()
    c, _u, _e, _p = eval_runner._register_login(env_path, env, credits=20)
    c.close()  # Leave non-synthetic session active (last_seen_at=now) without revoking it.
    # Keep synthetic-monitor running deliberately to prove synthetic traffic is excluded.
    hit = _wait_for_alert(alertname, status="firing", since_iso=since, timeout_s=240)
    return {
        "alert": alertname,
        "synthetic_monitor_kept_running": True,
        "triggered_since_utc": since,
        "firing": hit,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Trigger real Prometheus/Alertmanager alerts")
    parser.add_argument("alert", choices=list(ALL_ALERTS))
    parser.add_argument("--env-file", default=str(REPO_ROOT / ".env"))
    args = parser.parse_args()

    env_path = pathlib.Path(args.env_file).resolve()
    env = eval_runner._load_env(env_path)
    name = args.alert
    if name == "AuthFailureBurst":
        res = _trigger_auth_failure_burst(env_path, env)
    elif name == "AuthzDenialBurst":
        res = _trigger_authz_denial_burst(env_path, env)
    elif name == "RateLimitSpike":
        res = _trigger_rate_limit_spike(env_path, env)
    elif name == "RateLimiterUnavailable":
        res = _trigger_rate_limiter_unavailable(env_path, env)
    elif name == "NoHealthyWorker":
        res = _trigger_no_healthy_worker(env_path)
    elif name == "CreditInvariantViolated":
        res = _trigger_credit_invariant_violated(env_path, env)
    elif name == "UnexpectedAdminActivity":
        res = _trigger_unexpected_admin_activity(env_path, env)
    elif name == "CriticalDependencyVulnerability":
        res = _trigger_critical_dep_vuln()
    elif name == "DependencyVulnerabilityWaived":
        since = "1970-01-01T00:00:00+00:00"
        hit = _wait_for_alert(name, status="firing", since_iso=since, timeout_s=120)
        res = {"alert": name, "firing": hit}
    elif name == "DependencyWaiverExpiringSoon":
        since = _utc_now()
        script = REPO_ROOT / "scripts" / "run_dep_scan_metrics.py"
        proc = eval_runner._run_argv(
            [sys.executable, str(script), "--drill-expiring-waiver"], timeout=240
        )
        if proc.returncode != 0:
            raise RuntimeError(f"run_dep_scan_metrics failed: {proc.stderr}")
        hit = _wait_for_alert(name, status="firing", since_iso=since, timeout_s=90)
        res = {"alert": name, "label": "DRILL_EXPIRING_WAIVER", "firing": hit}
    elif name == "JobFailureRatioHigh":
        res = _trigger_job_failure_ratio(env_path, env)
    elif name == "QueueAgeHigh":
        res = _trigger_queue_age_high(env_path, env)
    elif name == "SyntheticJourneyFailing":
        res = _trigger_synthetic_journey_failing(env_path)
    elif name == "SyntheticJourneyMissing":
        res = _trigger_synthetic_journey_missing(env_path)
    elif name == "ReconcilerMetricsAbsent":
        res = _trigger_reconciler_metrics_absent(env_path)
    elif name == "WorkerMetricsAbsent":
        res = _trigger_worker_metrics_absent(env_path)
    elif name == "AbnormalApiVolume":
        res = _trigger_abnormal_api_volume(env_path, env)
    elif name in ("ActiveSessionsNoJobsCreated", "ApiTrafficAbsentWhileSessionsActive"):
        res = _trigger_sessions_no_traffic(env_path, env, name)
    elif name == "DependencyScanStaleOrAbsent":
        res = _trigger_dependency_scan_stale_or_absent(env_path)
    else:
        raise ValueError(f"Unsupported alert: {name}")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
