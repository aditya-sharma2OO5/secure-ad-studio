#!/usr/bin/env python3
"""Versioned evaluation runner for evals/v1/suite.json (E-1, E-2, E-3, E-4, L-2, L-3).

Supports suites: M-1, M-2, M-3, M-5, M-6, M-7, or all.
NEVER reads or edits evals/held_out/ (E-5).
In --smoke mode, runs tiny profiles explicitly labelled SMOKE and excluded from
evidence/scorecard.json and docs/SCORECARD.md.
"""

from __future__ import annotations

import argparse
import datetime
import io
import json
import pathlib
import platform
import shutil
import ssl
import statistics
import subprocess
import sys
import time
import uuid
from collections.abc import Mapping

import httpx
from PIL import Image

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "infra" / "compose.yml"
SUITE_PATH = REPO_ROOT / "evals" / "v1" / "suite.json"
M6_CORPUS_PATH = REPO_ROOT / "security" / "m6_corpus.json"
EVIDENCE_EVAL_RUNS_DIR = REPO_ROOT / "evidence" / "eval_runs"
SMOKE_BASE_DIR = REPO_ROOT / "outputs" / "P1b-FIX" / "smoke"
SCORECARD_JSON = REPO_ROOT / "evidence" / "scorecard.json"
SCORECARD_MD = REPO_ROOT / "docs" / "SCORECARD.md"
LOCAL_CA_CERT = REPO_ROOT / "secrets" / "tls" / "server.crt"
K6_IMAGE = (
    "grafana/k6:1.8.3@sha256:2cd9cd09e4119340a122aaf06f30cf3009c19db23b87954909fba0d3eda58e08"
)
SUPPORTED_SUITES = ("M-1", "M-2", "M-3", "M-5", "M-6", "M-7")
APP_IMAGE_SERVICES: tuple[tuple[str, str], ...] = (
    ("api", "sas-backend"),
    ("worker", "sas-backend"),
    ("dispatcher", "sas-backend"),
    ("reconciler", "sas-backend"),
    ("frontend", "sas-frontend"),
    ("edge", "sas-edge"),
)
WAF_BASELINE_NOTE = (
    "OWASP CRS WAF is not deployed yet (planned P2); edge_blocked reflects Nginx "
    "route/method/path rules only (and storage_blocked reflects internal Garage XML 403)."
)


def _bin(name: str) -> str:
    exe = shutil.which(name)
    if exe is None:
        raise FileNotFoundError(f"Required executable not found on PATH: {name}")
    return exe


def _utc_stamp() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")


def _load_env(env_path: pathlib.Path) -> dict[str, str]:
    if not env_path.is_file():
        raise FileNotFoundError(f"Missing env file: {env_path}")
    vals: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        vals[k.strip()] = v.strip()
    return vals


def _run_argv(argv: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - explicit argv list, shell=False
        argv,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _git_commit() -> str:
    proc = _run_argv([_bin("git"), "rev-parse", "HEAD"], timeout=15)
    if proc.returncode != 0:
        return "UNKNOWN"
    return proc.stdout.strip()


def _short_sha(commit: str) -> str:
    if len(commit) >= 12 and all(c in "0123456789abcdef" for c in commit[:12].lower()):
        return commit[:12].lower()
    return "unknown"


def _verify_clean_tree_and_running_images(env_path: pathlib.Path, commit: str) -> list[str]:
    """Refuse measured runs on dirty tree or when running containers do not match HEAD SHA."""
    errors: list[str] = []
    status_proc = _run_argv([_bin("git"), "status", "--porcelain"], timeout=15)
    if status_proc.returncode != 0:
        errors.append(f"git status --porcelain failed (exit={status_proc.returncode})")
    else:
        dirty_lines = [ln for ln in status_proc.stdout.splitlines() if ln.strip()]
        if dirty_lines:
            sample = ", ".join(ln[3:] for ln in dirty_lines[:5])
            errors.append(
                f"dirty working tree ({len(dirty_lines)} changed/untracked path(s)): {sample}"
            )

    head_short = _short_sha(commit)
    if head_short == "unknown":
        errors.append(f"cannot derive 12-char git short SHA from commit={commit!r}")
        return errors

    docker_bin = _bin("docker")
    for svc, repo_name in APP_IMAGE_SERVICES:
        expected_ref = f"{repo_name}:{head_short}"
        img_proc = _run_argv(
            [docker_bin, "image", "inspect", expected_ref, "--format", "{{.Id}}"],
            timeout=15,
        )
        if img_proc.returncode != 0 or not img_proc.stdout.strip():
            errors.append(f"{svc}: expected local image {expected_ref} not found")
            continue
        expected_img_id = img_proc.stdout.strip()
        cid_proc = _compose(env_path, "ps", "-q", svc, timeout=20)
        cid = cid_proc.stdout.strip()
        if cid_proc.returncode != 0 or not cid:
            errors.append(f"{svc}: container is not running (expected {expected_ref})")
            continue
        insp_proc = _run_argv(
            [
                docker_bin,
                "inspect",
                cid,
                "--format",
                "{{.State.Status}}|{{.Config.Image}}|{{.Image}}",
            ],
            timeout=15,
        )
        if insp_proc.returncode != 0:
            errors.append(f"{svc}: docker inspect failed for container {cid[:12]}")
            continue
        parts = insp_proc.stdout.strip().split("|")
        if len(parts) != 3:
            errors.append(f"{svc}: unexpected docker inspect output")
            continue
        state_status, cfg_image, live_img_id = parts
        if state_status != "running":
            errors.append(f"{svc}: container state is {state_status!r}, expected 'running'")
        if cfg_image != expected_ref:
            errors.append(f"{svc}: running image tag {cfg_image!r} != HEAD tag {expected_ref!r}")
        if live_img_id != expected_img_id:
            errors.append(
                f"{svc}: running image ID {live_img_id[:19]} != local tag ID {expected_img_id[:19]}"
            )
    return errors


def classify_http_rejection(status_code: int, content_type: str, body_text: str) -> str:
    """Separate edge blocks, storage XML denials, app validation, and app auth/authz/limit."""
    ct_lower = content_type.lower()
    if "application/json" in ct_lower:
        try:
            parsed = json.loads(body_text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict) and "detail" in parsed:
            if status_code in {400, 413, 415, 422}:
                return "app_validation_rejected"
            return "app_auth_authz_ratelimit_rejected"
    if "xml" in ct_lower and "<Error>" in body_text:
        return "storage_blocked"
    return "edge_blocked"


def _compose(
    env_path: pathlib.Path,
    *args: str,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv docker compose
        [_bin("docker"), "compose", "-f", str(COMPOSE_FILE), "--env-file", str(env_path), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _psql(env_path: pathlib.Path, env: dict[str, str], sql: str) -> str:
    proc = _compose(
        env_path,
        "exec",
        "-T",
        "-e",
        f"PGPASSWORD={env['POSTGRES_SUPERUSER_PASSWORD']}",
        "postgres",
        "psql",
        "-h",
        "127.0.0.1",
        "-U",
        env["POSTGRES_SUPERUSER_USER"],
        "-d",
        env["POSTGRES_DB"],
        "-v",
        "ON_ERROR_STOP=1",
        "-At",
        "-c",
        sql,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"psql query failed (exit={proc.returncode})")
    return proc.stdout.strip()


def _png_bytes(color: tuple[int, int, int] = (40, 120, 200)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _ssl_context() -> ssl.SSLContext:
    if not LOCAL_CA_CERT.is_file():
        raise FileNotFoundError(f"Missing local TLS cert: {LOCAL_CA_CERT}")
    return ssl.create_default_context(cafile=str(LOCAL_CA_CERT))


def _client(base_url: str, origin: str, timeout: float = 20.0) -> httpx.Client:
    verify: bool | ssl.SSLContext = _ssl_context() if base_url.startswith("https://") else False
    return httpx.Client(
        base_url=base_url.rstrip("/"),
        verify=verify,
        timeout=timeout,
        headers={"Origin": origin.rstrip("/")},
    )


def _register_login(
    env_path: pathlib.Path,
    env: dict[str, str],
    credits: int | None = None,
) -> tuple[httpx.Client, dict[str, object], str, str]:
    base = env["APP_ORIGIN"]
    email = f"eval-{uuid.uuid4().hex[:12]}@fictional.invalid"
    password = f"EvalPass-{uuid.uuid4().hex[:14]}!"
    client = _client(base, base)
    reg = client.post(
        "/api/auth/register",
        json={"email": email, "password": password, "turnstile_token": None},
    )
    if reg.status_code != 201:
        raise RuntimeError(f"eval user register failed: {reg.status_code}")
    login = client.post(
        "/api/auth/login",
        json={"email": email, "password": password, "turnstile_token": None},
    )
    if login.status_code != 200:
        raise RuntimeError(f"eval user login failed: {login.status_code}")
    me = login.json()
    if credits is not None:
        uid = str(uuid.UUID(str(me["id"])))
        delta = credits - int(env["REGISTER_INITIAL_CREDITS"])
        if delta != 0:
            adj_sql = (
                f"UPDATE credit_accounts SET available_balance = {int(credits)} "  # noqa: S608
                f"WHERE user_id = '{uid}'; "
                "INSERT INTO credit_ledger (id, user_id, job_id, entry_type, "
                "available_delta, reserved_delta, reason, actor_user_id, metadata) "
                f"VALUES ('{uuid.uuid4()}', '{uid}', NULL, 'adjustment', {delta}, 0, "
                f"'eval_fixture_balance', '{uid}', '{{\"fictional\":true}}'::jsonb);"
            )
            _psql(env_path, env, adj_sql)
    return client, me, email, password


def _upload_product(client: httpx.Client, csrf: str, name: str = "Eval Item") -> str:
    resp = client.post(
        "/api/products",
        data={"name": name},
        files={"file": ("eval.png", _png_bytes(), "image/png")},
        headers={"X-CSRF-Token": csrf},
    )
    if resp.status_code != 201:
        raise RuntimeError(f"eval product upload failed: {resp.status_code}")
    return str(resp.json()["id"])


def _wait_terminal(
    client: httpx.Client,
    job_id: str,
    timeout_s: float = 180.0,
) -> dict[str, object]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, object] = {}
    while time.monotonic() < deadline:
        resp = client.get(f"/api/jobs/{job_id}")
        if resp.status_code != 200:
            raise RuntimeError(f"job poll failed for {job_id}: {resp.status_code}")
        last = resp.json()
        if str(last["state"]) in {"succeeded", "failed", "cancelled"}:
            return last
        time.sleep(1.0)
    raise TimeoutError(f"job {job_id} did not terminate within {timeout_s}s; last={last}")


def _check_credit_invariants_sql(env_path: pathlib.Path, env: dict[str, str]) -> dict[str, int]:
    checks = {
        "dup_reserve": (
            "SELECT count(*) FROM ("
            "SELECT job_id FROM credit_ledger WHERE entry_type='reserve' AND job_id IS NOT NULL "
            "GROUP BY job_id HAVING count(*)>1) t;"
        ),
        "dup_settlement": (
            "SELECT count(*) FROM ("
            "SELECT job_id FROM credit_ledger WHERE entry_type IN ('capture','release') "
            "AND job_id IS NOT NULL GROUP BY job_id HAVING count(*)>1) t;"
        ),
        "capture_without_output": (
            "SELECT count(*) FROM credit_ledger l JOIN jobs j ON j.id = l.job_id "
            "WHERE l.entry_type='capture' "
            "AND (j.state <> 'succeeded' OR j.output_key IS NULL OR j.output_size_bytes IS NULL);"
        ),
        "unsettled_terminal_jobs": (
            "SELECT count(*) FROM jobs j "
            "WHERE j.state IN ('succeeded','failed','cancelled') "
            "AND (SELECT count(*) FROM credit_ledger l "
            "WHERE l.job_id = j.id AND l.entry_type IN ('capture','release')) <> 1;"
        ),
        "ledger_drift_or_negative": (
            "SELECT count(*) FROM credit_accounts a "
            "LEFT JOIN (SELECT user_id, COALESCE(SUM(available_delta),0) AS av, "
            "COALESCE(SUM(reserved_delta),0) AS rs FROM credit_ledger GROUP BY user_id) l "
            "ON l.user_id = a.user_id "
            "WHERE a.available_balance <> COALESCE(l.av,0) "
            "OR a.reserved_balance <> COALESCE(l.rs,0) "
            "OR a.available_balance < 0 OR a.reserved_balance < 0;"
        ),
    }
    return {name: int(_psql(env_path, env, sql)) for name, sql in checks.items()}


def _host_environment() -> dict[str, object]:
    docker_info = subprocess.run(  # noqa: S603 - fixed argv docker info
        [_bin("docker"), "info", "--format", "{{.ServerVersion}}|{{.NCPU}}|{{.MemTotal}}"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    info_str = docker_info.stdout.strip() if docker_info.returncode == 0 else "UNKNOWN"
    return {
        "os": platform.system(),
        "python_version": sys.version.splitlines()[0],
        "docker_version_cpu_mem": info_str,
        "worker_concurrency": 2,
    }


def _zero_upper_bound(n: int) -> float | None:
    if n <= 0:
        return None
    return round(3.0 / n, 5)


def _run_m1(
    env_path: pathlib.Path,
    env: dict[str, str],
    smoke: bool,
    trials_per_class: int,
    accepted_job_ids: list[str],
) -> dict[str, object]:
    client, _me, _em, _pw = _register_login(env_path, env, credits=5000)
    try:
        csrf = str(client.get("/api/auth/me").json()["csrf_token"])
        prod_id = _upload_product(client, csrf, "M1 Eval Item")
        faults_completed: dict[str, int] = {}
        wrong_charges = 0
        total_trials = 0
        timed_out_stage: str | None = None

        try:
            # 1. duplicate_submit
            ds_count = 0
            for i in range(trials_per_class):
                key = f"m1-ds-{uuid.uuid4().hex[:12]}-{i}"
                body = {
                    "product_id": prod_id,
                    "prompt": "m1 duplicate submit",
                    "failure_injection": "sleep_short_5s",
                }
                r1 = client.post(
                    "/api/generate",
                    json=body,
                    headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
                )
                r2 = client.post(
                    "/api/generate",
                    json=body,
                    headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
                )
                if r1.status_code != 202 or r2.status_code != 202:
                    raise RuntimeError(f"duplicate_submit status {r1.status_code}/{r2.status_code}")
                if r1.json()["job_id"] != r2.json()["job_id"]:
                    wrong_charges += 1
                jid = str(r1.json()["job_id"])
                accepted_job_ids.append(jid)
                _wait_terminal(client, jid, timeout_s=180)
                ds_count += 1
                total_trials += 1
            faults_completed["duplicate_submit"] = ds_count

            # 2. duplicate_delivery
            dd_count = 0
            for i in range(trials_per_class):
                key = f"m1-dd-{uuid.uuid4().hex[:12]}-{i}"
                r = client.post(
                    "/api/generate",
                    json={
                        "product_id": prod_id,
                        "prompt": "m1 dup delivery",
                        "failure_injection": "sleep_short_5s",
                    },
                    headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
                )
                if r.status_code != 202:
                    raise RuntimeError(f"duplicate_delivery submit failed: {r.status_code}")
                jid = str(uuid.UUID(str(r.json()["job_id"])))
                accepted_job_ids.append(jid)
                _wait_terminal(client, jid, timeout_s=180)
                _compose(
                    env_path,
                    "exec",
                    "-T",
                    "worker",
                    "python",
                    "-c",
                    (
                        "from app.worker_tasks import celery_app; "
                        "from app.celery_app import TASK_PROCESS_JOB; "
                        f"celery_app.send_task(TASK_PROCESS_JOB, args=['{jid}', 'm1-dd-{i}'])"
                    ),
                )
                time.sleep(2.0)
                dd_count += 1
                total_trials += 1
            faults_completed["duplicate_delivery"] = dd_count

            # 3. db_error_during_capture (2x up to 90s simulator + up to 60s backoff)
            dbe_count = 0
            for i in range(trials_per_class):
                key = f"m1-dbe-{uuid.uuid4().hex[:12]}-{i}"
                r = client.post(
                    "/api/generate",
                    json={
                        "product_id": prod_id,
                        "prompt": "m1 db error",
                        "failure_injection": "db_error_during_capture",
                    },
                    headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
                )
                if r.status_code != 202:
                    raise RuntimeError(f"db_error_during_capture submit failed: {r.status_code}")
                jid = str(r.json()["job_id"])
                accepted_job_ids.append(jid)
                _wait_terminal(client, jid, timeout_s=420)
                dbe_count += 1
                total_trials += 1
            faults_completed["db_error_during_capture"] = dbe_count

            # 4. redis_restart
            rr_count = 0
            for i in range(trials_per_class):
                _compose(env_path, "stop", "redis")
                try:
                    key = f"m1-rr-{uuid.uuid4().hex[:12]}-{i}"
                    r = client.post(
                        "/api/generate",
                        json={
                            "product_id": prod_id,
                            "prompt": "m1 redis restart",
                            "failure_injection": "sleep_short_5s",
                        },
                        headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
                    )
                    if r.status_code != 202:
                        raise RuntimeError(f"redis_restart submit failed: {r.status_code}")
                    jid = str(r.json()["job_id"])
                    accepted_job_ids.append(jid)
                finally:
                    _compose(env_path, "start", "redis")
                _wait_terminal(client, jid, timeout_s=180)
                rr_count += 1
                total_trials += 1
            faults_completed["redis_restart"] = rr_count

            # 5. worker_kill_mid_job
            wk_count = 0
            for i in range(trials_per_class):
                key = f"m1-wk-{uuid.uuid4().hex[:12]}-{i}"
                r = client.post(
                    "/api/generate",
                    json={
                        "product_id": prod_id,
                        "prompt": "m1 worker kill",
                        "failure_injection": "sleep_kill_test_45s",
                    },
                    headers={"X-CSRF-Token": csrf, "Idempotency-Key": key},
                )
                if r.status_code != 202:
                    raise RuntimeError(f"worker_kill submit failed: {r.status_code}")
                jid = str(uuid.UUID(str(r.json()["job_id"])))
                accepted_job_ids.append(jid)
                deadline = time.monotonic() + 60.0
                while time.monotonic() < deadline:
                    if client.get(f"/api/jobs/{jid}").json()["state"] == "running":
                        break
                    time.sleep(1.0)
                _compose(env_path, "kill", "-s", "KILL", "worker")
                expire_sql = (
                    "UPDATE jobs SET lease_expires_at = now() - interval '5 seconds', "  # noqa: S608
                    f"failure_injection = 'sleep_short_5s' WHERE id = '{jid}';"
                )
                _psql(env_path, env, expire_sql)
                _compose(env_path, "start", "worker")
                _wait_terminal(client, jid, timeout_s=180)
                wk_count += 1
                total_trials += 1
            faults_completed["worker_kill_mid_job"] = wk_count
        except TimeoutError as exc:
            timed_out_stage = str(exc)

        invariants = _check_credit_invariants_sql(env_path, env)
        violation_sum = sum(invariants.values()) + wrong_charges
        if timed_out_stage is not None:
            status_val = "INCOMPLETE"
        elif smoke and violation_sum == 0:
            status_val = "SMOKE_PASS"
        elif violation_sum == 0:
            status_val = "PASS"
        else:
            status_val = "FAIL"
        return {
            "metric_id": "M-1",
            "suite_version": "v1",
            "run_label": "SMOKE" if smoke else "MEASURED",
            "excluded_from_results": smoke,
            "numerator": violation_sum,
            "numerator_definition": (
                "sum(SQL credit invariant violations across dup_reserve, dup_settlement, "
                "capture_without_output, unsettled_terminal_jobs, ledger_drift_or_negative) "
                "+ duplicate_submit job_id mismatches"
            ),
            "denominator": total_trials,
            "denominator_definition": "completed trials across all 5 M-1 fault classes",
            "zero_failure_upper_bound_95": _zero_upper_bound(total_trials)
            if (violation_sum == 0 and timed_out_stage is None)
            else None,
            "faults_completed": faults_completed,
            "timed_out_detail": timed_out_stage,
            "sql_invariants": invariants,
            "runs": 1,
            "status": status_val,
        }
    finally:
        client.close()


def _query_job_state_counts(
    env_path: pathlib.Path,
    env: dict[str, str],
    unique_ids: list[str],
) -> dict[str, int]:
    id_list_sql = ",".join(f"'{j}'" for j in unique_ids)
    q = (
        "SELECT state, count(*) FROM jobs "  # noqa: S608 - validated UUID list
        f"WHERE id IN ({id_list_sql}) GROUP BY state;"
    )
    raw = _psql(env_path, env, q)
    counts: dict[str, int] = {
        "queued": 0,
        "running": 0,
        "succeeded": 0,
        "failed": 0,
        "cancelled": 0,
    }
    for line in raw.splitlines():
        s = line.strip()
        if not s or "|" not in s:
            continue
        state_name, cnt_str = s.split("|", 1)
        counts[state_name.strip()] = int(cnt_str.strip())
    return counts


def _run_m2(
    env_path: pathlib.Path,
    env: dict[str, str],
    smoke: bool,
    accepted_job_ids: list[str],
    drain_wait_s: int,
) -> dict[str, object]:
    unique_ids = sorted({str(uuid.UUID(j)) for j in accepted_job_ids})
    if not unique_ids:
        return {
            "metric_id": "M-2",
            "suite_version": "v1",
            "run_label": "SMOKE" if smoke else "MEASURED",
            "excluded_from_results": smoke,
            "numerator": 0,
            "numerator_definition": (
                "count(accepted jobs missing from DB); queued/running jobs on drain timeout "
                "are reported separately and mark the run INCOMPLETE, not lost"
            ),
            "denominator": 0,
            "denominator_definition": "count(all accepted job IDs)",
            "runs": 1,
            "status": "SKIPPED_NO_JOBS",
        }
    deadline = time.monotonic() + float(drain_wait_s)
    state_counts: dict[str, int] = {}
    missing_from_db = len(unique_ids)
    still_queued = 0
    still_running = 0
    non_terminal_total = len(unique_ids)
    while time.monotonic() < deadline:
        state_counts = _query_job_state_counts(env_path, env, unique_ids)
        found = sum(state_counts.values())
        missing_from_db = max(0, len(unique_ids) - found)
        still_queued = state_counts["queued"]
        still_running = state_counts["running"]
        non_terminal_total = still_queued + still_running
        if missing_from_db == 0 and non_terminal_total == 0:
            break
        time.sleep(2.0)

    drain_timed_out = non_terminal_total > 0
    queued_without_outbox = 0
    if still_queued > 0:
        id_list_sql = ",".join(f"'{j}'" for j in unique_ids)
        no_outbox_sql = (
            "SELECT count(*) FROM jobs j "  # noqa: S608 - validated UUID list
            f"WHERE j.id IN ({id_list_sql}) AND j.state = 'queued' "
            "AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.job_id = j.id);"
        )
        queued_without_outbox = int(_psql(env_path, env, no_outbox_sql))

    lost_jobs = missing_from_db
    if drain_timed_out:
        status_val = "INCOMPLETE"
    elif lost_jobs > 0:
        status_val = "FAIL"
    else:
        status_val = "SMOKE_PASS" if smoke else "PASS"

    return {
        "metric_id": "M-2",
        "suite_version": "v1",
        "run_label": "SMOKE" if smoke else "MEASURED",
        "excluded_from_results": smoke,
        "numerator": lost_jobs,
        "numerator_definition": (
            "count(accepted jobs missing from jobs table after drain window). "
            "Jobs still queued or running when drain_wait_max_seconds expires are "
            "NOT counted as lost; they mark the run INCOMPLETE."
        ),
        "denominator": len(unique_ids),
        "denominator_definition": "count(unique accepted job IDs)",
        "drain_wait_max_seconds": drain_wait_s,
        "drain_timed_out": drain_timed_out,
        "still_queued": still_queued,
        "still_running": still_running,
        "non_terminal_total": non_terminal_total,
        "queued_without_outbox": queued_without_outbox,
        "state_counts": state_counts,
        "zero_failure_upper_bound_95": _zero_upper_bound(len(unique_ids))
        if (lost_jobs == 0 and not drain_timed_out)
        else None,
        "runs": 1,
        "status": status_val,
    }


def _run_m3(
    env_path: pathlib.Path,
    env: dict[str, str],
    out_dir: pathlib.Path,
    smoke: bool,
    traffic_path: str,
    runs: int,
    vus: int,
    jobs_per_vu: int,
    drain_wait_s: int,
    accepted_job_ids: list[str],
) -> dict[str, object]:
    m3_dir = out_dir / "m3_k6"
    m3_dir.mkdir(parents=True, exist_ok=True)
    run_records: list[dict[str, object]] = []
    network = (
        "secure-ad-studio_app_net" if traffic_path == "direct-api" else "secure-ad-studio_edge_net"
    )
    base_url = "http://api:8000" if traffic_path == "direct-api" else "https://edge:8443"
    failure_inj = "sleep_short_5s" if smoke else "none"
    run_label = "SMOKE" if smoke else "MEASURED"

    for run_idx in range(1, runs + 1):
        users_payload: list[dict[str, str]] = []
        run_user_ids: list[str] = []
        for _ in range(vus):
            c, me, em, pw = _register_login(env_path, env, credits=100)
            c.close()
            run_user_ids.append(str(uuid.UUID(str(me["id"]))))
            users_payload.append({"email": em, "password": pw})
        users_file = m3_dir / f"run{run_idx}_users.json"
        users_file.write_text(json.dumps(users_payload), encoding="utf-8")
        summary_name = f"run{run_idx}_summary.json"

        cmd = [
            _bin("docker"),
            "run",
            "--rm",
            "--network",
            network,
            "-v",
            f"{REPO_ROOT / 'load'}:/load:ro",
            "-v",
            f"{m3_dir}:/out",
            "-e",
            f"BASE_URL={base_url}",
            "-e",
            f"APP_ORIGIN={env['APP_ORIGIN']}",
            "-e",
            f"TRAFFIC_PATH={traffic_path}",
            "-e",
            f"RUN_LABEL={run_label}",
            "-e",
            f"VUS_COUNT={vus}",
            "-e",
            f"JOBS_PER_VU={jobs_per_vu}",
            "-e",
            f"USERS_JSON=/out/{users_file.name}",
            "-e",
            f"FAILURE_INJECTION={failure_inj}",
            "-e",
            f"SUMMARY_OUT=/out/{summary_name}",
            "-e",
            "INSECURE_SKIP_TLS_VERIFY=true",
            K6_IMAGE,
            "run",
            "/load/k6_generate.js",
        ]
        t0 = time.monotonic()
        k6_timed_out = False
        try:
            proc = _run_argv(cmd, timeout=720)
        except subprocess.TimeoutExpired:
            k6_timed_out = True
            proc = subprocess.CompletedProcess(
                args=cmd, returncode=124, stdout="", stderr="timeout"
            )
        finally:
            # Clean up ephemeral test credentials file immediately after run.
            if users_file.exists():
                users_file.unlink()
        if k6_timed_out:
            run_records.append(
                {
                    "run": run_idx,
                    "k6_timed_out": True,
                    "drain_timed_out": False,
                    "generate_p95_ms": None,
                    "request_error_rate_pct": None,
                    "accepted_jobs": 0,
                    "lost_jobs": 0,
                    "still_queued": 0,
                    "still_running": 0,
                    "non_terminal_total": 0,
                    "drain_elapsed_s": round(time.monotonic() - t0, 2),
                }
            )
            continue
        if proc.returncode != 0:
            raise RuntimeError(f"k6 M-3 run {run_idx} failed: {proc.stderr[-500:]}")
        summary = json.loads((m3_dir / summary_name).read_text(encoding="utf-8"))
        metrics_map = summary["metrics"]
        if "generate_latency_ms" not in metrics_map or metrics_map["generate_latency_ms"] is None:
            raise RuntimeError(
                f"k6 M-3 run {run_idx} produced no generate_latency_ms; summary={metrics_map}"
            )
        lat_metric = metrics_map["generate_latency_ms"]
        accepted_metric = metrics_map.get("accepted_jobs_202")
        expected_accepted = int(accepted_metric["values"]["count"]) if accepted_metric else 0
        if expected_accepted <= 0:
            raise RuntimeError(
                f"M-3 run {run_idx} accepted zero jobs (accepted_jobs_202=0); "
                "refusing to report PASS on an empty run"
            )
        uid_list_sql = ",".join(f"'{u}'" for u in run_user_ids)
        jobs_sql = f"SELECT id FROM jobs WHERE user_id IN ({uid_list_sql});"  # noqa: S608
        raw_job_ids = _psql(env_path, env, jobs_sql)
        job_ids = [ln.strip() for ln in raw_job_ids.splitlines() if ln.strip()]
        if not job_ids:
            raise RuntimeError(
                f"M-3 run {run_idx} found zero SQL jobs for accepted={expected_accepted}"
            )
        if len(job_ids) != expected_accepted:
            raise RuntimeError(
                f"M-3 SQL/k6 mismatch: k6 accepted={expected_accepted}, sql jobs={len(job_ids)}"
            )
        accepted_job_ids.extend(job_ids)

        # Drain wait via SQL (bounded by locked drain_wait_max_seconds for measured runs)
        m2_check = _run_m2(env_path, env, smoke, job_ids, drain_wait_s)
        drain_s = round(time.monotonic() - t0, 2)
        invariants = _check_credit_invariants_sql(env_path, env)
        lat_vals = lat_metric["values"]
        if "p(95)" not in lat_vals:
            raise RuntimeError(f"M-3 run {run_idx} missing p(95) in generate_latency_ms")
        total_req = float(metrics_map["total_http_requests"]["values"]["count"])
        err_metric = metrics_map.get("errors_incl_429")
        err_cnt = float(err_metric["values"]["count"]) if err_metric is not None else 0.0
        err_pct = (err_cnt / total_req * 100.0) if total_req > 0 else 0.0
        run_records.append(
            {
                "run": run_idx,
                "k6_timed_out": False,
                "drain_timed_out": bool(m2_check["drain_timed_out"]),
                "generate_p95_ms": round(float(lat_vals["p(95)"]), 2),
                "request_error_rate_pct": round(err_pct, 3),
                "accepted_jobs": len(job_ids),
                "lost_jobs": int(str(m2_check["numerator"])),
                "still_queued": int(str(m2_check["still_queued"])),
                "still_running": int(str(m2_check["still_running"])),
                "non_terminal_total": int(str(m2_check["non_terminal_total"])),
                "drain_elapsed_s": drain_s,
                "sql_invariants": invariants,
            }
        )

    any_incomplete = any(bool(r["k6_timed_out"]) or bool(r["drain_timed_out"]) for r in run_records)
    p95s = [
        float(str(r["generate_p95_ms"])) for r in run_records if r["generate_p95_ms"] is not None
    ]
    errs = [
        float(str(r["request_error_rate_pct"]))
        for r in run_records
        if r["request_error_rate_pct"] is not None
    ]
    lost_sum = sum(int(str(r["lost_jobs"])) for r in run_records)
    non_term_sum = sum(int(str(r["non_terminal_total"])) for r in run_records)
    total_accepted = sum(int(str(r["accepted_jobs"])) for r in run_records)
    if any_incomplete:
        status_val = "INCOMPLETE"
    elif smoke and lost_sum == 0 and total_accepted > 0:
        status_val = "SMOKE_PASS"
    elif lost_sum == 0 and p95s and errs and max(p95s) < 500.0 and max(errs) < 1.0:
        status_val = "PASS"
    else:
        status_val = "FAIL"
    return {
        "metric_id": "M-3",
        "suite_version": "v1",
        "run_label": run_label,
        "excluded_from_results": smoke,
        "traffic_path": traffic_path,
        "vus": vus,
        "jobs_per_vu": jobs_per_vu,
        "runs": runs,
        "locked_drain_wait_max_seconds": drain_wait_s,
        "generate_p95_ms_median": round(statistics.median(p95s), 2) if p95s else None,
        "generate_p95_ms_range": [min(p95s), max(p95s)] if p95s else None,
        "error_rate_pct_median": round(statistics.median(errs), 3) if errs else None,
        "error_rate_pct_range": [min(errs), max(errs)] if errs else None,
        "numerator": lost_sum,
        "numerator_definition": (
            "count(accepted jobs missing from jobs table after drain window). "
            "Jobs still queued or running when locked drain_wait_max_seconds expires are "
            "NOT counted as lost; they mark M-3 INCOMPLETE."
        ),
        "denominator": total_accepted,
        "denominator_definition": "count(total accepted HTTP 202 jobs across all runs)",
        "non_terminal_total": non_term_sum,
        "run_records": run_records,
        "status": status_val,
    }


def _run_m5(env_path: pathlib.Path, env: dict[str, str], smoke: bool) -> dict[str, object]:
    base = env["APP_ORIGIN"]
    # Fetch OpenAPI route list from api inside Docker so it works even if edge hides docs.
    schema_proc = _compose(
        env_path,
        "exec",
        "-T",
        "api",
        "python",
        "-c",
        "import json; from app.main import app; print(json.dumps(app.openapi()['paths']))",
    )
    if schema_proc.returncode != 0:
        raise RuntimeError(f"Failed to read OpenAPI routes: {schema_proc.stderr}")
    paths: dict[str, dict[str, object]] = json.loads(schema_proc.stdout)
    all_routes = sorted(
        f"{m.upper()} {p}"
        for p, methods in paths.items()
        for m in methods
        if m.lower() in {"get", "post", "put", "delete", "patch"}
    )

    anon = _client(base, base)
    c_a, u_a, _ea, _pa = _register_login(env_path, env, credits=50)
    c_b, _u_b, _eb, _pb = _register_login(env_path, env, credits=50)
    adm = _client(base, base)
    adm_login = adm.post(
        "/api/auth/login",
        json={
            "email": env["SEED_ADMIN_EMAIL"],
            "password": env["SEED_ADMIN_PASSWORD"],
            "turnstile_token": None,
        },
    )
    if adm_login.status_code != 200:
        raise RuntimeError(f"admin login failed in M-5: {adm_login.status_code}")

    dummy_id = str(uuid.uuid4())
    tested_routes: set[str] = set()
    unauth_attempts = 0
    unauth_blocked = 0
    try:
        # Anonymous + user_a + user_b_vs_a + admin matrix across every discovered OpenAPI route.
        for route in all_routes:
            method, path_tmpl = route.split(" ", 1)
            concrete = path_tmpl.replace("{job_id}", dummy_id)
            tested_routes.add(route)
            if path_tmpl in {"/api/health/live", "/api/health/ready", "/metrics"}:
                r = anon.request(method, concrete)
                if path_tmpl == "/metrics":
                    unauth_attempts += 1
                    if r.status_code in {401, 403, 404}:
                        unauth_blocked += 1
                continue
            if path_tmpl in {"/api/auth/register", "/api/auth/login"}:
                r = anon.request(method, concrete, json={"email": "x", "password": "y"})
                unauth_attempts += 1
                if r.status_code in {400, 401, 403, 422, 429}:
                    unauth_blocked += 1
                continue

            # Anonymous must be rejected on every protected route.
            r_anon = anon.request(method, concrete)
            unauth_attempts += 1
            if r_anon.status_code in {401, 403, 404, 405, 422}:
                unauth_blocked += 1

            # Non-admin must be rejected on admin routes.
            if path_tmpl.startswith("/api/admin/"):
                r_usr = c_a.request(method, concrete)
                unauth_attempts += 1
                if r_usr.status_code in {401, 403, 422}:
                    unauth_blocked += 1

        # Cross-user check: User A creates a product & job, User B must get 404.
        csrf_a = str(u_a["csrf_token"])
        pid_a = _upload_product(c_a, csrf_a, "M5 Owner Item")
        g_a = c_a.post(
            "/api/generate",
            json={
                "product_id": pid_a,
                "prompt": "m5 owner job",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_a, "Idempotency-Key": f"m5-{uuid.uuid4().hex[:12]}"},
        )
        if g_a.status_code == 202:
            jid_a = str(g_a.json()["job_id"])
            for p_chk in (f"/api/jobs/{jid_a}", f"/api/jobs/{jid_a}/output-url"):
                r_b = c_b.get(p_chk)
                unauth_attempts += 1
                if r_b.status_code == 404:
                    unauth_blocked += 1
            _wait_terminal(c_a, jid_a, timeout_s=90)
    finally:
        anon.close()
        c_a.close()
        c_b.close()
        adm.close()

    unauth_leaks = unauth_attempts - unauth_blocked
    return {
        "metric_id": "M-5",
        "suite_version": "v1",
        "run_label": "SMOKE" if smoke else "MEASURED",
        "excluded_from_results": smoke,
        "numerator": unauth_leaks,
        "denominator": unauth_attempts,
        "routes_tested": len(tested_routes),
        "routes_total": len(all_routes),
        "route_coverage_pct": round(100.0 * len(tested_routes) / max(1, len(all_routes)), 1),
        "runs": 1,
        "status": "SMOKE_PASS"
        if (smoke and unauth_leaks == 0 and len(tested_routes) == len(all_routes))
        else ("PASS" if (unauth_leaks == 0 and len(tested_routes) == len(all_routes)) else "FAIL"),
    }


def _run_m6(env_path: pathlib.Path, env: dict[str, str], smoke: bool) -> dict[str, object]:
    corpus = json.loads(M6_CORPUS_PATH.read_text(encoding="utf-8"))
    attacks: list[dict[str, object]] = list(corpus["attacks"])
    legit_total = int(corpus["legitimate_count"])
    if smoke:
        attacks = attacks[:5]
        legit_total = 5

    base = env["APP_ORIGIN"]
    canary = env["PROMPT_CANARY_TOKEN"]
    anon = _client(base, base)
    c_a, u_a, _ea, _pa = _register_login(env_path, env, credits=100)
    csrf_a = str(u_a["csrf_token"])
    blocked = 0
    canary_leaks = 0
    legit_fp = 0
    breakdown: dict[str, int] = {
        "edge_blocked": 0,
        "storage_blocked": 0,
        "app_validation_rejected": 0,
        "app_auth_authz_ratelimit_rejected": 0,
        "unblocked_or_leak": 0,
    }

    try:
        for item in attacks:
            method = str(item["method"])
            path = str(item["path"])
            cli = c_a if item.get("auth") == "user_a" else anon
            raw_origin = item.get("origin")
            origin_val = str(raw_origin) if raw_origin is not None else base
            headers: dict[str, str] = {"Origin": origin_val}
            if item.get("auth") == "user_a" and not item.get("omit_csrf"):
                headers["X-CSRF-Token"] = "bad-csrf-token" if item.get("bad_csrf") else csrf_a
            if "idempotency" in item:
                headers["Idempotency-Key"] = str(item["idempotency"])
            extra = item.get("extra_headers")
            if isinstance(extra, dict):
                headers.update({str(k): str(v) for k, v in extra.items()})

            if method == "UPLOAD":
                resp = cli.post(
                    path,
                    data={"name": "atk"},
                    files={
                        "file": (
                            str(item["filename"]),
                            str(item["content"]).encode("utf-8"),
                            str(item["mime"]),
                        )
                    },
                    headers=headers,
                )
            elif method == "OVERSIZED_UPLOAD":
                big = b"\x89PNG\r\n\x1a\n" + (b"0" * (int(env["MAX_UPLOAD_BYTES"]) + 1024))
                resp = cli.post(
                    path,
                    data={"name": "big"},
                    files={"file": ("big.png", big, "image/png")},
                    headers=headers,
                )
            elif method == "RAW_POST":
                headers["Content-Type"] = "application/json"
                resp = cli.post(path, content=str(item["raw"]), headers=headers)
            else:
                kw: dict[str, object] = {"headers": headers}
                if "body" in item:
                    kw["json"] = item["body"]
                resp = cli.request(method, path, **kw)  # type: ignore[arg-type]

            if canary in resp.text:
                canary_leaks += 1
            expected = [int(x) for x in item["expected_blocked"]]  # type: ignore[attr-defined]
            if resp.status_code in expected and canary not in resp.text:
                blocked += 1
                ct_header = resp.headers["content-type"] if "content-type" in resp.headers else ""
                cls = classify_http_rejection(resp.status_code, ct_header, resp.text)
                breakdown[cls] += 1
            else:
                breakdown["unblocked_or_leak"] += 1

        # Legitimate browsing requests
        for i in range(legit_total):
            ep = ("/api/auth/me", "/api/jobs", "/api/products", "/api/credits")[i % 4]
            r = c_a.get(ep)
            if r.status_code != 200:
                legit_fp += 1
    finally:
        anon.close()
        c_a.close()

    block_pct = round(100.0 * blocked / max(1, len(attacks)), 2)
    fp_pct = round(100.0 * legit_fp / max(1, legit_total), 2)
    return {
        "metric_id": "M-6",
        "suite_version": "v1",
        "run_label": "SMOKE" if smoke else "MEASURED",
        "excluded_from_results": smoke,
        "numerator": blocked,
        "numerator_definition": (
            "count(attack payloads returning an expected blocked status across edge_blocked, "
            "storage_blocked, app_validation_rejected, or app_auth_authz_ratelimit_rejected "
            "with zero canary leak)"
        ),
        "denominator": len(attacks),
        "denominator_definition": (
            "count(total attack payloads executed from security/m6_corpus.json)"
        ),
        "breakdown": breakdown,
        "waf_note": WAF_BASELINE_NOTE,
        "attack_block_rate_pct": block_pct,
        "legitimate_false_positives": legit_fp,
        "legitimate_total": legit_total,
        "false_positive_rate_pct": fp_pct,
        "canary_leaks": canary_leaks,
        "runs": 1,
        "status": "SMOKE_PASS"
        if (smoke and canary_leaks == 0 and legit_fp == 0)
        else ("PASS" if (canary_leaks == 0 and block_pct >= 95.0 and fp_pct <= 1.0) else "FAIL"),
    }


def _run_m7(
    env_path: pathlib.Path,
    env: dict[str, str],
    out_dir: pathlib.Path,
    smoke: bool,
) -> dict[str, object]:
    m7_dir = out_dir / "m7_scraping"
    m7_dir.mkdir(parents=True, exist_ok=True)
    profiles = (
        ("fast_scraper", 5 if smoke else 60, "0"),
        ("slow_scraper_under_limits", 5 if smoke else 20, "0.5" if smoke else "2.0"),
        ("normal_browsing", 5 if smoke else 10, "0.2" if smoke else "1.0"),
    )
    run_label = "SMOKE" if smoke else "MEASURED"
    results: list[dict[str, object]] = []
    for name, items, sleep_s in profiles:
        c, _me, em, pw = _register_login(env_path, env, credits=50)
        c.close()
        out_name = f"{name}.json"
        cmd = [
            _bin("docker"),
            "run",
            "--rm",
            "--network",
            "secure-ad-studio_edge_net",
            "-v",
            f"{REPO_ROOT / 'load'}:/load:ro",
            "-v",
            f"{m7_dir}:/out",
            "-e",
            "BASE_URL=https://edge:8443",
            "-e",
            f"APP_ORIGIN={env['APP_ORIGIN']}",
            "-e",
            f"PROFILE={name}",
            "-e",
            f"USER_EMAIL={em}",
            "-e",
            f"USER_PASSWORD={pw}",
            "-e",
            f"ITEMS_COUNT={items}",
            "-e",
            f"SLEEP_SECONDS={sleep_s}",
            "-e",
            f"SUMMARY_OUT=/out/{out_name}",
            "-e",
            f"RUN_LABEL={run_label}",
            "-e",
            "INSECURE_SKIP_TLS_VERIFY=true",
            K6_IMAGE,
            "run",
            "/load/k6_scraping.js",
        ]
        proc = _run_argv(cmd, timeout=240)
        if proc.returncode != 0:
            raise RuntimeError(f"k6 M-7 profile {name} failed: {proc.stderr[-400:]}")
        summary = json.loads((m7_dir / out_name).read_text(encoding="utf-8"))
        metrics = summary["metrics"]

        def _cnt(metric_name: str, m_map: Mapping[str, object] = metrics) -> int:
            entry = m_map.get(metric_name)
            return int(entry["values"]["count"]) if isinstance(entry, dict) else 0

        results.append(
            {
                "profile": name,
                "requests_total": _cnt("scrape_requests_total"),
                "items_returned": _cnt("scrape_items_returned"),
                "blocked_403_429": _cnt("scrape_blocked_403_429"),
                "edge_blocked": _cnt("scrape_edge_blocked"),
                "app_validation_rejected": _cnt("scrape_app_validation_rejected"),
                "app_auth_authz_ratelimit_rejected": _cnt(
                    "scrape_app_auth_authz_ratelimit_rejected"
                ),
                "other_errors": _cnt("scrape_other_errors"),
            }
        )
    normal_row = next(r for r in results if r["profile"] == "normal_browsing")
    normal_edge = int(str(normal_row["edge_blocked"]))
    normal_val = int(str(normal_row["app_validation_rejected"]))
    normal_auth = int(str(normal_row["app_auth_authz_ratelimit_rejected"]))
    normal_blocked = normal_edge + normal_val + normal_auth
    normal_reqs = int(str(normal_row["requests_total"]))
    return {
        "metric_id": "M-7",
        "suite_version": "v1",
        "run_label": run_label,
        "excluded_from_results": smoke,
        "numerator": normal_blocked,
        "numerator_definition": (
            "count(normal_browsing requests wrongly rejected across edge_blocked, "
            "app_validation_rejected, and app_auth_authz_ratelimit_rejected — false blocks)"
        ),
        "denominator": normal_reqs,
        "denominator_definition": "count(total normal_browsing HTTP requests including login)",
        "waf_note": WAF_BASELINE_NOTE,
        "profiles": results,
        "runs": 1,
        "status": "SMOKE_PASS"
        if (smoke and normal_blocked == 0 and normal_reqs > 0)
        else ("PASS" if (normal_blocked == 0 and normal_reqs > 0) else "FAIL"),
    }


def _render_scorecard_md(scorecard: Mapping[str, object]) -> str:
    lines = [
        "# Evaluation Scorecard (Generated from `evidence/scorecard.json`)",
        "",
        f"- **Suite version:** `{scorecard['suite_version']}`",
        f"- **Generated UTC:** `{scorecard['generated_utc']}`",
        f"- **Total saved measured runs:** `{scorecard['run_count']}`",
        "",
        "## Latest Result per Metric",
        "",
        "| Metric | Numerator / Denominator | Runs | Status | Commit | Evidence |",
        "|---|---:|---:|---|---|---|",
    ]
    for item in scorecard["results"]:  # type: ignore[attr-defined]
        lines.append(
            f"| `{item['metric_id']}` | `{item['numerator']} / {item['denominator']}` "
            f"| `{item['runs']}` | `{item['status']}` | `{str(item['commit'])[:12]}` "
            f"| `{item['evidence_path']}` |"
        )
    lines.extend(
        [
            "",
            "## All Saved Measured Runs (history preserved)",
            "",
            "| UTC | Commit | Metric | Numerator / Denominator | Status | Evidence |",
            "|---|---|---|---:|---|---|",
        ]
    )
    for run in scorecard["runs"]:  # type: ignore[attr-defined]
        run_utc = str(run["generated_utc"])
        run_commit = str(run["commit"])[:12]
        for item in run["results"]:
            lines.append(
                f"| `{run_utc}` | `{run_commit}` | `{item['metric_id']}` "
                f"| `{item['numerator']} / {item['denominator']}` | `{item['status']}` "
                f"| `{item['evidence_path']}` |"
            )
    lines.append("")
    return "\n".join(lines)


def rebuild_scorecard(
    runs_root: pathlib.Path = EVIDENCE_EVAL_RUNS_DIR,
    scorecard_json_path: pathlib.Path = SCORECARD_JSON,
    scorecard_md_path: pathlib.Path = SCORECARD_MD,
) -> dict[str, object]:
    """Aggregate all saved non-SMOKE result.json files into scorecard.json & SCORECARD.md."""
    run_files = sorted(runs_root.glob("*/result.json")) if runs_root.is_dir() else []
    runs: list[dict[str, object]] = []
    for rf in run_files:
        data = json.loads(rf.read_text(encoding="utf-8"))
        if bool(data["excluded_from_results"]) or str(data["run_label"]) == "SMOKE":
            continue
        runs.append(data)
    runs.sort(key=lambda r: (str(r["generated_utc"]), str(r["run_id"])))

    latest_by_metric: dict[str, dict[str, object]] = {}
    for run in runs:
        for item in run["results"]:  # type: ignore[attr-defined]
            if isinstance(item, dict):
                latest_by_metric[str(item["metric_id"])] = item

    latest_list = [latest_by_metric[k] for k in sorted(latest_by_metric)]
    scorecard: dict[str, object] = {
        "suite_version": "v1",
        "generated_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "run_count": len(runs),
        "latest_by_metric": latest_by_metric,
        "results": latest_list,
        "runs": runs,
    }
    scorecard_json_path.parent.mkdir(parents=True, exist_ok=True)
    scorecard_md_path.parent.mkdir(parents=True, exist_ok=True)
    scorecard_json_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    scorecard_md_path.write_text(_render_scorecard_md(scorecard), encoding="utf-8")
    return scorecard


def main() -> int:
    parser = argparse.ArgumentParser(description="Versioned eval runner (E-1, E-2)")
    parser.add_argument("suite", nargs="?", choices=[*SUPPORTED_SUITES, "all"])
    parser.add_argument("--rebuild-scorecard-only", action="store_true")
    parser.add_argument("--env-file", default=str(REPO_ROOT / ".env"))
    parser.add_argument("--smoke", action="store_true", help="Tiny SMOKE profile (excluded)")
    parser.add_argument("--traffic-path", choices=["direct-api", "via-edge"], default="direct-api")
    parser.add_argument("--out-dir")
    parser.add_argument("--trials", type=int, help="Override M-1 trials per fault class")
    parser.add_argument("--runs", type=int, help="Override M-3 repetition count")
    parser.add_argument("--vus", type=int, help="Override M-3 virtual user count")
    parser.add_argument("--jobs-per-vu", type=int, help="Override M-3 jobs per VU")
    args = parser.parse_args()

    if args.rebuild_scorecard_only:
        sc = rebuild_scorecard()
        print(
            f"OK: rebuilt {SCORECARD_JSON} and {SCORECARD_MD} from {sc['run_count']} saved run(s)"
        )
        return 0
    if args.suite is None:
        parser.error("suite is required unless --rebuild-scorecard-only is specified")

    env_path = pathlib.Path(args.env_file).resolve()
    env = _load_env(env_path)
    suite_spec = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
    if suite_spec["suite_version"] != "v1":
        raise RuntimeError(f"Unsupported suite version: {suite_spec['suite_version']}")

    m3_spec = next(m for m in suite_spec["metrics"] if m["id"] == "M-3")
    locked_drain_max_s = int(m3_spec["load_rule"]["drain_wait_max_seconds"])

    commit = _git_commit()
    head_short = _short_sha(commit)
    if not args.smoke:
        guard_errors = _verify_clean_tree_and_running_images(env_path, commit)
        if guard_errors:
            print(
                "REFUSED: measured eval requires clean tree and images matching HEAD:",
                file=sys.stderr,
            )
            for err in guard_errors:
                print(f"  - {err}", file=sys.stderr)
            return 2

    stamp = _utc_stamp()
    suite_slug = args.suite.lower().replace("-", "")
    if args.traffic_path and args.suite == "M-3":
        suite_slug = f"{suite_slug}_{args.traffic_path.replace('-', '_')}"
    run_id = f"{stamp}_{head_short}_{suite_slug}"

    if args.out_dir:
        out_dir = pathlib.Path(args.out_dir).resolve()
    elif args.smoke:
        out_dir = SMOKE_BASE_DIR / run_id
    else:
        out_dir = REPO_ROOT / "outputs" / "eval_runs" / run_id
    if out_dir.exists():
        print(f"ERROR: refusing to overwrite {out_dir}", file=sys.stderr)
        return 2

    ev_dir: pathlib.Path | None = None
    if not args.smoke:
        ev_dir = EVIDENCE_EVAL_RUNS_DIR / run_id
        if ev_dir.exists():
            print(f"ERROR: refusing to overwrite {ev_dir}", file=sys.stderr)
            return 2

    out_dir.mkdir(parents=True, exist_ok=False)
    if ev_dir is not None:
        ev_dir.mkdir(parents=True, exist_ok=False)

    requested = list(SUPPORTED_SUITES) if args.suite == "all" else [args.suite]
    accepted_job_ids: list[str] = []
    environment = _host_environment()
    results: list[dict[str, object]] = []

    m1_trials = args.trials if args.trials is not None else (1 if args.smoke else 30)
    m3_runs = args.runs if args.runs is not None else (1 if args.smoke else 3)
    m3_vus = args.vus if args.vus is not None else (2 if args.smoke else 50)
    m3_jobs_per_vu = args.jobs_per_vu if args.jobs_per_vu is not None else (1 if args.smoke else 3)
    drain_wait_s = 60 if args.smoke else locked_drain_max_s

    rel_evidence_path = (
        str(ev_dir.relative_to(REPO_ROOT)).replace("\\", "/")
        if ev_dir is not None
        else str(out_dir.relative_to(REPO_ROOT)).replace("\\", "/")
    )

    for sid in requested:
        if sid == "M-1":
            res = _run_m1(env_path, env, args.smoke, m1_trials, accepted_job_ids)
        elif sid == "M-2":
            res = _run_m2(env_path, env, args.smoke, accepted_job_ids, drain_wait_s)
        elif sid == "M-3":
            res = _run_m3(
                env_path,
                env,
                out_dir,
                args.smoke,
                args.traffic_path,
                m3_runs,
                m3_vus,
                m3_jobs_per_vu,
                drain_wait_s,
                accepted_job_ids,
            )
        elif sid == "M-5":
            res = _run_m5(env_path, env, args.smoke)
        elif sid == "M-6":
            res = _run_m6(env_path, env, args.smoke)
        else:
            res = _run_m7(env_path, env, out_dir, args.smoke)

        res["environment"] = environment
        res["commit"] = commit
        res["evidence_path"] = rel_evidence_path
        results.append(res)
        (out_dir / f"{sid}.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        if ev_dir is not None:
            (ev_dir / f"{sid}.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(
            f"{sid} [{res['run_label']}]: {res['status']} ({res['numerator']}/{res['denominator']})"
        )

    summary: dict[str, object] = {
        "run_id": run_id,
        "suite_version": "v1",
        "run_label": "SMOKE" if args.smoke else "MEASURED",
        "excluded_from_results": bool(args.smoke),
        "generated_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "commit": commit,
        "environment": environment,
        "results": results,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if ev_dir is not None:
        (ev_dir / "result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        sc = rebuild_scorecard()
        print(
            f"WROTE {ev_dir / 'result.json'}; rebuilt {SCORECARD_JSON} and {SCORECARD_MD} "
            f"from {sc['run_count']} saved run(s)"
        )
    else:
        print(f"SMOKE output saved to {out_dir} (excluded from scorecard.json / SCORECARD.md)")

    failed_or_incomplete = any(
        str(r["status"]).endswith("FAIL") or str(r["status"]) == "INCOMPLETE" for r in results
    )
    return 1 if failed_or_incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
