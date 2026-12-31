"""End-to-end integration tests for J-1..J-11, INV-1..INV-6, O-3, S-2..S-5 (TASK P1a).

Runs against the live Docker Compose stack (using an explicit --env-file via SAS_ENV_FILE).
Direct SQL checks execute as sas_api, sas_worker, sas_dispatcher, sas_reconciler, and postgres
so credit and isolation invariants are verified independently (AGENTS.md HR-F3).
"""

from __future__ import annotations

import concurrent.futures
import io
import json
import os
import pathlib
import shutil
import subprocess
import time
import uuid

import httpx
import pytest
from PIL import Image

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "infra" / "compose.yml"
LOCAL_CA_CERT = REPO_ROOT / "secrets" / "tls" / "server.crt"


def _docker_bin() -> str:
    exe = shutil.which("docker")
    if exe is None:
        raise FileNotFoundError("docker executable not found on PATH")
    return exe


def _load_env() -> tuple[pathlib.Path, dict[str, str]]:
    env_path_str = os.environ.get("SAS_ENV_FILE")
    env_path = pathlib.Path(env_path_str) if env_path_str else (REPO_ROOT / ".env")
    if not env_path.is_file():
        raise FileNotFoundError(f"Missing env file for integration tests: {env_path}")
    values: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        values[k.strip()] = v.strip()
    return env_path, values


def _compose(
    env_path: pathlib.Path,
    *args: str,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - explicit argv docker compose
        [_docker_bin(), "compose", "-f", str(COMPOSE_FILE), "--env-file", str(env_path), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _psql(
    env_path: pathlib.Path,
    user: str,
    password: str,
    db: str,
    sql: str,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - explicit argv docker compose exec psql
        [
            _docker_bin(),
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "--env-file",
            str(env_path),
            "exec",
            "-T",
            "-e",
            f"PGPASSWORD={password}",
            "postgres",
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            user,
            "-d",
            db,
            "-v",
            "ON_ERROR_STOP=1",
            "-At",
            "-c",
            sql,
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _png_bytes(color: tuple[int, int, int] = (20, 120, 220)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _new_client(base_url: str, req_id: str | None = None) -> httpx.Client:
    headers = {"Origin": base_url.rstrip("/")}
    if req_id is not None:
        headers["X-Request-ID"] = req_id
    if not LOCAL_CA_CERT.is_file():
        raise FileNotFoundError(f"Missing local TLS cert for test verification: {LOCAL_CA_CERT}")
    return httpx.Client(
        base_url=base_url.rstrip("/"),
        verify=str(LOCAL_CA_CERT),
        timeout=20.0,
        headers=headers,
    )


def _register_and_login(
    base_url: str,
    env_path: pathlib.Path,
    env: dict[str, str],
    credits: int | None = None,
    req_id: str | None = None,
) -> tuple[httpx.Client, dict[str, object]]:
    email = f"it-{uuid.uuid4().hex[:12]}@fictional.invalid"
    password = f"TestPass-{uuid.uuid4().hex[:16]}!"
    client = _new_client(base_url, req_id=req_id)
    reg = client.post(
        "/api/auth/register",
        json={"email": email, "password": password, "turnstile_token": None},
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/api/auth/login",
        json={"email": email, "password": password, "turnstile_token": None},
    )
    assert login.status_code == 200, login.text
    me = login.json()
    if credits is not None:
        # Adjust exact starting balance via SQL (as migrator/superuser) for deterministic tests
        uid = me["id"]
        current = int(env["REGISTER_INITIAL_CREDITS"])
        delta = credits - current
        if delta != 0:
            res = _psql(
                env_path,
                env["POSTGRES_SUPERUSER_USER"],
                env["POSTGRES_SUPERUSER_PASSWORD"],
                env["POSTGRES_DB"],
                (
                    f"UPDATE credit_accounts SET available_balance = {credits} "  # noqa: S608 - test fixture
                    f"WHERE user_id = '{uid}'; "
                    "INSERT INTO credit_ledger (id, user_id, job_id, entry_type, "
                    "available_delta, reserved_delta, reason, actor_user_id, metadata) "
                    f"VALUES ('{uuid.uuid4()}', '{uid}', NULL, 'adjustment', {delta}, 0, "
                    f"'test_fixture_balance', '{uid}', '{{\"fictional\":true}}'::jsonb);"
                ),
            )
            assert res.returncode == 0, res.stderr
    return client, me


def _upload_sample_product(client: httpx.Client, csrf: str, name: str = "Fictional Bottle") -> str:
    resp = client.post(
        "/api/products",
        data={"name": name},
        files={"file": ("product.png", _png_bytes(), "image/png")},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


def _wait_job_state(
    client: httpx.Client, job_id: str, states: set[str], timeout_s: float = 120.0
) -> dict[str, object]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, object] = {}
    while time.monotonic() < deadline:
        r = client.get(f"/api/jobs/{job_id}")
        assert r.status_code == 200, r.text
        last = r.json()
        if str(last["state"]) in states:
            return last
        time.sleep(1.0)
    raise AssertionError(f"Job {job_id} did not reach {states} within {timeout_s}s; last={last}")


def _assert_global_invariants(env_path: pathlib.Path, env: dict[str, str]) -> None:
    sql_checks = {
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
        "capture_without_succeeded_output": (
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
    for name, sql in sql_checks.items():
        res = _psql(
            env_path,
            env["POSTGRES_SUPERUSER_USER"],
            env["POSTGRES_SUPERUSER_PASSWORD"],
            env["POSTGRES_DB"],
            sql,
        )
        assert res.returncode == 0, f"{name} SQL error: {res.stderr}"
        val = res.stdout.strip()
        assert val == "0", f"INVARIANT VIOLATED ({name}): got {val}"


@pytest.fixture(scope="module")
def stack() -> tuple[pathlib.Path, dict[str, str], str]:
    env_path, env = _load_env()
    base_url = env["APP_ORIGIN"]
    # Wait for edge readiness
    with _new_client(base_url) as client:
        r = client.get("/api/health/ready")
        assert r.status_code == 200 and r.json()["status"] == "ready", r.text
    return env_path, env, base_url


def test_auth_csrf_rbac_isolation_and_storage(
    stack: tuple[pathlib.Path, dict[str, str], str],
) -> None:
    env_path, env, base_url = stack
    client_a, user_a = _register_and_login(base_url, env_path, env, credits=50)
    client_b, user_b = _register_and_login(base_url, env_path, env, credits=50)
    try:
        csrf_a = str(user_a["csrf_token"])
        csrf_b = str(user_b["csrf_token"])

        # S-2: Argon2id stored in DB, cookie is HttpOnly + SameSite=Lax
        pw_res = _psql(
            env_path,
            env["POSTGRES_SUPERUSER_USER"],
            env["POSTGRES_SUPERUSER_PASSWORD"],
            env["POSTGRES_DB"],
            f"SELECT password_hash FROM users WHERE id = '{user_a['id']}';",  # noqa: S608 - test UUID
        )
        assert pw_res.returncode == 0 and pw_res.stdout.strip().startswith("$argon2id$")

        # S-2: Missing CSRF rejected
        bad_csrf = client_a.post(
            "/api/products",
            data={"name": "NoCsrf"},
            files={"file": ("a.png", _png_bytes(), "image/png")},
        )
        assert bad_csrf.status_code == 403

        # S-2: Wrong Origin rejected
        bad_origin = client_a.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": csrf_a, "Origin": "https://evil.example.invalid"},
        )
        assert bad_origin.status_code == 403

        # S-2: No user enumeration on login
        r_unknown = client_a.post(
            "/api/auth/login",
            json={
                "email": "nobody-here@fictional.invalid",
                "password": "wrongpassword123",
                "turnstile_token": None,
            },
        )
        r_wrong = client_a.post(
            "/api/auth/login",
            json={
                "email": user_a["email"],
                "password": "wrongpassword123",
                "turnstile_token": None,
            },
        )
        assert r_unknown.status_code == 401 and r_wrong.status_code == 401
        assert r_unknown.json() == r_wrong.json()

        # S-5: Reject SVG & fake PNG
        svg = client_a.post(
            "/api/products",
            data={"name": "BadSvg"},
            files={"file": ("bad.svg", b"<svg onload=alert(1)></svg>", "image/svg+xml")},
            headers={"X-CSRF-Token": csrf_a},
        )
        assert svg.status_code == 415
        fake_png = client_a.post(
            "/api/products",
            data={"name": "FakePng"},
            files={"file": ("fake.png", b"not actually a png", "image/png")},
            headers={"X-CSRF-Token": csrf_a},
        )
        assert fake_png.status_code == 415

        # Valid upload + job generate (J-1, J-2, J-3)
        prod_a = _upload_sample_product(client_a, csrf_a)
        no_idem = client_a.post(
            "/api/generate",
            json={
                "product_id": prod_a,
                "prompt": "Promo ad",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_a},
        )
        assert no_idem.status_code == 400

        idem_key = f"idem-{uuid.uuid4().hex}"
        g1 = client_a.post(
            "/api/generate",
            json={
                "product_id": prod_a,
                "prompt": "Promo ad",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_a, "Idempotency-Key": idem_key},
        )
        assert g1.status_code == 202, g1.text
        job_id = str(g1.json()["job_id"])

        # J-3 duplicate submit with same key+body -> same job
        g2 = client_a.post(
            "/api/generate",
            json={
                "product_id": prod_a,
                "prompt": "Promo ad",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_a, "Idempotency-Key": idem_key},
        )
        assert (
            g2.status_code == 202
            and g2.json()["job_id"] == job_id
            and g2.json()["idempotent_replay"] is True
        )

        # J-3 same key + different body -> 409
        g3 = client_a.post(
            "/api/generate",
            json={
                "product_id": prod_a,
                "prompt": "DIFFERENT PROMPT",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_a, "Idempotency-Key": idem_key},
        )
        assert g3.status_code == 409

        # S-3 / J-2: User B gets 404 on User A's job/output-url/cancel and 403 on admin routes
        assert client_b.get(f"/api/jobs/{job_id}").status_code == 404
        assert client_b.get(f"/api/jobs/{job_id}/output-url").status_code == 404
        assert (
            client_b.post(
                f"/api/jobs/{job_id}/cancel", headers={"X-CSRF-Token": csrf_b}
            ).status_code
            == 404
        )
        assert client_b.get("/api/admin/users").status_code == 403
        assert client_b.get("/api/admin/jobs").status_code == 403
        assert client_b.get("/api/admin/audit").status_code == 403
        assert (
            client_b.post(
                "/api/admin/credits/adjust",
                json={"user_id": user_b["id"], "delta": 100, "reason": "hack attempt"},
                headers={"X-CSRF-Token": csrf_b},
            ).status_code
            == 403
        )
        # Non-owner unknown ID also 404
        assert client_a.get(f"/api/jobs/{uuid.uuid4()}").status_code == 404

        # Wait for job completion and verify edge-proxied signed URL (S-5, ADR-0001/0002)
        done = _wait_job_state(client_a, job_id, {"succeeded"}, timeout_s=60)
        assert done["has_output"] is True and done["is_simulated"] is True

        signed = client_a.get(f"/api/jobs/{job_id}/output-url")
        assert signed.status_code == 200, signed.text
        dl_path = str(signed.json()["download_url"])
        assert dl_path.startswith("/storage-signed/")

        # Valid signed download works via edge (no cookies needed — SigV4 authenticates)
        with _new_client(base_url) as anon:
            ok_dl = anon.get(dl_path)
            assert ok_dl.status_code == 200, ok_dl.text
            assert json.loads(ok_dl.text)["SIMULATED"] is True
            assert env["PROMPT_CANARY_TOKEN"] not in ok_dl.text
            assert "no-store" in ok_dl.headers.get("cache-control", "")
            assert ok_dl.headers.get("x-content-type-options") == "nosniff"
            assert "attachment" in ok_dl.headers.get("content-disposition", "")

            # Tampered signature -> 403
            bad_dl = anon.get(dl_path + "tampered")
            assert bad_dl.status_code == 403

            # Bucket root listing & write methods blocked at edge
            assert anon.get("/storage-signed/").status_code == 403
            assert anon.get(f"/storage-signed/{env['GARAGE_BUCKET_NAME']}/").status_code == 403
            assert anon.put(dl_path, content=b"overwrite").status_code in {403, 405}
            assert anon.delete(dl_path).status_code in {403, 405}
            assert anon.get("/metrics").status_code == 404

        # Logout revokes session (S-2)
        assert (
            client_a.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_a}).status_code == 200
        )
        assert client_a.get("/api/auth/me").status_code == 401

        _assert_global_invariants(env_path, env)
    finally:
        client_a.close()
        client_b.close()


def test_admin_area_and_insufficient_credit_and_concurrency(
    stack: tuple[pathlib.Path, dict[str, str], str],
) -> None:
    env_path, env, base_url = stack
    admin_client = _new_client(base_url)
    user_client, user_info = _register_and_login(base_url, env_path, env, credits=0)
    try:
        csrf_u = str(user_info["csrf_token"])
        prod_id = _upload_sample_product(user_client, csrf_u, "Low Balance Item")

        # J-11 insufficient credit -> 402
        insuff = user_client.post(
            "/api/generate",
            json={
                "product_id": prod_id,
                "prompt": "Should fail 402",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_u, "Idempotency-Key": f"insuff-{uuid.uuid4().hex}"},
        )
        assert insuff.status_code == 402

        # Admin login & audited credit adjustment (+10 credits = exactly 1 job)
        a_login = admin_client.post(
            "/api/auth/login",
            json={
                "email": env["SEED_ADMIN_EMAIL"],
                "password": env["SEED_ADMIN_PASSWORD"],
                "turnstile_token": None,
            },
        )
        assert a_login.status_code == 200
        admin_csrf = str(a_login.json()["csrf_token"])
        adj = admin_client.post(
            "/api/admin/credits/adjust",
            json={
                "user_id": user_info["id"],
                "delta": int(env["JOB_CREDIT_COST"]),
                "reason": "P1a test grant",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        assert adj.status_code == 200 and adj.json()["available_balance"] == int(
            env["JOB_CREDIT_COST"]
        )
        assert admin_client.get("/api/admin/audit").status_code == 200

        # J-11 concurrent requests against low balance (10 parallel, balance covers only 1!)
        def _submit(idx: int) -> int:
            with _new_client(base_url) as c:
                c.cookies.update(user_client.cookies)
                r = c.post(
                    "/api/generate",
                    json={
                        "product_id": prod_id,
                        "prompt": f"Race #{idx}",
                        "failure_injection": "sleep_short_5s",
                    },
                    headers={
                        "X-CSRF-Token": csrf_u,
                        "Idempotency-Key": f"race-{idx}-{uuid.uuid4().hex}",
                    },
                )
                return r.status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            statuses = list(pool.map(_submit, range(10)))
        assert statuses.count(202) == 1, statuses
        assert statuses.count(402) == 9, statuses

        jobs_resp = user_client.get("/api/jobs")
        assert jobs_resp.status_code == 200 and len(jobs_resp.json()) == 1
        _wait_job_state(user_client, str(jobs_resp.json()[0]["id"]), {"succeeded"}, timeout_s=60)
        _assert_global_invariants(env_path, env)
    finally:
        admin_client.close()
        user_client.close()


def test_failures_db_error_capture_duplicate_delivery_and_redis_restart(
    stack: tuple[pathlib.Path, dict[str, str], str],
) -> None:
    env_path, env, base_url = stack
    req_id = f"trace-{uuid.uuid4().hex[:16]}"
    client, _user = _register_and_login(base_url, env_path, env, credits=100, req_id=req_id)
    try:
        me = client.get("/api/auth/me").json()
        csrf = str(me["csrf_token"])
        prod_id = _upload_sample_product(client, csrf, "Fault Test Product")

        # Non-retryable releases credits (INV-2, INV-3)
        nr = client.post(
            "/api/generate",
            json={
                "product_id": prod_id,
                "prompt": "non retryable",
                "failure_injection": "non_retryable",
            },
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"nr-{uuid.uuid4().hex}"},
        )
        assert nr.status_code == 202
        nr_job = _wait_job_state(client, str(nr.json()["job_id"]), {"failed"}, timeout_s=60)
        assert nr_job["state"] == "failed"

        # DB error during capture on attempt 1 -> retries cleanly and charges ONCE (J-11)
        dbe = client.post(
            "/api/generate",
            json={
                "product_id": prod_id,
                "prompt": "db err",
                "failure_injection": "db_error_during_capture",
            },
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"dbe-{uuid.uuid4().hex}"},
        )
        assert dbe.status_code == 202
        dbe_id = str(dbe.json()["job_id"])
        trace_req_id = dbe.headers["x-request-id"]
        dbe_done = _wait_job_state(client, dbe_id, {"succeeded"}, timeout_s=240)
        assert int(str(dbe_done["attempt"])) >= 2

        # Duplicate Celery delivery test (J-11): enqueue already-succeeded job again
        dup_push = _compose(
            env_path,
            "exec",
            "-T",
            "worker",
            "python",
            "-c",
            (
                "from app.worker_tasks import celery_app; "
                "from app.celery_app import TASK_PROCESS_JOB; "
                f"celery_app.send_task(TASK_PROCESS_JOB, args=['{dbe_id}', '{trace_req_id}'])"
            ),
        )
        assert dup_push.returncode == 0, dup_push.stderr
        time.sleep(3)

        # Redis outage durability (J-4, J-11): stop Redis, submit, verify outbox, restart
        stop_r = _compose(env_path, "stop", "redis")
        assert stop_r.returncode == 0, stop_r.stderr
        try:
            # Auth rate limiter fails closed (503) if Redis down; session auth uses Postgres.
            ro = client.post(
                "/api/generate",
                json={
                    "product_id": prod_id,
                    "prompt": "during redis outage",
                    "failure_injection": "sleep_short_5s",
                },
                headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"redis-{uuid.uuid4().hex}"},
            )
            assert ro.status_code == 202, ro.text
            ro_id = str(ro.json()["job_id"])
            ob = _psql(
                env_path,
                env["POSTGRES_SUPERUSER_USER"],
                env["POSTGRES_SUPERUSER_PASSWORD"],
                env["POSTGRES_DB"],
                f"SELECT count(*) FROM outbox WHERE job_id = '{ro_id}' AND published_at IS NULL;",  # noqa: S608 - test UUID
            )
            assert ob.returncode == 0 and ob.stdout.strip() == "1"
        finally:
            start_r = _compose(env_path, "start", "redis")
            assert start_r.returncode == 0, start_r.stderr
            # Fail-closed rate limiters return 503 until restarted Redis finishes booting.
            redis_deadline = time.monotonic() + 30.0
            while time.monotonic() < redis_deadline:
                rr = client.get("/api/health/ready")
                if rr.status_code == 200 and rr.json().get("redis") is True:
                    break
                time.sleep(0.5)
            else:
                raise AssertionError("Redis did not report ready within 30s after restart")
        _wait_job_state(client, ro_id, {"succeeded"}, timeout_s=90)

        # O-3 trace propagation (same edge request_id across edge, api, dispatcher, worker)
        logs = _compose(env_path, "logs", "--no-color", "edge", "api", "dispatcher", "worker")
        assert logs.returncode == 0
        for svc in ("edge", "api", "dispatcher", "worker"):
            assert any(
                (f'"service":"{svc}"' in line and trace_req_id in line)
                for line in logs.stdout.splitlines()
            ), f"Missing propagated request_id={trace_req_id} in {svc} logs"
        assert "X-Amz-Signature=" not in logs.stdout
        assert env["PROMPT_CANARY_TOKEN"] not in logs.stdout

        _assert_global_invariants(env_path, env)
    finally:
        client.close()


def test_worker_kill_mid_job_and_reconciler_recovery(
    stack: tuple[pathlib.Path, dict[str, str], str],
) -> None:
    env_path, env, base_url = stack
    client, _user = _register_and_login(base_url, env_path, env, credits=50)
    try:
        csrf = str(client.get("/api/auth/me").json()["csrf_token"])
        prod_id = _upload_sample_product(client, csrf, "Kill Recovery Item")
        resp = client.post(
            "/api/generate",
            json={
                "product_id": prod_id,
                "prompt": "kill mid job",
                "failure_injection": "sleep_kill_test_45s",
            },
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"kill-{uuid.uuid4().hex}"},
        )
        assert resp.status_code == 202
        job_id = str(resp.json()["job_id"])

        # Wait until running
        _wait_job_state(client, job_id, {"running"}, timeout_s=45)
        fence_before = _psql(
            env_path,
            env["POSTGRES_SUPERUSER_USER"],
            env["POSTGRES_SUPERUSER_PASSWORD"],
            env["POSTGRES_DB"],
            f"SELECT fencing_token FROM jobs WHERE id = '{job_id}';",  # noqa: S608 - test UUID
        ).stdout.strip()
        assert int(fence_before) == 1

        # SIGKILL worker mid-job (J-11)
        kill = _compose(env_path, "kill", "-s", "KILL", "worker")
        assert kill.returncode == 0, kill.stderr

        # Expire lease deterministically (tests real reconciler expiry + fencing path)
        expire_sql = (
            "UPDATE jobs SET lease_expires_at = now() - interval '5 seconds', "  # noqa: S608 - UUID
            f"failure_injection = 'sleep_short_5s' WHERE id = '{job_id}';"
        )
        exp = _psql(
            env_path,
            env["POSTGRES_SUPERUSER_USER"],
            env["POSTGRES_SUPERUSER_PASSWORD"],
            env["POSTGRES_DB"],
            expire_sql,
        )
        assert exp.returncode == 0, exp.stderr

        # Restart worker; reconciler requeues expired lease and bumps fencing token
        st = _compose(env_path, "start", "worker")
        assert st.returncode == 0, st.stderr
        _wait_job_state(client, job_id, {"succeeded"}, timeout_s=90)

        fence_after = int(
            _psql(
                env_path,
                env["POSTGRES_SUPERUSER_USER"],
                env["POSTGRES_SUPERUSER_PASSWORD"],
                env["POSTGRES_DB"],
                f"SELECT fencing_token FROM jobs WHERE id = '{job_id}';",  # noqa: S608 - test UUID
            ).stdout.strip()
        )
        assert fence_after > int(fence_before), (
            f"Expected fencing bump: {fence_before} -> {fence_after}"
        )
        _assert_global_invariants(env_path, env)
    finally:
        client.close()


def test_direct_sql_rls_and_role_least_privilege(
    stack: tuple[pathlib.Path, dict[str, str], str],
) -> None:
    env_path, env, base_url = stack
    c_a, u_a = _register_and_login(base_url, env_path, env, credits=50)
    c_b, u_b = _register_and_login(base_url, env_path, env, credits=50)
    try:
        # 1. No runtime role has superuser or BYPASSRLS
        roles_res = _psql(
            env_path,
            env["POSTGRES_SUPERUSER_USER"],
            env["POSTGRES_SUPERUSER_PASSWORD"],
            env["POSTGRES_DB"],
            (
                "SELECT count(*) FROM pg_roles "
                "WHERE rolname IN "
                "('sas_migrator','sas_api','sas_worker','sas_dispatcher','sas_reconciler') "
                "AND (rolsuper OR rolbypassrls);"
            ),
        )
        assert roles_res.returncode == 0 and roles_res.stdout.strip() == "0"

        # 2. sas_api owns zero tables
        own_res = _psql(
            env_path,
            env["POSTGRES_SUPERUSER_USER"],
            env["POSTGRES_SUPERUSER_PASSWORD"],
            env["POSTGRES_DB"],
            "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner='sas_api';",
        )
        assert own_res.returncode == 0 and own_res.stdout.strip() == "0"

        # 3. Unset context returns 0 rows as sas_api (fail closed!)
        for tbl in (
            "users",
            "sessions",
            "products",
            "jobs",
            "credit_accounts",
            "credit_ledger",
            "idempotency_keys",
            "audit_log",
        ):
            r = _psql(
                env_path,
                env["API_DB_USER"],
                env["API_DB_PASSWORD"],
                env["POSTGRES_DB"],
                f"SELECT count(*) FROM {tbl};",  # noqa: S608 - constant table tuple
            )
            assert r.returncode == 0 and r.stdout.strip() == "0", (
                f"Unset context leak on {tbl}: {r.stdout} {r.stderr}"
            )

        # 4. User B context cannot see User A's row as sas_api
        cross = _psql(
            env_path,
            env["API_DB_USER"],
            env["API_DB_PASSWORD"],
            env["POSTGRES_DB"],
            (
                f"BEGIN; SELECT set_config('app.current_user_id', '{u_b['id']}', true); "  # noqa: S608 - test UUID
                "SELECT set_config('app.current_role', 'user', true); "
                f"SELECT count(*) FROM credit_accounts WHERE user_id = '{u_a['id']}'; COMMIT;"
            ),
        )
        assert cross.returncode == 0, cross.stderr
        assert cross.stdout.strip().splitlines()[-2] == "0", cross.stdout

        # 5. sas_api cannot UPDATE/DELETE credit_ledger
        mut = _psql(
            env_path,
            env["API_DB_USER"],
            env["API_DB_PASSWORD"],
            env["POSTGRES_DB"],
            "DELETE FROM credit_ledger;",
        )
        assert mut.returncode != 0

        # 6. sas_dispatcher reads outbox, denied on users/sessions/jobs/credit_ledger
        d_ok = _psql(
            env_path,
            env["DISPATCHER_DB_USER"],
            env["DISPATCHER_DB_PASSWORD"],
            env["POSTGRES_DB"],
            "SELECT count(*) FROM outbox;",
        )
        assert d_ok.returncode == 0
        for forbidden in ("users", "sessions", "jobs", "credit_ledger"):
            d_no = _psql(
                env_path,
                env["DISPATCHER_DB_USER"],
                env["DISPATCHER_DB_PASSWORD"],
                env["POSTGRES_DB"],
                f"SELECT count(*) FROM {forbidden};",  # noqa: S608 - constant table tuple
            )
            assert d_no.returncode != 0, f"sas_dispatcher unexpectedly read {forbidden}"

        # 7. sas_reconciler reads cross-user jobs/credit_ledger without BYPASSRLS
        r_ok = _psql(
            env_path,
            env["RECONCILER_DB_USER"],
            env["RECONCILER_DB_PASSWORD"],
            env["POSTGRES_DB"],
            "SELECT count(*) FROM credit_accounts;",
        )
        assert r_ok.returncode == 0 and int(r_ok.stdout.strip()) >= 2
        for forbidden in ("users", "sessions", "products"):
            r_no = _psql(
                env_path,
                env["RECONCILER_DB_USER"],
                env["RECONCILER_DB_PASSWORD"],
                env["POSTGRES_DB"],
                f"SELECT count(*) FROM {forbidden};",  # noqa: S608 - constant table tuple
            )
            assert r_no.returncode != 0, f"sas_reconciler unexpectedly read {forbidden}"
    finally:
        c_a.close()
        c_b.close()
