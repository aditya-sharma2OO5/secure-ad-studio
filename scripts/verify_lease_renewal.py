#!/usr/bin/env python3
"""Prove worker renews its lease on a job running longer than JOB_LEASE_SECONDS.

Reads the running worker container's actual JOB_LEASE_SECONDS and
JOB_LEASE_RENEW_INTERVAL_SECONDS via docker compose exec, submits a 14-second
simulator job (sleep_lease_test_14s), polls DB lease_expires_at, and asserts:
  1. 14s job duration exceeds the worker's configured JOB_LEASE_SECONDS
  2. lease_expires_at advances monotonically at least 3 times while state='running'
  3. fencing_token remains 1 (never expired/stolen by reconciler)
  4. job ends in state='succeeded' with exactly 1 capture ledger entry
  5. worker emits at least 3 lease-renewal log lines tied to the job ID
"""

from __future__ import annotations

import argparse
import io
import json
import pathlib
import shutil
import subprocess
import sys
import time
import uuid

import httpx
from PIL import Image

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "infra" / "compose.yml"
DEFAULT_ENV_PATH = REPO_ROOT / ".env"
DEFAULT_CERT_PATH = REPO_ROOT / "secrets" / "tls" / "server.crt"
JOB_DURATION_SECONDS = 14


def _docker_bin() -> str:
    exe = shutil.which("docker")
    if exe is None:
        raise FileNotFoundError("docker executable not found on PATH")
    return exe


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


def _compose_exec(
    env_path: pathlib.Path,
    extra_args: list[str],
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        _docker_bin(),
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--env-file",
        str(env_path),
        *extra_args,
    ]
    return subprocess.run(  # noqa: S603 - fixed argv docker compose call, shell=False
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _psql(env_path: pathlib.Path, env: dict[str, str], sql: str) -> str:
    proc = _compose_exec(
        env_path,
        [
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
        ],
    )
    if proc.returncode != 0:
        raise RuntimeError(f"psql query failed (exit={proc.returncode})")
    return proc.stdout.strip()


def _worker_env_int(env_path: pathlib.Path, var_name: str) -> int:
    proc = _compose_exec(env_path, ["exec", "-T", "worker", "printenv", var_name])
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"Failed to read {var_name} from running worker container")
    return int(proc.stdout.strip())


def _png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), color=(0, 180, 90)).save(buf, format="PNG")
    return buf.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify worker lease renewal past JOB_LEASE_SECONDS"
    )
    parser.add_argument("--env-file", default=str(DEFAULT_ENV_PATH))
    parser.add_argument("--ca-cert", default=str(DEFAULT_CERT_PATH))
    args = parser.parse_args()

    env_path = pathlib.Path(args.env_file).resolve()
    ca_cert = pathlib.Path(args.ca_cert).resolve()
    if not ca_cert.is_file():
        raise FileNotFoundError(f"Missing TLS cert for verification: {ca_cert}")

    env = _load_env(env_path)
    lease_seconds = _worker_env_int(env_path, "JOB_LEASE_SECONDS")
    renew_interval_seconds = _worker_env_int(env_path, "JOB_LEASE_RENEW_INTERVAL_SECONDS")
    if JOB_DURATION_SECONDS <= lease_seconds:
        raise RuntimeError(
            f"Worker JOB_LEASE_SECONDS={lease_seconds} is not shorter than "
            f"{JOB_DURATION_SECONDS}s test job; restart worker with shorter lease for this test."
        )

    base = env["APP_ORIGIN"].rstrip("/")
    email = f"lease-{uuid.uuid4().hex[:10]}@fictional.invalid"
    password = f"LeasePass-{uuid.uuid4().hex[:12]}!"
    samples: list[dict[str, object]] = []

    with httpx.Client(
        base_url=base,
        verify=str(ca_cert),
        timeout=20.0,
        headers={"Origin": base},
    ) as client:
        reg = client.post(
            "/api/auth/register",
            json={"email": email, "password": password, "turnstile_token": None},
        )
        assert reg.status_code == 201, f"register failed: {reg.status_code}"
        login = client.post(
            "/api/auth/login",
            json={"email": email, "password": password, "turnstile_token": None},
        )
        assert login.status_code == 200, f"login failed: {login.status_code}"
        csrf = str(login.json()["csrf_token"])
        prod = client.post(
            "/api/products",
            data={"name": "Lease Product"},
            files={"file": ("lease.png", _png_bytes(), "image/png")},
            headers={"X-CSRF-Token": csrf},
        )
        assert prod.status_code == 201, f"product failed: {prod.status_code}"
        pid = str(prod.json()["id"])

        gen = client.post(
            "/api/generate",
            json={
                "product_id": pid,
                "prompt": "lease renewal test",
                "failure_injection": "sleep_lease_test_14s",
            },
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"lease-{uuid.uuid4().hex}"},
        )
        assert gen.status_code == 202, f"generate failed: {gen.status_code}"
        job_id = str(uuid.UUID(str(gen.json()["job_id"])))

        deadline = time.monotonic() + 45.0
        t0 = time.monotonic()
        while time.monotonic() < deadline:
            status_sql = (
                "SELECT state || '|' || fencing_token || '|' || "  # noqa: S608 - validated UUID
                "COALESCE(lease_expires_at::text, '') "
                f"FROM jobs WHERE id = '{job_id}';"
            )
            row = _psql(env_path, env, status_sql)
            state, fence, lease_exp = row.split("|", 2)
            samples.append(
                {
                    "elapsed_s": round(time.monotonic() - t0, 2),
                    "state": state,
                    "fencing_token": int(fence),
                    "lease_expires_at": lease_exp,
                }
            )
            if state in {"succeeded", "failed", "cancelled"}:
                break
            time.sleep(1.5)

    distinct_leases = sorted(
        {
            str(s["lease_expires_at"])
            for s in samples
            if s["state"] == "running" and s["lease_expires_at"]
        }
    )
    capture_sql = (
        "SELECT count(*) FROM credit_ledger "  # noqa: S608 - validated UUID
        f"WHERE job_id = '{job_id}' AND entry_type = 'capture';"
    )
    captures = int(_psql(env_path, env, capture_sql))
    final_state = samples[-1]["state"]
    final_fence = samples[-1]["fencing_token"]
    logs_proc = _compose_exec(env_path, ["logs", "--no-color", "worker"], timeout=30)
    if logs_proc.returncode != 0:
        raise RuntimeError(f"Failed to read worker logs (exit={logs_proc.returncode})")
    renew_log_lines = [
        ln for ln in logs_proc.stdout.splitlines() if job_id in ln and "lease renewed" in ln
    ]

    report = {
        "job_id": job_id,
        "job_duration_s": JOB_DURATION_SECONDS,
        "configured_lease_seconds": lease_seconds,
        "configured_renew_interval_seconds": renew_interval_seconds,
        "distinct_lease_expiries_while_running": len(distinct_leases),
        "distinct_lease_expiries": distinct_leases,
        "final_state": final_state,
        "final_fencing_token": final_fence,
        "capture_count": captures,
        "renew_log_count": len(renew_log_lines),
        "samples": samples,
    }
    print(json.dumps(report, indent=2))

    ok = (
        final_state == "succeeded"
        and final_fence == 1
        and captures == 1
        and len(distinct_leases) >= 3
        and len(renew_log_lines) >= 3
    )
    if not ok:
        print("FAIL: lease renewal assertions failed", file=sys.stderr)
        return 1
    print(
        f"OK: worker renewed lease across full {JOB_DURATION_SECONDS}s job "
        f"(> {lease_seconds}s JOB_LEASE_SECONDS)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
