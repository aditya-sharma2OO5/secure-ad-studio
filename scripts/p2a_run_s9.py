#!/usr/bin/env python3
"""Host launcher for S-9 four-persona Playwright exposure assessment (P2a)."""

from __future__ import annotations

import json
import pathlib
import sys
import uuid

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402

PLAYWRIGHT_IMAGE = (
    "mcr.microsoft.com/playwright/python:v1.58.0-noble"
    "@sha256:678457c4c323b981d8b4befc57b95366bb1bb6aa30057b1269f6b171e8d9975a"
)


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)
    out_dir = REPO_ROOT / "outputs" / "P2a" / "s9_tmp"
    out_dir.mkdir(parents=True, exist_ok=True)
    creds_file = out_dir / "ephemeral_creds.json"

    # Prepare User A (with 1 product + 1 succeeded job) and User B via existing API flows.
    c_a, u_a, email_a, pw_a = eval_runner._register_login(env_path, env, credits=50)
    c_b, _u_b, email_b, pw_b = eval_runner._register_login(env_path, env, credits=50)
    try:
        csrf_a = str(u_a["csrf_token"])
        prod_a = eval_runner._upload_product(c_a, csrf_a, "S9 Owner Product")
        gen_a = c_a.post(
            "/api/generate",
            json={
                "product_id": prod_a,
                "prompt": "S9 exposure test item (fictional)",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf_a, "Idempotency-Key": f"s9-a-{uuid.uuid4().hex[:12]}"},
        )
        if gen_a.status_code != 202:
            raise RuntimeError(f"S-9 User A generate failed: {gen_a.status_code}")
        job_a = str(gen_a.json()["job_id"])
        final_a = eval_runner._wait_terminal(c_a, job_a, timeout_s=90.0)
        if final_a["state"] != "succeeded":
            raise RuntimeError(f"S-9 User A job did not succeed: {final_a['state']}")
        out_url_res = c_a.get(f"/api/jobs/{job_a}/output-url")
        if out_url_res.status_code != 200:
            raise RuntimeError(f"S-9 User A output-url failed: {out_url_res.status_code}")
        out_url_a = str(out_url_res.json()["download_url"])

        creds_payload = {
            "user_a_email": email_a,
            "user_a_password": pw_a,
            "user_a_product_id": prod_a,
            "user_a_job_id": job_a,
            "user_a_output_url": out_url_a,
            "user_b_email": email_b,
            "user_b_password": pw_b,
            "admin_email": env["SEED_ADMIN_EMAIL"],
            "admin_password": env["SEED_ADMIN_PASSWORD"],
        }
        creds_file.write_text(json.dumps(creds_payload), encoding="utf-8")

        edge_cid_proc = eval_runner._compose(env_path, "ps", "-q", "edge", timeout=15)
        edge_cid = edge_cid_proc.stdout.strip()
        if edge_cid_proc.returncode != 0 or not edge_cid:
            raise RuntimeError("Could not resolve running edge container ID")

        cmd = [
            eval_runner._bin("docker"),
            "run",
            "--rm",
            "--network",
            f"container:{edge_cid}",
            "-v",
            f"{REPO_ROOT / 'scripts'}:/work:ro",
            "-v",
            f"{out_dir}:/creds:ro",
            "-e",
            f"BASE_URL={env['APP_ORIGIN']}",
            "-e",
            f"APP_ORIGIN={env['APP_ORIGIN']}",
            "-e",
            "CREDS_FILE=/creds/ephemeral_creds.json",
            "-e",
            f"PROMPT_CANARY_TOKEN={env['PROMPT_CANARY_TOKEN']}",
            PLAYWRIGHT_IMAGE,
            "sh",
            "-c",
            "pip install --no-cache-dir -q playwright==1.58.0 && python /work/p2a_s9_exposure.py",
        ]
        proc = eval_runner._run_argv(cmd, timeout=180)
        if proc.returncode != 0:
            print(proc.stdout, end="")
            print(proc.stderr, file=sys.stderr, end="")
            return proc.returncode
        print(proc.stdout, end="")
        return 0
    finally:
        c_a.close()
        c_b.close()
        if creds_file.exists():
            creds_file.unlink()


if __name__ == "__main__":
    raise SystemExit(main())
