#!/usr/bin/env python3
"""Host wrapper for TASK P2b-FE real-browser traffic + forced-429 drill measurement."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import sys
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402
import p2b_traffic_measure  # noqa: E402


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)
    out_dir = REPO_ROOT / "outputs" / "P2b-FE"
    tmp_dir = out_dir / "traffic_tmp"
    shots_dir = out_dir / "screenshots"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    shots_dir.mkdir(parents=True, exist_ok=True)
    creds_file = tmp_dir / "ephemeral_creds.json"
    edge_log_file = out_dir / "traffic_edge.log"

    groups_payload: list[dict[str, object]] = []
    clients = []
    try:
        for tab_count, include_loads in ((1, True), (2, False), (3, False)):
            c, u, email, pw = eval_runner._register_login(env_path, env, credits=50)
            clients.append(c)
            csrf = str(u["csrf_token"])
            eval_runner._upload_product(c, csrf, f"P2b-FE Product {tab_count}t")
            out_resp = c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
            if out_resp.status_code != 200:
                raise RuntimeError(f"Setup logout failed for {tab_count}t: {out_resp.status_code}")
            groups_payload.append(
                {
                    "tab_count": tab_count,
                    "email": email,
                    "password": pw,
                    "include_initial_loads": include_loads,
                }
            )
            time.sleep(1.0)

        creds_file.write_text(json.dumps({"groups": groups_payload}), encoding="utf-8")
        edge_image = p2b_traffic_measure._running_edge_image()
        edge_cid_proc = eval_runner._compose(env_path, "ps", "-q", "edge", timeout=15)
        edge_cid = edge_cid_proc.stdout.strip()
        if edge_cid_proc.returncode != 0 or not edge_cid:
            raise RuntimeError("Could not resolve running edge container ID")

        time.sleep(3.0)
        since_iso = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        cmd = [
            eval_runner._bin("docker"),
            "run",
            "--rm",
            "--network",
            f"container:{edge_cid}",
            "-v",
            f"{REPO_ROOT / 'scripts'}:/work:ro",
            "-v",
            f"{tmp_dir}:/creds:ro",
            "-v",
            f"{shots_dir}:/shots",
            "-e",
            f"BASE_URL={env['APP_ORIGIN']}",
            "-e",
            "CREDS_FILE=/creds/ephemeral_creds.json",
            "-e",
            "SHOTS_DIR=/shots",
            p2b_traffic_measure.PLAYWRIGHT_IMAGE,
            "sh",
            "-c",
            "pip install --no-cache-dir -q playwright==1.58.0 && "
            "python /work/p2b_fe_traffic_inner.py",
        ]
        proc = eval_runner._run_argv(cmd, timeout=960)
        if proc.returncode != 0:
            print(proc.stdout, end="")
            print(proc.stderr, file=sys.stderr, end="")
            return proc.returncode

        time.sleep(2.0)
        log_proc = eval_runner._run_argv(
            [
                eval_runner._bin("docker"),
                "logs",
                "--timestamps",
                "--since",
                since_iso,
                "secure-ad-studio-edge-1",
            ],
            timeout=30,
        )
        raw_log = f"{log_proc.stdout}\n{log_proc.stderr}"
        edge_log_file.write_text(raw_log, encoding="utf-8")

        parsed = json.loads(proc.stdout)
        req_ids_429: set[str] = set()
        for g in parsed["groups"]:
            for s in g["summaries"]:
                evs = s.get("http_429_events")
                if isinstance(evs, list):
                    for ev in evs:
                        rid_val = ev.get("request_id")
                        if rid_val is not None and str(rid_val):
                            req_ids_429.add(str(rid_val))
        edge_corr = p2b_traffic_measure._correlate_edge_logs(raw_log, req_ids_429)

        # Evaluate declared P2b-FE pass criteria against measured groups.
        all_summaries = [s for g in parsed["groups"] for s in g["summaries"]]
        any_429 = any(int(str(s["http_429_count"])) > 0 for s in all_summaries)
        max_60s_reads = max(int(str(s["peak_60s_api_reads"])) for s in all_summaries)
        drill = next(
            (g["forced_429_drill"] for g in parsed["groups"] if g["forced_429_drill"] is not None),
            None,
        )
        drill_ok = bool(
            isinstance(drill, dict)
            and drill["backoff_respected"] is True
            and drill["banner_cleared_after_recovery"] is True
        )
        criteria = {
            "no_429_1_2_3_tabs": not any_429,
            "under_90_reads_60s_1_2_3_tabs": max_60s_reads < 90,
            "max_peak_60s_api_reads": max_60s_reads,
            "banner_clears_and_backoff_respected_drill": drill_ok,
            "overall_pass": (not any_429) and (max_60s_reads < 90) and drill_ok,
        }
        final_out = {
            "measurement_label": "MEASURED_REAL_FRONTEND_BROWSER_P2B_FE",
            "window_since_utc": since_iso,
            "finished_utc": dt.datetime.now(dt.UTC).isoformat(),
            "running_edge_image": edge_image,
            "browser_image": p2b_traffic_measure.PLAYWRIGHT_IMAGE,
            "edge_log_429_correlation": edge_corr,
            "pass_criteria_eval": criteria,
            "groups": parsed["groups"],
        }
        print(json.dumps(final_out, indent=2))
        return 0 if criteria["overall_pass"] else 1
    finally:
        for c in clients:
            c.close()
        if creds_file.exists():
            creds_file.unlink()


if __name__ == "__main__":
    raise SystemExit(main())
