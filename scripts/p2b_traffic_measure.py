#!/usr/bin/env python3
"""Host wrapper for TASK P2b-M real-browser frontend traffic measurement.

Creates 3 fresh FICTIONAL users (50 credits, 1 PNG product each, 0 prior jobs),
runs scripts/p2b_traffic_inner.py inside the pinned Playwright Chromium container,
captures edge JSON access logs for exact 429 source attribution (edge vs application),
and emits sanitized JSON summary to stdout (raw logs saved under outputs/P2b-M/).
"""

from __future__ import annotations

import collections
import datetime as dt
import json
import pathlib
import re
import sys
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402

PLAYWRIGHT_IMAGE = (
    "mcr.microsoft.com/playwright/python:v1.58.0-noble"
    "@sha256:678457c4c323b981d8b4befc57b95366bb1bb6aa30057b1269f6b171e8d9975a"
)
TS_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z\s+")


def _correlate_edge_logs(raw_log: str, req_ids_429: set[str]) -> dict[str, object]:
    matched_429: dict[str, dict[str, object]] = {}
    all_429_edge = 0
    all_429_app = 0
    all_429_other = 0
    for raw_line in raw_log.splitlines():
        body = TS_PREFIX.sub("", raw_line.strip())
        if not body.startswith("{"):
            continue
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            continue
        if obj.get("service") != "edge":
            continue
        status_val = obj.get("status")
        if not isinstance(status_val, int) or status_val != 429:
            continue
        rid_val = obj.get("request_id")
        rid = str(rid_val) if rid_val is not None else ""
        up_val = obj.get("upstream_status")
        up = str(up_val) if up_val is not None else ""
        if up == "429":
            src = "application"
            all_429_app += 1
        elif up == "":
            src = "edge"
            all_429_edge += 1
        else:
            src = f"other:{up}"
            all_429_other += 1
        if rid in req_ids_429:
            path_val = obj.get("path")
            method_val = obj.get("method")
            matched_429[rid] = {
                "path": str(path_val) if path_val is not None else "",
                "method": str(method_val) if method_val is not None else "",
                "upstream_status": up,
                "source": src,
            }
    src_counts: collections.Counter[str] = collections.Counter(
        str(v["source"]) for v in matched_429.values()
    )
    return {
        "window_total_429_edge": all_429_edge,
        "window_total_429_application": all_429_app,
        "window_total_429_other": all_429_other,
        "matched_browser_429_count": len(matched_429),
        "matched_browser_429_sources": dict(sorted(src_counts.items())),
        "matched_browser_429_details": list(matched_429.values())[:20],
    }


def _running_edge_image() -> str:
    proc = eval_runner._run_argv(
        [
            eval_runner._bin("docker"),
            "inspect",
            "--format",
            "{{.Config.Image}}",
            "secure-ad-studio-edge-1",
        ],
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to inspect running edge image: {proc.stderr}")
    return proc.stdout.strip()


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)
    out_dir = REPO_ROOT / "outputs" / "P2b-M"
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
            eval_runner._upload_product(c, csrf, f"P2b-M Product {tab_count}t")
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

        edge_image = _running_edge_image()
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
            PLAYWRIGHT_IMAGE,
            "sh",
            "-c",
            "pip install --no-cache-dir -q playwright==1.58.0 && python /work/p2b_traffic_inner.py",
        ]
        proc = eval_runner._run_argv(cmd, timeout=900)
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
        sanitized_groups: list[dict[str, object]] = []
        for g in parsed["groups"]:
            for s in g["summaries"]:
                events_429 = s.get("http_429_events")
                if isinstance(events_429, list):
                    for ev in events_429:
                        rid_val = ev.get("request_id")
                        if rid_val is not None and str(rid_val):
                            req_ids_429.add(str(rid_val))
            sanitized_groups.append(
                {
                    "tab_count": g["tab_count"],
                    "summaries": g["summaries"],
                    "ui_observations": g["ui_observations"],
                }
            )

        edge_corr = _correlate_edge_logs(raw_log, req_ids_429)
        final_out = {
            "measurement_label": "MEASURED_REAL_FRONTEND_BROWSER",
            "window_since_utc": since_iso,
            "finished_utc": dt.datetime.now(dt.UTC).isoformat(),
            "running_edge_image": edge_image,
            "browser_image": PLAYWRIGHT_IMAGE,
            "edge_log_429_correlation": edge_corr,
            "groups": sanitized_groups,
        }
        print(json.dumps(final_out, indent=2))
        return 0
    finally:
        for c in clients:
            c.close()
        if creds_file.exists():
            creds_file.unlink()


if __name__ == "__main__":
    raise SystemExit(main())
