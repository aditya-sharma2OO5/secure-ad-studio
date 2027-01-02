#!/usr/bin/env python3
"""O-7 Incident Drill runner: localhost-API bundle gate, DRILL deploy, alert <= 5m, rollback.

Labels every artifact DRILL (or DRILL_REHEARSAL when --label is passed).
Never mutates frontend/src/: patches only a temporary copy of frontend/ inside --work-dir.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
OBS_HUB_ALERTS_URL = "http://127.0.0.1:9104/api/alerts"
OBS_HUB_JOURNEY_URL = "http://127.0.0.1:9104/api/journey"
ALERTMANAGER_ALERTS_URL = "http://127.0.0.1:9093/api/v2/alerts"


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _get_json(url: str) -> object:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ValueError(f"Refusing non-loopback HTTP URL: {url}")
    port = parsed.port if parsed.port is not None else 80
    path = parsed.path if parsed.path else "/"
    conn = http.client.HTTPConnection(parsed.hostname, port, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _make_localhost_drill_context(dst_dir: pathlib.Path, fault_mode: str) -> pathlib.Path:
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    shutil.copytree(
        REPO_ROOT / "frontend",
        dst_dir,
        ignore=shutil.ignore_patterns("node_modules", "dist"),
    )
    api_ts = dst_dir / "src" / "api.ts"
    text = api_ts.read_text(encoding="utf-8")
    if fault_mode == "generate-only":
        target = 'return requestJson<GenerateResult>("/api/generate", {'
        replacement = 'return requestJson<GenerateResult>("http://localhost:8000/api/generate", {'
    elif fault_mode == "all-api":
        target = "const response = await fetch(path, {"
        replacement = 'const response = await fetch("http://localhost:8000" + path, {'
    else:
        raise ValueError(f"Unsupported fault_mode: {fault_mode}")
    if target not in text:
        raise RuntimeError(f"Could not locate {fault_mode} patch target in frontend/src/api.ts")
    api_ts.write_text(text.replace(target, replacement, 1), encoding="utf-8")
    return dst_dir


def _run_ops(*args: str, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - explicit argv list to repo ops.py
        [sys.executable, str(REPO_ROOT / "scripts" / "ops.py"), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _wait_journey_fault(expected_needle: str, since_iso: str, timeout_s: int) -> str:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        journey_data = _get_json(OBS_HUB_JOURNEY_URL)
        if isinstance(journey_data, dict) and isinstance(journey_data.get("history"), list):
            for rec in reversed(journey_data["history"]):
                if (
                    isinstance(rec, dict)
                    and rec.get("success") is False
                    and str(rec.get("ts_utc")) >= since_iso
                    and expected_needle in str(rec.get("failure_reason"))
                ):
                    return str(rec.get("failure_reason"))
        time.sleep(2.0)
    raise TimeoutError(
        f"Synthetic journey did not report '{expected_needle}' after {since_iso} "
        f"within {timeout_s}s"
    )


def _wait_alert_event(status: str, since_iso: str, timeout_s: int) -> dict[str, object]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        obs_data = _get_json(OBS_HUB_ALERTS_URL)
        if isinstance(obs_data, dict) and isinstance(obs_data.get("alerts"), list):
            for rec in reversed(obs_data["alerts"]):
                if (
                    isinstance(rec, dict)
                    and rec.get("alertname") == "SyntheticJourneyFailing"
                    and rec.get("status") == status
                    and str(rec.get("received_utc")) >= since_iso
                ):
                    return dict(rec)
        time.sleep(2.0)
    raise TimeoutError(
        f"SyntheticJourneyFailing did not deliver status={status} within {timeout_s}s"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run O-7 localhost-API incident drill")
    parser.add_argument("--env-file", default=str(REPO_ROOT / ".env"))
    parser.add_argument("--good-tag", required=True, help="Known-good image tag to roll back to")
    parser.add_argument("--drill-tag", required=True, help="Tag for DRILL broken frontend image")
    parser.add_argument("--label", default="DRILL", help="Label (DRILL or DRILL_REHEARSAL)")
    parser.add_argument(
        "--fault-mode",
        choices=("generate-only", "all-api"),
        default="generate-only",
        help="generate-only breaks only POST /api/generate (login stays healthy)",
    )
    parser.add_argument(
        "--work-dir",
        default=str(REPO_ROOT / "outputs" / "P2c-FIX" / "drill_frontend_ctx"),
        help="Temporary directory for patched frontend copy",
    )
    args = parser.parse_args()

    work_dir = pathlib.Path(args.work_dir).resolve()
    env_file = str(pathlib.Path(args.env_file).resolve())
    _make_localhost_drill_context(work_dir, args.fault_mode)

    # 1. Verify normal D-7 build gate rejects the localhost bundle.
    gate_build = _run_ops(
        "build",
        "--env-file",
        env_file,
        "--tag",
        args.drill_tag,
        "--frontend-context",
        str(work_dir),
        timeout=600,
    )
    gate_rejected = gate_build.returncode != 0 and "local_url" in (
        gate_build.stdout + gate_build.stderr
    )
    if not gate_rejected:
        raise RuntimeError(
            f"Expected D-7 gate to reject localhost bundle; rc={gate_build.returncode}"
        )

    # 2. Verify DRILL override is refused in production profile.
    prod_env_path = work_dir.parent / "drill_prod_check.env"
    orig_env = pathlib.Path(env_file).read_text(encoding="utf-8")
    overrides = {
        "APP_ENV": "production",
        "ALLOW_FAILURE_INJECTION": "false",
        "SYNTHETIC_INSECURE_LOCAL_CA": "false",
        "TURNSTILE_MODE": "siteverify",
        "TURNSTILE_SITE_KEY": "prod-check-non-test-sitekey",
        "TURNSTILE_SECRET_KEY": "prod-check-non-test-secret",
    }
    prod_lines = []
    for ln in orig_env.splitlines():
        key = ln.split("=", 1)[0] if "=" in ln else ""
        prod_lines.append(f"{key}={overrides[key]}" if key in overrides else ln)
    prod_env_path.write_text("\n".join(prod_lines) + "\n", encoding="utf-8")
    try:
        prod_refuse = _run_ops(
            "build",
            "--env-file",
            str(prod_env_path),
            "--tag",
            args.drill_tag,
            "--frontend-context",
            str(work_dir),
            "--drill-allow-localhost-bundle",
            timeout=60,
        )
    finally:
        if prod_env_path.exists():
            prod_env_path.unlink()
    prod_override_refused = (
        prod_refuse.returncode == 2 and "forbidden when APP_ENV=production" in prod_refuse.stderr
    )
    if not prod_override_refused:
        raise RuntimeError(f"Expected production refusal; rc={prod_refuse.returncode}")

    # 3. Rebuild DRILL image with explicit non-prod override, confirm normal deploy still rejects.
    drill_build = _run_ops(
        "build",
        "--env-file",
        env_file,
        "--tag",
        args.drill_tag,
        "--frontend-context",
        str(work_dir),
        "--drill-allow-localhost-bundle",
        timeout=600,
    )
    if drill_build.returncode != 0:
        raise RuntimeError(f"DRILL build failed: {drill_build.stderr}")

    normal_deploy_refuse = _run_ops(
        "deploy",
        "--env-file",
        env_file,
        "--tag",
        args.drill_tag,
        "--previous-tag",
        args.good_tag,
        timeout=120,
    )
    normal_deploy_rejected = normal_deploy_refuse.returncode != 0 and "local_url" in (
        normal_deploy_refuse.stdout + normal_deploy_refuse.stderr
    )
    if not normal_deploy_rejected:
        raise RuntimeError(
            f"Expected normal deploy to reject DRILL image; rc={normal_deploy_refuse.returncode}"
        )

    # 4. Deploy DRILL image locally (non-prod override), time until SyntheticJourneyFailing fires.
    deploy_started_utc = _utc_now()
    drill_deploy = _run_ops(
        "deploy",
        "--env-file",
        env_file,
        "--tag",
        args.drill_tag,
        "--previous-tag",
        args.good_tag,
        "--drill-allow-localhost-bundle",
        "--drill-skip-smoke",
        timeout=300,
    )
    deploy_done_utc = _utc_now()
    if drill_deploy.returncode != 0:
        raise RuntimeError(f"DRILL deploy failed: {drill_deploy.stderr}")

    expected_needle = (
        "http://localhost:8000/api/generate"
        if args.fault_mode == "generate-only"
        else "localhost:8000"
    )
    try:
        # Wait specifically for the post-deploy journey hitting the injected fault,
        # not a transient ERR_CONNECTION_RESET during container recreate.
        latest_failure = _wait_journey_fault(
            expected_needle, deploy_done_utc.isoformat(), timeout_s=180
        )
        firing_ev = _wait_alert_event("firing", deploy_started_utc.isoformat(), timeout_s=180)
        firing_utc = dt.datetime.fromisoformat(str(firing_ev["received_utc"]))
        detect_s = round((firing_utc - deploy_done_utc).total_seconds(), 2)
    finally:
        # 5. Always roll back to known-good tag.
        rb_start_utc = _utc_now()
        rb = _run_ops("rollback", "--env-file", env_file, "--to-tag", args.good_tag, timeout=300)
        rb_done_utc = _utc_now()
    if rb.returncode != 0:
        raise RuntimeError(f"Rollback failed: {rb.stderr}")

    resolved_ev = _wait_alert_event("resolved", rb_start_utc.isoformat(), timeout_s=300)
    resolved_utc = dt.datetime.fromisoformat(str(resolved_ev["received_utc"]))
    recovery_s = round((resolved_utc - rb_done_utc).total_seconds(), 2)

    fault_matched = expected_needle in latest_failure

    summary = {
        "label": args.label,
        "fault_mode": args.fault_mode,
        "good_tag": args.good_tag,
        "drill_tag": args.drill_tag,
        "gate_rejected_localhost_build": gate_rejected,
        "production_refused_drill_override": prod_override_refused,
        "normal_deploy_rejected_drill_image": normal_deploy_rejected,
        "journey_failure_reason": latest_failure,
        "journey_fault_matched_expected": fault_matched,
        "deploy_started_utc": deploy_started_utc.isoformat(),
        "deploy_completed_utc": deploy_done_utc.isoformat(),
        "alert_firing_received_utc": firing_ev["received_utc"],
        "alert_starts_at": firing_ev.get("startsAt"),
        "detection_seconds_after_deploy": detect_s,
        "slo6_within_300s": detect_s <= 300.0,
        "rollback_started_utc": rb_start_utc.isoformat(),
        "rollback_completed_utc": rb_done_utc.isoformat(),
        "alert_resolved_received_utc": resolved_ev["received_utc"],
        "recovery_seconds_after_rollback": recovery_s,
    }
    print(json.dumps(summary, indent=2))
    return 0 if (summary["slo6_within_300s"] and fault_matched) else 1


if __name__ == "__main__":
    raise SystemExit(main())
