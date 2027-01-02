#!/usr/bin/env python3
"""Scheduled in-stack dependency scanner using pip-audit (O-5, P2c-FIX).

Separates unwaived advisories (critical_count -> critical alert) from active,
unexpired waived advisories (waived_count + earliest expiry -> warning alerts).
Expired waivers are fail-safe: matched advisories are counted as unwaived critical.
"""

from __future__ import annotations

import datetime as dt
import http.client
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import threading
import urllib.parse


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if val is None or not val.strip():
        raise RuntimeError(f"Missing required env var: {name}")
    return val.strip()


def _parse_iso_utc(raw: str) -> dt.datetime:
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    parsed = dt.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"Waiver expiry must include timezone offset: {raw}")
    return parsed.astimezone(dt.UTC)


def load_waivers(path: pathlib.Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing required waiver file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    waivers = data.get("waivers")
    if not isinstance(waivers, list):
        raise ValueError("Waiver file must contain a 'waivers' list")
    validated: list[dict[str, str]] = []
    for item in waivers:
        if not isinstance(item, dict):
            raise ValueError("Each waiver entry must be an object")
        for key in ("id", "package", "version", "owner", "expires_date", "expires_utc", "reason"):
            val = item.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Waiver missing non-empty string field '{key}'")
        _parse_iso_utc(item["expires_utc"])
        validated.append({k: str(v) for k, v in item.items()})
    return validated


def classify_advisories(
    pip_audit_json: str,
    waivers: list[dict[str, str]],
    now_utc: dt.datetime,
) -> dict[str, object]:
    data = json.loads(pip_audit_json)
    deps = data.get("dependencies")
    if not isinstance(deps, list):
        raise ValueError("Unexpected pip-audit JSON: missing dependencies list")

    active_by_id: dict[str, dict[str, str]] = {}
    expired_waiver_ids: list[str] = []
    for w in waivers:
        exp_dt = _parse_iso_utc(w["expires_utc"])
        if exp_dt > now_utc:
            active_by_id[w["id"]] = w
        else:
            expired_waiver_ids.append(w["id"])

    unwaived_ids: list[str] = []
    waived_details: list[dict[str, str]] = []
    earliest_expiry_epoch: float | None = None

    for dep in deps:
        if not isinstance(dep, dict):
            continue
        pkg = str(dep.get("name")) if dep.get("name") is not None else "unknown"
        ver = str(dep.get("version")) if dep.get("version") is not None else "unknown"
        vulns = dep.get("vulns")
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id")) if vuln.get("id") is not None else "unknown"
            waiver = active_by_id.get(vid)
            if waiver is not None and waiver["package"].lower() == pkg.lower():
                exp_epoch = _parse_iso_utc(waiver["expires_utc"]).timestamp()
                if earliest_expiry_epoch is None or exp_epoch < earliest_expiry_epoch:
                    earliest_expiry_epoch = exp_epoch
                waived_details.append(
                    {
                        "id": vid,
                        "package": pkg,
                        "version": ver,
                        "owner": waiver["owner"],
                        "expires_date": waiver["expires_date"],
                        "expires_utc": waiver["expires_utc"],
                    }
                )
            else:
                unwaived_ids.append(vid)

    return {
        "critical_count": len(unwaived_ids),
        "unwaived_ids": unwaived_ids,
        "waived_count": len(waived_details),
        "waived_details": waived_details,
        "waived_earliest_expiry_epoch": earliest_expiry_epoch,
        "expired_waiver_count": len(expired_waiver_ids),
        "expired_waiver_ids": expired_waiver_ids,
    }


def _post_json(ingest_url: str, payload: dict[str, object]) -> None:
    parsed = urllib.parse.urlparse(ingest_url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "obs-hub"):
        raise ValueError(f"Refusing unexpected ingest URL: {ingest_url}")
    port = parsed.port if parsed.port is not None else 80
    path = parsed.path if parsed.path else "/"
    body = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPConnection(parsed.hostname, port, timeout=15)
    try:
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8")
        if resp.status >= 400:
            raise RuntimeError(f"obs-hub ingest rejected ({resp.status}): {resp_body}")
    finally:
        conn.close()


def run_once(req_path: pathlib.Path, waiver_path: pathlib.Path, ingest_url: str) -> None:
    waivers = load_waivers(waiver_path)
    cache_dir = str(pathlib.Path(tempfile.gettempdir()) / "pip-audit-cache")
    proc = subprocess.run(  # noqa: S603 - explicit argv invoking installed pip-audit
        [
            sys.executable,
            "-m",
            "pip_audit",
            "-r",
            str(req_path),
            "--no-deps",
            "--disable-pip",
            "--cache-dir",
            cache_dir,
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ],
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        print(
            json.dumps(
                {
                    "event": "dep_scan_failed",
                    "returncode": proc.returncode,
                    "stderr": proc.stderr[-300:],
                }
            ),
            flush=True,
        )
        return
    now_utc = dt.datetime.now(dt.UTC)
    classified = classify_advisories(proc.stdout, waivers, now_utc)
    payload: dict[str, object] = {
        **classified,
        "scanner": "pip-audit==2.10.1",
        "label": "SCHEDULED_IN_STACK_SCAN",
    }
    _post_json(ingest_url, payload)
    print(json.dumps({"event": "dep_scan_completed", **payload}), flush=True)


def main() -> int:
    req_path = pathlib.Path(_require_env("DEP_SCAN_REQUIREMENTS_PATH"))
    waiver_path = pathlib.Path(_require_env("DEP_SCAN_WAIVERS_PATH"))
    ingest_url = _require_env("OBS_HUB_DEP_SCAN_URL")
    interval_s = float(_require_env("DEP_SCAN_INTERVAL_SECONDS"))
    if interval_s < 60:
        raise ValueError("DEP_SCAN_INTERVAL_SECONDS must be >= 60")

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(
        json.dumps(
            {
                "event": "dep_scanner_started",
                "requirements": str(req_path),
                "waivers": str(waiver_path),
                "interval_seconds": interval_s,
            }
        ),
        flush=True,
    )
    while not stop_event.is_set():
        try:
            run_once(req_path, waiver_path, ingest_url)
        except Exception as exc:  # noqa: BLE001 - keep scheduler alive and emit error event
            print(
                json.dumps(
                    {
                        "event": "dep_scan_error",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:300],
                    }
                ),
                flush=True,
            )
        stop_event.wait(timeout=interval_s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
