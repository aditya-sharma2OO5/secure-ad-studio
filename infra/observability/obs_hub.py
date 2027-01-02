#!/usr/bin/env python3
"""Local Alertmanager webhook receiver + synthetic/dep-scan metrics hub (O-1, O-4..O-7).

Stdlib only (zero new dependencies, zero external services, zero secrets).
Missing journey / dependency-scan metrics are intentionally NOT emitted as 0 so
Prometheus absent(...) alerts fire honestly (AGENTS.md HR-A2).
"""

from __future__ import annotations

import datetime as dt
import http.server
import json
import os
import pathlib
import threading
import time
from typing import Any

LISTEN_HOST = "0.0.0.0"  # noqa: S104 - container internal obs_net endpoint
LISTEN_PORT = 9104
DATA_DIR = pathlib.Path(os.environ["OBS_DATA_DIR"])
ALERTS_LOG = DATA_DIR / "alerts.jsonl"
JOURNEY_LOG = DATA_DIR / "journey.jsonl"
JOURNEY_STATE = DATA_DIR / "journey_state.json"
DEP_SCAN_STATE = DATA_DIR / "dep_scan_state.json"

_LOCK = threading.Lock()
_ALERTS_RECEIVED: dict[str, int] = {"firing": 0, "resolved": 0}
_JOURNEY_RUNS: dict[str, int] = {"success": 0, "failure": 0}
_JOURNEY_LATEST: dict[str, Any] | None = None
_DEP_SCAN_LATEST: dict[str, Any] | None = None


def _utc_now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


def _load_persisted_state() -> None:
    global _JOURNEY_LATEST, _DEP_SCAN_LATEST
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if JOURNEY_STATE.is_file():
        _JOURNEY_LATEST = json.loads(JOURNEY_STATE.read_text(encoding="utf-8"))
    if DEP_SCAN_STATE.is_file():
        _DEP_SCAN_LATEST = json.loads(DEP_SCAN_STATE.read_text(encoding="utf-8"))


def _write_json_atomic(path: pathlib.Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _append_jsonl(path: pathlib.Path, payload: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload) + "\n")


def _tail_jsonl(path: pathlib.Path, limit: int = 200) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines[-limit:] if line.strip()]


def _prom_label_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_metrics() -> str:
    lines: list[str] = [
        "# HELP sas_alerts_received_total Alertmanager webhook notifications received.",
        "# TYPE sas_alerts_received_total counter",
    ]
    with _LOCK:
        for st in ("firing", "resolved"):
            lines.append(f'sas_alerts_received_total{{status="{st}"}} {_ALERTS_RECEIVED[st]}')
        lines.extend(
            [
                "# HELP sas_synthetic_journey_runs_total Completed synthetic browser journeys.",
                "# TYPE sas_synthetic_journey_runs_total counter",
            ]
        )
        for outcome in ("success", "failure"):
            lines.append(
                f'sas_synthetic_journey_runs_total{{outcome="{outcome}"}} {_JOURNEY_RUNS[outcome]}'
            )
        if _JOURNEY_LATEST is not None:
            val = 1 if _JOURNEY_LATEST["success"] else 0
            dur = float(_JOURNEY_LATEST["duration_seconds"])
            ts = float(_JOURNEY_LATEST["ts_epoch"])
            lines.extend(
                [
                    "# HELP sas_synthetic_journey_success 1 if latest browser journey succeeded.",
                    "# TYPE sas_synthetic_journey_success gauge",
                    f"sas_synthetic_journey_success {val}",
                    "# HELP sas_synthetic_journey_duration_seconds Latest journey duration.",
                    "# TYPE sas_synthetic_journey_duration_seconds gauge",
                    f"sas_synthetic_journey_duration_seconds {dur:.4f}",
                    "# HELP sas_synthetic_journey_last_run_timestamp_seconds Unix ts of last run.",
                    "# TYPE sas_synthetic_journey_last_run_timestamp_seconds gauge",
                    f"sas_synthetic_journey_last_run_timestamp_seconds {ts:.3f}",
                ]
            )
        if _DEP_SCAN_LATEST is not None:
            crit = int(_DEP_SCAN_LATEST["critical_count"])
            waived = int(_DEP_SCAN_LATEST["waived_count"])
            ts = float(_DEP_SCAN_LATEST["ts_epoch"])
            lines.extend(
                [
                    "# HELP sas_dependency_critical_vulns_count Unwaived advisories from scan.",
                    "# TYPE sas_dependency_critical_vulns_count gauge",
                    f"sas_dependency_critical_vulns_count {crit}",
                    "# HELP sas_dependency_waived_vulns_count Active waived advisories from scan.",
                    "# TYPE sas_dependency_waived_vulns_count gauge",
                    f"sas_dependency_waived_vulns_count {waived}",
                    "# HELP sas_dependency_scan_last_run_timestamp_seconds Unix ts of last scan.",
                    "# TYPE sas_dependency_scan_last_run_timestamp_seconds gauge",
                    f"sas_dependency_scan_last_run_timestamp_seconds {ts:.3f}",
                ]
            )
            earliest_exp = _DEP_SCAN_LATEST.get("waived_earliest_expiry_epoch")
            if isinstance(earliest_exp, (int, float)):
                lines.extend(
                    [
                        "# HELP sas_dependency_waived_earliest_expiry_timestamp_seconds "
                        "Earliest Unix expiry among active waived advisories.",
                        "# TYPE sas_dependency_waived_earliest_expiry_timestamp_seconds gauge",
                        f"sas_dependency_waived_earliest_expiry_timestamp_seconds "
                        f"{float(earliest_exp):.3f}",
                    ]
                )
            waived_details = _DEP_SCAN_LATEST.get("waived_details")
            if isinstance(waived_details, list) and waived_details:
                lines.extend(
                    [
                        "# HELP sas_dependency_waiver_info Active waived advisory details.",
                        "# TYPE sas_dependency_waiver_info gauge",
                    ]
                )
                for item in waived_details:
                    if not isinstance(item, dict):
                        continue
                    adv = _prom_label_escape(str(item.get("id")))
                    pkg = _prom_label_escape(str(item.get("package")))
                    owner = _prom_label_escape(str(item.get("owner")))
                    exp = _prom_label_escape(str(item.get("expires_date")))
                    lines.append(
                        f'sas_dependency_waiver_info{{advisory_id="{adv}",package="{pkg}",'
                        f'waiver_owner="{owner}",expires="{exp}"}} 1'
                    )
    return "\n".join(lines) + "\n"


class ObsHubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _send_json(self, code: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            raise ValueError("Missing Content-Length")
        length = int(raw_len)
        if length < 0 or length > 1024 * 1024:
            raise ValueError("Invalid Content-Length")
        body = self.rfile.read(length)
        parsed = json.loads(body.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSON object")
        return parsed

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if self.path == "/metrics":
            body = render_metrics().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/alerts":
            with _LOCK:
                rows = _tail_jsonl(ALERTS_LOG)
            self._send_json(200, {"alerts": rows})
            return
        if self.path == "/api/journey":
            with _LOCK:
                rows = _tail_jsonl(JOURNEY_LOG)
                latest = _JOURNEY_LATEST
            self._send_json(200, {"latest": latest, "history": rows})
            return
        if self.path == "/api/dep-scan":
            with _LOCK:
                latest = _DEP_SCAN_LATEST
            self._send_json(200, {"latest": latest})
            return
        self._send_json(404, {"detail": "Not found"})

    def do_POST(self) -> None:
        global _JOURNEY_LATEST, _DEP_SCAN_LATEST
        try:
            payload = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(400, {"detail": str(exc)})
            return

        if self.path == "/webhook/alerts":
            alerts = payload.get("alerts")
            if not isinstance(alerts, list):
                self._send_json(400, {"detail": "alerts list required"})
                return
            now_iso = _utc_now()
            saved = 0
            with _LOCK:
                for item in alerts:
                    if not isinstance(item, dict):
                        continue
                    raw_labels = item.get("labels")
                    labels = raw_labels if isinstance(raw_labels, dict) else {}
                    raw_ann = item.get("annotations")
                    ann = raw_ann if isinstance(raw_ann, dict) else {}
                    st = str(item.get("status")) if item.get("status") is not None else "unknown"
                    if st in _ALERTS_RECEIVED:
                        _ALERTS_RECEIVED[st] += 1
                    record = {
                        "received_utc": now_iso,
                        "status": st,
                        "alertname": labels.get("alertname"),
                        "severity": labels.get("severity"),
                        "owner": labels.get("owner"),
                        "runbook": ann.get("runbook"),
                        "summary": ann.get("summary"),
                        "startsAt": item.get("startsAt"),
                        "endsAt": item.get("endsAt"),
                    }
                    _append_jsonl(ALERTS_LOG, record)
                    print(json.dumps({"event": "alert_webhook", **record}), flush=True)
                    saved += 1
            self._send_json(200, {"saved": saved})
            return

        if self.path == "/ingest/journey":
            if not isinstance(payload.get("success"), bool) or "duration_seconds" not in payload:
                self._send_json(400, {"detail": "success (bool) and duration_seconds required"})
                return
            record = {
                "ts_utc": _utc_now(),
                "ts_epoch": time.time(),
                "success": payload["success"],
                "duration_seconds": float(payload["duration_seconds"]),
                "failure_reason": payload.get("failure_reason"),
                "request_id": payload.get("request_id"),
                "job_id": payload.get("job_id"),
                "credits_before": payload.get("credits_before"),
                "credits_after": payload.get("credits_after"),
            }
            outcome = "success" if record["success"] else "failure"
            with _LOCK:
                _JOURNEY_LATEST = record
                _JOURNEY_RUNS[outcome] += 1
                _write_json_atomic(JOURNEY_STATE, record)
                _append_jsonl(JOURNEY_LOG, record)
            print(json.dumps({"event": "synthetic_journey", **record}), flush=True)
            self._send_json(200, {"recorded": True})
            return

        if self.path == "/ingest/dep-scan":
            if "critical_count" not in payload or not isinstance(payload["critical_count"], int):
                self._send_json(400, {"detail": "critical_count (int) required"})
                return
            if payload["critical_count"] < 0:
                self._send_json(400, {"detail": "critical_count must be >= 0"})
                return
            raw_waived = payload.get("waived_count")
            if raw_waived is None:
                waived_count = 0
            elif isinstance(raw_waived, int) and raw_waived >= 0:
                waived_count = raw_waived
            else:
                self._send_json(400, {"detail": "waived_count must be a non-negative int"})
                return
            raw_details = payload.get("waived_details")
            waived_details = raw_details if isinstance(raw_details, list) else []
            raw_exp = payload.get("waived_earliest_expiry_epoch")
            earliest_exp = float(raw_exp) if isinstance(raw_exp, (int, float)) else None
            raw_expired_cnt = payload.get("expired_waiver_count")
            expired_cnt = (
                raw_expired_cnt if isinstance(raw_expired_cnt, int) and raw_expired_cnt >= 0 else 0
            )
            record = {
                "ts_utc": _utc_now(),
                "ts_epoch": time.time(),
                "critical_count": payload["critical_count"],
                "waived_count": waived_count,
                "expired_waiver_count": expired_cnt,
                "waived_earliest_expiry_epoch": earliest_exp,
                "waived_details": waived_details,
                "scanner": str(payload.get("scanner")) if payload.get("scanner") else "unknown",
                "label": str(payload.get("label")) if payload.get("label") else "SCAN",
            }
            with _LOCK:
                _DEP_SCAN_LATEST = record
                _write_json_atomic(DEP_SCAN_STATE, record)
            print(json.dumps({"event": "dep_scan_ingested", **record}), flush=True)
            self._send_json(200, {"recorded": True})
            return

        self._send_json(404, {"detail": "Not found"})


def main() -> int:
    _load_persisted_state()
    server = http.server.ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), ObsHubHandler)
    print(json.dumps({"event": "obs_hub_started", "port": LISTEN_PORT}), flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
