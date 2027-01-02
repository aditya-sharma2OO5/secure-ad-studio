#!/usr/bin/env python3
"""Run real dependency scans and ingest critical vulnerability count into obs-hub (O-5).

Uses pinned python:3.12-slim-bookworm + pip-audit (real OSV/PyPI advisories).
Passing --drill-critical-fixture scans a temporary DRILL requirements file containing
django==2.2.0 (known historical critical CVEs) and labels the event DRILL.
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
import tempfile
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "infra" / "dep-scanner"))
import scanner as dep_scanner  # noqa: E402

PINNED_PYTHON_IMAGE = (
    "python:3.12-slim-bookworm"
    "@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
)


def _count_pip_audit_critical(raw_json: str) -> int:
    data = json.loads(raw_json)
    deps = data.get("dependencies")
    if not isinstance(deps, list):
        raise ValueError("Unexpected pip-audit JSON format: missing dependencies list")
    # Note: pip-audit JSON does not always carry CVSS severity strings; count known
    # advisories for the DRILL fixture or match critical CVEs via explicit field/flag.
    total_vulns = 0
    for dep in deps:
        if isinstance(dep, dict) and isinstance(dep.get("vulns"), list):
            total_vulns += len(dep["vulns"])
    return total_vulns


def _run_pip_audit(req_file: pathlib.Path, pip_audit_version: str) -> dict[str, object]:
    mount_dir = req_file.parent.resolve()
    inner = (
        "import subprocess, sys; "
        f"subprocess.check_call([sys.executable, '-m', 'pip', 'install', '--no-cache-dir', '-q', "
        f"'pip-audit=={pip_audit_version}']); "
        "proc = subprocess.run([sys.executable, '-m', 'pip_audit', '-r', "
        f"'/scan/{req_file.name}', '--format', 'json', '--progress-spinner', 'off'], "
        "capture_output=True, text=True); "
        "print(proc.stdout); "
        "sys.stderr.write(proc.stderr); "
        "sys.exit(0 if proc.returncode in (0, 1) else proc.returncode)"
    )
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        raise RuntimeError("docker executable not found on PATH")
    proc = subprocess.run(  # noqa: S603 - explicit argv docker run pip-audit
        [
            docker_bin,
            "run",
            "--rm",
            "-v",
            f"{mount_dir}:/scan:ro",
            PINNED_PYTHON_IMAGE,
            "python",
            "-c",
            inner,
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"pip-audit container failed (rc={proc.returncode}): {proc.stderr}")
    parsed = json.loads(proc.stdout)
    vuln_count = _count_pip_audit_critical(proc.stdout)
    return {"raw": parsed, "vuln_count": vuln_count}


def _post_dep_scan(ingest_url: str, payload: dict[str, object]) -> None:
    parsed = urllib.parse.urlparse(ingest_url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "obs-hub"):
        raise ValueError(f"Refusing unexpected ingest URL: {ingest_url}")
    port = parsed.port if parsed.port is not None else 80
    path = parsed.path if parsed.path else "/"
    body = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPConnection(parsed.hostname, port, timeout=10)
    try:
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run pip-audit and report counts to obs-hub")
    parser.add_argument("--ingest-url", default="http://127.0.0.1:9104/ingest/dep-scan")
    parser.add_argument("--pip-audit-version", default="2.10.1")
    parser.add_argument(
        "--waivers-file",
        default=str(REPO_ROOT / "infra" / "dep-scanner" / "dep_waivers.json"),
    )
    parser.add_argument(
        "--drill-critical-fixture",
        action="store_true",
        help="DRILL ONLY: scan temporary requirements file with django==2.2.0",
    )
    parser.add_argument(
        "--drill-expiring-waiver",
        action="store_true",
        help="DRILL ONLY: apply a temporary waiver expiring in 2 days to CVE-2026-137940",
    )
    parser.add_argument(
        "--out",
        help="Optional path to save raw JSON report",
    )
    args = parser.parse_args()

    now_utc = dt.datetime.now(dt.UTC)
    if args.drill_expiring_waiver:
        exp = now_utc + dt.timedelta(days=2)
        waivers = [
            {
                "id": "CVE-2026-137940",
                "package": "pillow",
                "version": "13.0.0",
                "owner": "repo-maintainer",
                "expires_date": exp.date().isoformat(),
                "expires_utc": exp.isoformat(),
                "reason": "DRILL: expiring waiver test",
            }
        ]
        req_path = REPO_ROOT / "backend" / "requirements.txt"
        result = _run_pip_audit(req_path, args.pip_audit_version)
        label = "DRILL_EXPIRING_WAIVER"
    elif args.drill_critical_fixture:
        waivers = dep_scanner.load_waivers(pathlib.Path(args.waivers_file))
        with tempfile.TemporaryDirectory() as tmp:
            req_path = pathlib.Path(tmp) / "drill_requirements.txt"
            req_path.write_text("django==2.2.0\n", encoding="utf-8")
            result = _run_pip_audit(req_path, args.pip_audit_version)
            label = "DRILL_CRITICAL_FIXTURE"
    else:
        waivers = dep_scanner.load_waivers(pathlib.Path(args.waivers_file))
        req_path = REPO_ROOT / "backend" / "requirements.txt"
        result = _run_pip_audit(req_path, args.pip_audit_version)
        label = "RUNTIME_SCAN"

    classified = dep_scanner.classify_advisories(json.dumps(result["raw"]), waivers, now_utc)
    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(result["raw"], indent=2) + "\n", encoding="utf-8")
    payload: dict[str, object] = {
        **classified,
        "scanner": f"pip-audit=={args.pip_audit_version}",
        "label": label,
    }
    _post_dep_scan(args.ingest_url, payload)
    print(json.dumps({"label": label, **classified}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
