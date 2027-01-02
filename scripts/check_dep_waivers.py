#!/usr/bin/env python3
"""Evaluate pip-audit JSON against infra/dep-scanner/dep_waivers.json (O-5, C-2).

Reuses infra/dep-scanner/scanner.py directly so CI (.github/workflows/dep-scan.yml)
and the scheduled in-stack scanner enforce the exact same waiver policy:
- Unexpired waiver: emits warning annotation, exits 0 (if no unwaived/expired issues).
- Unwaived advisory: emits error annotation, exits 1.
- Expired waiver: emits error annotation, exits 1.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "infra" / "dep-scanner"))
import scanner as dep_scanner  # noqa: E402


def evaluate_policy(
    pip_audit_json: str,
    waivers_path: pathlib.Path,
    now_utc: dt.datetime,
) -> tuple[int, dict[str, object], list[str]]:
    waivers = dep_scanner.load_waivers(waivers_path)
    classified = dep_scanner.classify_advisories(pip_audit_json, waivers, now_utc)
    annotations: list[str] = []

    waived_details = classified["waived_details"]
    if isinstance(waived_details, list):
        for item in waived_details:
            if isinstance(item, dict):
                annotations.append(
                    "::warning title=Waived Dependency Advisory::"
                    f"{item['id']} in {item['package']}=={item['version']} "
                    f"(owner={item['owner']}, expires={item['expires_date']})"
                )

    expired_ids = classified["expired_waiver_ids"]
    if isinstance(expired_ids, list):
        for wid in expired_ids:
            annotations.append(f"::error title=Expired Dependency Waiver::Waiver {wid} has expired")

    unwaived_ids = classified["unwaived_ids"]
    if isinstance(unwaived_ids, list):
        for vid in unwaived_ids:
            annotations.append(f"::error title=Unwaived Dependency Advisory::{vid}")

    raw_critical = classified["critical_count"]
    raw_expired = classified["expired_waiver_count"]
    if not isinstance(raw_critical, int) or not isinstance(raw_expired, int):
        raise ValueError("Unexpected classifier output: counts must be integers")
    exit_code = 1 if (raw_critical > 0 or raw_expired > 0) else 0
    return exit_code, classified, annotations


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Enforce dep_waivers.json policy on pip-audit JSON output"
    )
    parser.add_argument("--pip-audit-json", required=True, help="Path to pip-audit JSON output")
    parser.add_argument(
        "--waivers-file",
        default=str(REPO_ROOT / "infra" / "dep-scanner" / "dep_waivers.json"),
        help="Path to dep_waivers.json",
    )
    parser.add_argument(
        "--now-utc",
        default=None,
        help="Optional ISO-8601 UTC timestamp override for deterministic tests",
    )
    args = parser.parse_args()

    json_path = pathlib.Path(args.pip_audit_json)
    if not json_path.is_file():
        raise FileNotFoundError(f"Missing pip-audit JSON file: {json_path}")
    raw_json = json_path.read_text(encoding="utf-8")
    now_utc = (
        dep_scanner._parse_iso_utc(args.now_utc)
        if args.now_utc is not None
        else dt.datetime.now(dt.UTC)
    )
    exit_code, classified, annotations = evaluate_policy(
        raw_json, pathlib.Path(args.waivers_file), now_utc
    )
    for line in annotations:
        print(line)
    print(json.dumps({"exit_code": exit_code, **classified}, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
