#!/usr/bin/env python3
"""Cross-platform operational CLI for secure-ad-studio (AGENTS.md HR-E4).

P0 implemented commands:
  check-tools          Inspect installed host tools and versions.
  check-no-fallbacks   Run scripts/check_no_fallbacks.py on the repository.
  check-frozen         Verify LF-normalized SHA-256 of frozen files against baseline.
  evidence             Execute a command and save output + metadata to a new dir.

Additional commands (up, deploy, rollback, backup, restore, eval, drill, verify)
will be added in P1-P4 alongside the components they operate on (no stubs).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import pathlib
import platform
import shutil
import subprocess
import sys
from typing import Sequence

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOL_PROBE_TIMEOUT_SECONDS = 15
EVIDENCE_DEFAULT_TIMEOUT_SECONDS = 300

FROZEN_BASELINE_REL = "scripts/frozen_baseline.json"

TOOL_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("git", ("--version",)),
    ("python", ("--version",)),
    ("python3", ("--version",)),
    ("node", ("--version",)),
    ("npm", ("--version",)),
    ("pnpm", ("--version",)),
    ("docker", ("--version",)),
    ("wsl", ("--status",)),
    ("k6", ("version",)),
    ("gitleaks", ("version",)),
    ("grype", ("version",)),
    ("osv-scanner", ("--version",)),
    ("pip-audit", ("--version",)),
    ("ruff", ("--version",)),
    ("mypy", ("--version",)),
    ("pytest", ("--version",)),
    ("gh", ("--version",)),
    ("terraform", ("--version",)),
    ("jq", ("--version",)),
    ("openssl", ("version",)),
    ("playwright", ("--version",)),
)


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def get_git_commit() -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=TOOL_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"UNKNOWN ({type(exc).__name__})"
    if proc.returncode != 0:
        return "NO_COMMIT_YET"
    return proc.stdout.strip()


def probe_tool(name: str, version_args: tuple[str, ...]) -> dict[str, object]:
    exe = shutil.which(name)
    if exe is None:
        return {
            "tool": name,
            "status": "MISSING",
            "path": None,
            "version_output": None,
            "exit_code": None,
        }
    try:
        proc = subprocess.run(
            [exe, *version_args],
            capture_output=True,
            text=True,
            timeout=TOOL_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "tool": name,
            "status": "TIMEOUT",
            "path": exe,
            "version_output": None,
            "exit_code": None,
        }
    except OSError as exc:
        return {
            "tool": name,
            "status": "ERROR",
            "path": exe,
            "version_output": str(exc),
            "exit_code": None,
        }
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    first_line = combined.splitlines()[0] if combined else ""
    return {
        "tool": name,
        "status": "OK" if proc.returncode == 0 else "NONZERO_EXIT",
        "path": exe,
        "version_output": first_line,
        "exit_code": proc.returncode,
    }


def cmd_check_tools(args: argparse.Namespace) -> int:
    results = [probe_tool(name, vargs) for name, vargs in TOOL_SPECS]
    payload: dict[str, object] = {
        "utc_time": utc_now_iso(),
        "os": platform.platform(),
        "python_executable": sys.executable,
        "python_version": sys.version.splitlines()[0],
        "git_commit": get_git_commit(),
        "tools": results,
    }
    text_lines = [
        f"UTC: {payload['utc_time']}",
        f"OS: {payload['os']}",
        f"Python: {payload['python_version']} ({payload['python_executable']})",
        f"Git commit: {payload['git_commit']}",
        "",
    ]
    for entry in results:
        line = (
            f"{str(entry['tool']):14s}  {str(entry['status']):12s}  "
            f"{entry['version_output'] if entry['version_output'] is not None else '-'}  "
            f"({entry['path'] if entry['path'] is not None else 'not on PATH'})"
        )
        text_lines.append(line)
    rendered = "\n".join(text_lines) + "\n"
    if args.out is not None:
        out_path = pathlib.Path(args.out)
        if out_path.exists():
            print(f"ERROR: refusing to overwrite existing file {out_path}", file=sys.stderr)
            return 2
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        json_path = out_path.with_suffix(".json")
        if json_path.exists():
            print(f"ERROR: refusing to overwrite existing file {json_path}", file=sys.stderr)
            return 2
        json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(rendered, end="")
    return 0


def cmd_check_no_fallbacks(_args: argparse.Namespace) -> int:
    checker = REPO_ROOT / "scripts" / "check_no_fallbacks.py"
    if not checker.is_file():
        print(f"ERROR: missing checker script {checker}", file=sys.stderr)
        return 2
    proc = subprocess.run(
        [sys.executable, str(checker), str(REPO_ROOT)],
        cwd=REPO_ROOT,
        timeout=EVIDENCE_DEFAULT_TIMEOUT_SECONDS,
        check=False,
    )
    return proc.returncode


def sha256_lf_normalized(path: pathlib.Path) -> str:
    raw = path.read_bytes()
    normalized = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(normalized).hexdigest()


def cmd_check_frozen(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.root).resolve() if args.root is not None else REPO_ROOT
    baseline_path = (
        pathlib.Path(args.baseline).resolve()
        if args.baseline is not None
        else root / FROZEN_BASELINE_REL
    )
    if not baseline_path.is_file():
        print(f"ERROR: missing frozen baseline file {baseline_path}", file=sys.stderr)
        return 2
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: unreadable frozen baseline {baseline_path}: {exc}", file=sys.stderr)
        return 2
    entries = baseline["files"]
    if not isinstance(entries, list) or not entries:
        print(f"ERROR: invalid frozen baseline entries in {baseline_path}", file=sys.stderr)
        return 2

    lines: list[str] = [
        f"UTC: {utc_now_iso()}",
        f"Root: {root}",
        f"Baseline: {baseline_path}",
        "Normalization: CRLF (\\r\\n) -> LF (\\n) before SHA-256",
    ]
    records: list[dict[str, object]] = []
    failures = 0
    for entry in entries:
        rel = entry["path"]
        expected_status = entry["status"]
        expected_sha = entry["sha256"]
        target = root / rel
        if expected_status == "ABSENT":
            if target.exists():
                failures += 1
                actual_sha = sha256_lf_normalized(target) if target.is_file() else "NON_FILE"
                lines.append(f"UNEXPECTED_PRESENT  {actual_sha}  {rel} (expected ABSENT)")
                records.append(
                    {
                        "path": rel,
                        "expected_status": expected_status,
                        "actual_status": "PRESENT",
                        "expected_sha256": None,
                        "actual_sha256": actual_sha,
                        "result": "FAIL",
                    }
                )
            else:
                lines.append(f"OK_ABSENT           {'-' * 64}  {rel}")
                records.append(
                    {
                        "path": rel,
                        "expected_status": expected_status,
                        "actual_status": "ABSENT",
                        "expected_sha256": None,
                        "actual_sha256": None,
                        "result": "OK",
                    }
                )
        elif expected_status == "PRESENT":
            if not isinstance(expected_sha, str) or len(expected_sha) != 64:
                print(f"ERROR: invalid expected sha256 for {rel} in baseline", file=sys.stderr)
                return 2
            if not target.is_file():
                failures += 1
                lines.append(f"MISSING             {'-' * 64}  {rel} (expected {expected_sha})")
                records.append(
                    {
                        "path": rel,
                        "expected_status": expected_status,
                        "actual_status": "ABSENT",
                        "expected_sha256": expected_sha,
                        "actual_sha256": None,
                        "result": "FAIL",
                    }
                )
            else:
                actual_sha = sha256_lf_normalized(target)
                if actual_sha == expected_sha:
                    lines.append(f"OK                  {actual_sha}  {rel}")
                    result = "OK"
                else:
                    failures += 1
                    lines.append(
                        f"MISMATCH            {actual_sha}  {rel} (expected {expected_sha})"
                    )
                    result = "FAIL"
                records.append(
                    {
                        "path": rel,
                        "expected_status": expected_status,
                        "actual_status": "PRESENT",
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "result": result,
                    }
                )
        else:
            print(f"ERROR: unknown baseline status {expected_status!r} for {rel}", file=sys.stderr)
            return 2

    if failures:
        lines.append(f"FAIL: {failures} mismatch(es) in {len(entries)} frozen entries")
    else:
        lines.append(f"OK: {len(entries)} frozen entries match baseline")
    output = "\n".join(lines) + "\n"
    if args.out is not None:
        out_path = pathlib.Path(args.out)
        if out_path.exists():
            print(f"ERROR: refusing to overwrite existing file {out_path}", file=sys.stderr)
            return 2
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
        json_path = out_path.with_suffix(".json")
        if json_path.exists():
            print(f"ERROR: refusing to overwrite existing file {json_path}", file=sys.stderr)
            return 2
        json_path.write_text(
            json.dumps(
                {
                    "utc_time": utc_now_iso(),
                    "root": str(root),
                    "baseline": str(baseline_path),
                    "failures": failures,
                    "files": records,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    print(output, end="")
    return 1 if failures else 0


def cmd_evidence(args: argparse.Namespace) -> int:
    command: list[str] = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("ERROR: provide a command after --", file=sys.stderr)
        return 2
    out_dir = pathlib.Path(args.out_dir)
    if out_dir.exists():
        print(f"ERROR: refusing to overwrite existing directory {out_dir}", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=False)

    started = utc_now_iso()
    commit = get_git_commit()
    try:
        proc = subprocess.run(
            command,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=args.timeout,
            check=False,
        )
        stdout = proc.stdout
        stderr = proc.stderr
        exit_code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        exit_code = 124
        timed_out = True
    finished = utc_now_iso()

    (out_dir / "stdout.txt").write_text(stdout, encoding="utf-8")
    (out_dir / "stderr.txt").write_text(stderr, encoding="utf-8")
    metadata = {
        "command": command,
        "cwd": str(REPO_ROOT),
        "git_commit": commit,
        "started_utc": started,
        "finished_utc": finished,
        "timeout_seconds": args.timeout,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "environment": {
            "os": platform.platform(),
            "python_executable": sys.executable,
            "python_version": sys.version.splitlines()[0],
        },
    }
    (out_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(f"Saved evidence to {out_dir} (exit_code={exit_code})")
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="secure-ad-studio operational CLI")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_tools = sub.add_parser("check-tools", help="Inspect installed host tools and versions")
    p_tools.add_argument("--out", help="Optional text output path (also writes sibling .json)")
    p_tools.set_defaults(func=cmd_check_tools)

    p_fb = sub.add_parser("check-no-fallbacks", help="Run scripts/check_no_fallbacks.py")
    p_fb.set_defaults(func=cmd_check_no_fallbacks)

    p_fr = sub.add_parser(
        "check-frozen",
        help="Verify LF-normalized SHA-256 of frozen files against scripts/frozen_baseline.json",
    )
    p_fr.add_argument("--root", help="Optional repository root override (for temporary tests)")
    p_fr.add_argument("--baseline", help="Optional baseline JSON path override")
    p_fr.add_argument("--out", help="Optional text output path (also writes sibling .json)")
    p_fr.set_defaults(func=cmd_check_frozen)

    p_ev = sub.add_parser("evidence", help="Run a command and capture output + metadata")
    p_ev.add_argument("--out-dir", required=True, help="New directory for captured evidence")
    p_ev.add_argument(
        "--timeout",
        type=int,
        required=True,
        help="Explicit command timeout in seconds (AGENTS.md HR-E2)",
    )
    p_ev.add_argument("command", nargs=argparse.REMAINDER, help="Command to run after --")
    p_ev.set_defaults(func=cmd_evidence)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
