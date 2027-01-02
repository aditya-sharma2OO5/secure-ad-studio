#!/usr/bin/env python3
"""Cross-platform operational CLI for secure-ad-studio (AGENTS.md HR-E4).

Implemented commands (P0 + P1a):
  check-tools          Inspect installed host tools and versions.
  check-no-fallbacks   Run scripts/check_no_fallbacks.py on the repository.
  check-frozen         Verify LF-normalized SHA-256 of frozen files against baseline.
  evidence             Execute a command and save output + metadata to a new dir.
  init-local           Generate gitignored .env, secrets/garage.toml, and local TLS cert.
  build                Build backend, frontend, and edge images once + run D-7 bundle gate.
  up                   Bring up the full stack (supports --bootstrap-local for clean clones).
  deploy               Preflight -> migrate -> promote -> readiness -> smoke -> auto-rollback.
  rollback             Promote a previous image tag and verify readiness + smoke (timed).
  eval                 Run versioned eval suites from evals/v1/suite.json (E-1, E-2).
  baseline             Build/recreate HEAD images and run full baseline suite with logs.
  scorecard            Rebuild evidence/scorecard.json and docs/SCORECARD.md from saved runs.
  down                 Stop containers without removing volumes (HR-C3).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "infra" / "compose.yml"
SECRETS_DIR = REPO_ROOT / "secrets"
GARAGE_CONFIG_PATH = SECRETS_DIR / "garage.toml"
TLS_DIR = SECRETS_DIR / "tls"
DEPLOYED_TAG_FILE = SECRETS_DIR / "deployed_tag.txt"
DEFAULT_ENV_FILE = REPO_ROOT / ".env"

TOOL_PROBE_TIMEOUT_SECONDS = 15
EVIDENCE_DEFAULT_TIMEOUT_SECONDS = 300
BUILD_TIMEOUT_SECONDS = 600
STACK_TIMEOUT_SECONDS = 180
READINESS_TIMEOUT_SECONDS = 120
FROZEN_BASELINE_REL = "scripts/frozen_baseline.json"
PYTHON_SLIM_IMAGE = (
    "python:3.12-slim-bookworm"
    "@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
)
OPENSSL_IMAGE = (
    "nginx:1.30-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce"
)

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
    return datetime.datetime.now(datetime.UTC).isoformat()


def _require_bin(name: str) -> str:
    exe = shutil.which(name)
    if exe is None:
        raise FileNotFoundError(f"Required executable not found on PATH: {name}")
    return exe


def _load_sanitization_needles(env_file: pathlib.Path) -> list[str]:
    needles: list[str] = []
    secret_key_rx = re.compile(
        r"(PASSWORD|SECRET|TOKEN|PEPPER|CANARY|ACCESS_KEY|ADMIN_TOKEN|RPC_SECRET)",
        re.IGNORECASE,
    )
    if env_file.is_file():
        for raw_line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            val = v.strip().strip('"').strip("'")
            if (
                secret_key_rx.search(k.strip())
                and len(val) >= 8
                and not val.startswith("CHANGE_ME")
            ):
                needles.append(val)
    return sorted(set(needles), key=len, reverse=True)


def _sanitize_text(text: str, env_file: pathlib.Path) -> str:
    out = text
    for needle in _load_sanitization_needles(env_file):
        out = out.replace(needle, "<REDACTED>")
    repo_variants = (
        str(REPO_ROOT),
        REPO_ROOT.as_posix(),
        str(REPO_ROOT).replace("\\", "\\\\"),
    )
    for variant in repo_variants:
        out = out.replace(variant, "<REPO_ROOT>")
    home = pathlib.Path.home()
    for variant in (str(home), home.as_posix(), str(home).replace("\\", "\\\\")):
        out = out.replace(variant, "<HOME>")
    out = re.sub(r"[A-Za-z]:\\Users\\[^\\/\s\"']+", "<USER_PATH>", out)
    out = re.sub(r"/(?:Users|home)/[A-Za-z0-9._-]+", "<USER_PATH>", out)
    out = re.sub(r"PGPASSWORD=[^\s\"']+", "PGPASSWORD=<REDACTED>", out)
    out = re.sub(r"X-Amz-Signature=[0-9a-fA-F]+", "X-Amz-Signature=<REDACTED>", out)
    out = re.sub(r"X-Amz-Credential=[^&\s\"']+", "X-Amz-Credential=<REDACTED>", out)
    out = re.sub(r"X-Amz-Security-Token=[^&\s\"']+", "X-Amz-Security-Token=<REDACTED>", out)
    out = re.sub(r"(?i)Authorization:\s*[^\r\n]+", "Authorization: <REDACTED>", out)
    out = re.sub(r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]{12,}", "Bearer <REDACTED>", out)
    out = re.sub(r"(?i)Set-Cookie:\s*[^\r\n]+", "Set-Cookie: <REDACTED>", out)
    out = re.sub(r'("csrf_token"\s*:\s*")[^"]+(")', r"\1<REDACTED>\2", out)
    if len(home.name) >= 3:
        out = re.sub(re.escape(home.name), "<USER>", out, flags=re.IGNORECASE)
    return out


def get_git_commit() -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        return "UNKNOWN (git_missing)"
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv git rev-parse
            [git_bin, "rev-parse", "HEAD"],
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


def get_git_short_sha() -> str:
    full = get_git_commit()
    if len(full) >= 12 and all(c in "0123456789abcdef" for c in full[:12]):
        return full[:12]
    raise RuntimeError(f"Cannot derive git short SHA from '{full}'; pass --tag explicitly")


def parse_env_file(env_path: pathlib.Path) -> dict[str, str]:
    if not env_path.is_file():
        raise FileNotFoundError(f"Missing env file: {env_path}")
    values: dict[str, str] = {}
    for line_no, raw_line in enumerate(env_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Invalid env line {line_no} in {env_path}")
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            raise ValueError(f"Empty env key on line {line_no} in {env_path}")
        values[key] = val
    return values


def validate_env_values(values: dict[str, str]) -> None:
    required_keys = (
        "APP_ENV",
        "APP_ORIGIN",
        "EDGE_BIND_ADDRESS",
        "EDGE_HTTPS_PORT",
        "IMAGE_TAG",
        "PUBLIC_TLS_CERT_PATH",
        "PUBLIC_TLS_KEY_PATH",
        "POSTGRES_DB",
        "POSTGRES_HOST",
        "POSTGRES_PORT",
        "POSTGRES_SUPERUSER_USER",
        "POSTGRES_SUPERUSER_PASSWORD",
        "MIGRATOR_DB_USER",
        "MIGRATOR_DB_PASSWORD",
        "API_DB_USER",
        "API_DB_PASSWORD",
        "WORKER_DB_USER",
        "WORKER_DB_PASSWORD",
        "DISPATCHER_DB_USER",
        "DISPATCHER_DB_PASSWORD",
        "RECONCILER_DB_USER",
        "RECONCILER_DB_PASSWORD",
        "REDIS_PASSWORD",
        "GARAGE_RPC_SECRET",
        "GARAGE_ADMIN_TOKEN",
        "GARAGE_S3_REGION",
        "GARAGE_BUCKET_NAME",
        "GARAGE_S3_ACCESS_KEY_ID",
        "GARAGE_S3_SECRET_ACCESS_KEY",
        "GARAGE_DOWNLOAD_ACCESS_KEY_ID",
        "GARAGE_DOWNLOAD_SECRET_ACCESS_KEY",
        "USER_READ_RATE_LIMIT_PER_WINDOW",
        "USER_WRITE_RATE_LIMIT_PER_WINDOW",
        "ADMIN_RATE_LIMIT_PER_WINDOW",
        "API_RATE_WINDOW_SECONDS",
        "SESSION_SECRET_KEY",
        "CSRF_SECRET_KEY",
        "PROMPT_CANARY_TOKEN",
        "TURNSTILE_MODE",
        "TURNSTILE_SITE_KEY",
        "TURNSTILE_SECRET_KEY",
        "GENERATOR_MODE",
        "ALLOW_FAILURE_INJECTION",
        "SEED_ADMIN_EMAIL",
        "SEED_ADMIN_PASSWORD",
        "SYNTHETIC_USER_EMAIL",
        "SYNTHETIC_USER_PASSWORD",
        "SYNTHETIC_INSECURE_LOCAL_CA",
        "DEP_SCAN_INTERVAL_SECONDS",
    )
    missing: list[str] = []
    placeholders: list[str] = []
    for key in required_keys:
        val = values.get(key)
        if val is None or not val.strip():
            missing.append(key)
        elif "CHANGE_ME_" in val.upper():
            placeholders.append(key)
    if missing:
        raise ValueError(f"Missing required env keys: {', '.join(missing)}")
    if placeholders:
        raise ValueError(f"Placeholder env values rejected: {', '.join(placeholders)}")
    if values["APP_ENV"] == "production" and values["ALLOW_FAILURE_INJECTION"].lower() == "true":
        raise ValueError("ALLOW_FAILURE_INJECTION must be false in production")
    if (
        values["APP_ENV"] == "production"
        and values["SYNTHETIC_INSECURE_LOCAL_CA"].lower() == "true"
    ):
        raise ValueError("SYNTHETIC_INSECURE_LOCAL_CA must be false in production")
    if values["GENERATOR_MODE"] != "simulator":
        raise ValueError("GENERATOR_MODE must be explicitly set to 'simulator'")


def write_garage_config(values: dict[str, str]) -> None:
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    toml_text = "\n".join(
        [
            'metadata_dir = "/var/lib/garage/meta"',
            'data_dir = "/var/lib/garage/data"',
            'db_engine = "sqlite"',
            "replication_factor = 1",
            "",
            'rpc_bind_addr = "[::]:3901"',
            'rpc_public_addr = "127.0.0.1:3901"',
            f'rpc_secret = "{values["GARAGE_RPC_SECRET"]}"',
            "",
            "[s3_api]",
            f's3_region = "{values["GARAGE_S3_REGION"]}"',
            'api_bind_addr = "[::]:3900"',
            'root_domain = ".s3.local.invalid"',
            "",
            "[admin]",
            'api_bind_addr = "[::]:3903"',
            f'admin_token = "{values["GARAGE_ADMIN_TOKEN"]}"',
            "",
        ]
    )
    GARAGE_CONFIG_PATH.write_text(toml_text, encoding="utf-8", newline="\n")


def generate_local_tls_cert() -> tuple[pathlib.Path, pathlib.Path]:
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    cert_path = TLS_DIR / "server.crt"
    key_path = TLS_DIR / "server.key"
    if cert_path.is_file() and key_path.is_file():
        return cert_path, key_path
    proc = subprocess.run(  # noqa: S603 - fixed argv docker openssl certgen
        [
            _require_bin("docker"),
            "run",
            "--rm",
            "-v",
            f"{TLS_DIR}:/tls",
            OPENSSL_IMAGE,
            "sh",
            "-c",
            (
                "apk add --no-cache openssl >/dev/null && "
                "openssl req -x509 -nodes -newkey rsa:2048 -days 30 "
                "-keyout /tls/server.key -out /tls/server.crt "
                "-subj '/CN=127.0.0.1' "
                "-addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' && "
                "chmod 644 /tls/server.crt && chmod 644 /tls/server.key"
            ),
        ],
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to generate local TLS certificate (exit={proc.returncode})")
    return cert_path, key_path


def compose_cmd(
    env_file: pathlib.Path,
    extra_args: list[str],
    env_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        _require_bin("docker"),
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--env-file",
        str(env_file),
        *extra_args,
    ]
    proc_env = os.environ.copy()
    if env_overrides is not None:
        proc_env.update(env_overrides)
    return subprocess.run(  # noqa: S603 - explicit argv docker compose
        cmd,
        cwd=REPO_ROOT,
        env=proc_env,
        timeout=STACK_TIMEOUT_SECONDS,
        check=False,
        text=True,
    )


def init_garage_single_node(env_file: pathlib.Path, values: dict[str, str]) -> None:
    docker_bin = _require_bin("docker")

    def _garage(*g_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - explicit argv docker compose exec garage
            [
                docker_bin,
                "compose",
                "-f",
                str(COMPOSE_FILE),
                "--env-file",
                str(env_file),
                "exec",
                "-T",
                "garage",
                "/garage",
                "-c",
                "/etc/garage.toml",
                *g_args,
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    status_out = ""
    for _attempt in range(20):
        res = _garage("status")
        if res.returncode == 0 and res.stdout.strip():
            status_out = res.stdout
            break
        time.sleep(1.5)
    if not status_out:
        raise RuntimeError("Garage did not become ready for CLI initialization")

    node_id = ""
    for line in status_out.splitlines():
        parts = line.split()
        if parts and len(parts[0]) >= 16 and all(c in "0123456789abcdef" for c in parts[0]):
            node_id = parts[0]
            break
    if not node_id:
        raise RuntimeError(f"Could not parse Garage node ID from status output:\n{status_out}")

    layout = _garage("layout", "show")
    if layout.returncode != 0:
        raise RuntimeError(f"garage layout show failed: {layout.stderr}")
    if (
        "Current cluster layout version: 0" in layout.stdout
        or "No nodes currently" in layout.stdout
    ):
        assign = _garage("layout", "assign", "-z", "dc1", "-c", "10G", node_id)
        if assign.returncode != 0:
            raise RuntimeError(f"garage layout assign failed: {assign.stderr}\n{assign.stdout}")
        apply_res = _garage("layout", "apply", "--version", "1")
        if apply_res.returncode != 0:
            raise RuntimeError(
                f"garage layout apply failed: {apply_res.stderr}\n{apply_res.stdout}"
            )

    bucket = values["GARAGE_BUCKET_NAME"]
    b_list = _garage("bucket", "list")
    if bucket not in b_list.stdout:
        b_create = _garage("bucket", "create", bucket)
        if b_create.returncode != 0:
            raise RuntimeError(f"garage bucket create failed: {b_create.stderr}\n{b_create.stdout}")

    ak = values["GARAGE_S3_ACCESS_KEY_ID"]
    sk = values["GARAGE_S3_SECRET_ACCESS_KEY"]
    k_list = _garage("key", "list")
    if ak not in k_list.stdout and "sas-app" not in k_list.stdout:
        k_imp = _garage("key", "import", "--yes", "-n", "sas-app", ak, sk)
        if k_imp.returncode != 0:
            raise RuntimeError(f"garage key import failed: {k_imp.stderr}\n{k_imp.stdout}")

    allow = _garage("bucket", "allow", "--read", "--write", "--owner", bucket, "--key", "sas-app")
    if allow.returncode != 0:
        raise RuntimeError(f"garage bucket allow failed: {allow.stderr}\n{allow.stdout}")

    ro_ak = values["GARAGE_DOWNLOAD_ACCESS_KEY_ID"]
    ro_sk = values["GARAGE_DOWNLOAD_SECRET_ACCESS_KEY"]
    if ro_ak == ak:
        raise RuntimeError(
            "GARAGE_DOWNLOAD_ACCESS_KEY_ID must be distinct from GARAGE_S3_ACCESS_KEY_ID"
        )
    k_list_ro = _garage("key", "list")
    if ro_ak not in k_list_ro.stdout and "sas-download-ro" not in k_list_ro.stdout:
        k_imp_ro = _garage("key", "import", "--yes", "-n", "sas-download-ro", ro_ak, ro_sk)
        if k_imp_ro.returncode != 0:
            raise RuntimeError(f"garage RO key import failed: {k_imp_ro.stderr}\n{k_imp_ro.stdout}")
    allow_ro = _garage("bucket", "allow", "--read", bucket, "--key", "sas-download-ro")
    if allow_ro.returncode != 0:
        raise RuntimeError(f"garage RO bucket allow failed: {allow_ro.stderr}\n{allow_ro.stdout}")
    print(f"OK: Garage initialized (bucket={bucket}, keys=sas-app[RWO],sas-download-ro[R])")


def run_bundle_gate_for_image(
    image_ref: str, canary_token: str, *, allow_localhost_drill: bool = False
) -> None:
    docker_bin = _require_bin("docker")
    tmp_parent = REPO_ROOT / "outputs" / "bundle_check_tmp"
    tmp_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=tmp_parent) as tmp_dir:
        created = subprocess.run(  # noqa: S603 - explicit argv docker create
            [docker_bin, "create", image_ref],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if created.returncode != 0:
            raise RuntimeError(f"docker create failed for {image_ref}: {created.stderr}")
        cid = created.stdout.strip()
        try:
            cp = subprocess.run(  # noqa: S603 - explicit argv docker cp
                [docker_bin, "cp", f"{cid}:/usr/share/nginx/html", tmp_dir],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if cp.returncode != 0:
                raise RuntimeError(f"docker cp failed for {image_ref}: {cp.stderr}")
        finally:
            subprocess.run(  # noqa: S603 - explicit argv docker rm
                [docker_bin, "rm", "-f", cid],
                capture_output=True,
                timeout=30,
                check=False,
            )

        env = os.environ.copy()
        env["PROMPT_CANARY_TOKEN"] = canary_token
        scan_argv = [
            sys.executable,
            str(REPO_ROOT / "scripts" / "check_bundle.py"),
            str(pathlib.Path(tmp_dir) / "html"),
            "--require-canary-env",
        ]
        if allow_localhost_drill:
            scan_argv.append("--allow-localhost-drill")
        scan = subprocess.run(  # noqa: S603 - explicit argv check_bundle.py
            scan_argv,
            cwd=REPO_ROOT,
            env=env,
            timeout=60,
            check=False,
        )
        if scan.returncode != 0:
            raise RuntimeError(f"Bundle gate FAILED for {image_ref}")


def wait_for_readiness(base_url: str, timeout_seconds: int) -> None:
    import ssl
    import urllib.error
    import urllib.request

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    url = f"{base_url.rstrip('/')}/api/health/ready"
    deadline = time.monotonic() + timeout_seconds
    last_err = "not tried"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5, context=ctx) as resp:  # noqa: S310
                body = json.loads(resp.read().decode("utf-8"))
                if resp.status == 200 and body.get("status") == "ready":
                    print(f"OK: stack ready at {url}")
                    return
                last_err = f"status={resp.status} body={body}"
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            last_err = str(exc)
        time.sleep(2)
    raise RuntimeError(f"Timed out waiting for readiness at {url}: {last_err}")


def run_smoke_journey(base_url: str, values: dict[str, str]) -> None:
    env = os.environ.copy()
    env["SYNTHETIC_USER_EMAIL"] = values["SYNTHETIC_USER_EMAIL"]
    env["SYNTHETIC_USER_PASSWORD"] = values["SYNTHETIC_USER_PASSWORD"]
    proc = subprocess.run(  # noqa: S603 - explicit argv smoke_journey.py
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "smoke_journey.py"),
            "--base-url",
            base_url,
            "--insecure-tls",
        ],
        cwd=REPO_ROOT,
        env=env,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Smoke journey FAILED against {base_url}")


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
        proc = subprocess.run(  # noqa: S603 - explicit tool probe argv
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
        ver = entry["version_output"] if entry["version_output"] is not None else "-"
        pth = entry["path"] if entry["path"] is not None else "not on PATH"
        text_lines.append(f"{str(entry['tool']):14s}  {str(entry['status']):12s}  {ver}  ({pth})")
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
    proc = subprocess.run(  # noqa: S603 - fixed argv check_no_fallbacks.py
        [sys.executable, str(checker), str(REPO_ROOT)],
        cwd=REPO_ROOT,
        timeout=EVIDENCE_DEFAULT_TIMEOUT_SECONDS,
        check=False,
    )
    return proc.returncode


def sha256_lf_normalized(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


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
    lines = [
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
    lines.append(
        f"FAIL: {failures} mismatch(es) in {len(entries)} frozen entries"
        if failures
        else f"OK: {len(entries)} frozen entries match baseline"
    )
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
        hint = (
            "empty (likely interrupted/failed prior run)"
            if not any(out_dir.iterdir())
            else "non-empty"
        )
        print(
            f"ERROR: refusing to overwrite existing directory {out_dir} ({hint})",
            file=sys.stderr,
        )
        return 2
    out_dir.mkdir(parents=True, exist_ok=False)
    started = utc_now_iso()
    commit = get_git_commit()
    try:
        proc = subprocess.run(  # noqa: S603 - user-supplied evidence command, shell=False
            command,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout,
            check=False,
        )
        stdout, stderr, exit_code, timed_out = proc.stdout, proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
        exit_code, timed_out = 124, True
    except OSError as exc:
        stdout = ""
        stderr = f"ERROR: failed to execute command: {exc}\n"
        exit_code, timed_out = 127, False
    except KeyboardInterrupt:
        stdout = ""
        stderr = "ERROR: interrupted by KeyboardInterrupt before command completed\n"
        exit_code, timed_out = 130, False
    finished = utc_now_iso()
    env_file = pathlib.Path(args.env_file).resolve()
    if args.sanitize:
        stdout = _sanitize_text(stdout, env_file)
        stderr = _sanitize_text(stderr, env_file)
        sanitized_cmd = [
            "python" if arg == sys.executable else _sanitize_text(arg, env_file) for arg in command
        ]
        meta_cwd = "."
        meta_env: dict[str, str] = {
            "os": platform.system(),
            "python_version": sys.version.splitlines()[0],
        }
    else:
        sanitized_cmd = command
        meta_cwd = str(REPO_ROOT)
        meta_env = {
            "os": platform.platform(),
            "python_executable": sys.executable,
            "python_version": sys.version.splitlines()[0],
        }
    (out_dir / "stdout.txt").write_text(stdout, encoding="utf-8")
    (out_dir / "stderr.txt").write_text(stderr, encoding="utf-8")
    metadata = {
        "command": sanitized_cmd,
        "cwd": meta_cwd,
        "git_commit": commit,
        "started_utc": started,
        "finished_utc": finished,
        "timeout_seconds": args.timeout,
        "timed_out": timed_out,
        "exit_code": exit_code,
        "sanitized": bool(args.sanitize),
        "environment": meta_env,
    }
    (out_dir / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(f"Saved evidence to {out_dir} (exit_code={exit_code})")
    return exit_code


def _generate_local_env(env_path: pathlib.Path, tag: str) -> dict[str, str]:
    cert_path, key_path = generate_local_tls_cert()
    values: dict[str, str] = {
        "APP_ENV": "development",
        "APP_ORIGIN": "https://127.0.0.1:8443",
        "EDGE_BIND_ADDRESS": "127.0.0.1",
        "EDGE_HTTPS_PORT": "8443",
        "IMAGE_TAG": tag,
        "PUBLIC_TLS_CERT_PATH": cert_path.as_posix(),
        "PUBLIC_TLS_KEY_PATH": key_path.as_posix(),
        "POSTGRES_DB": "secure_ad_studio",
        "POSTGRES_HOST": "postgres",
        "POSTGRES_PORT": "5432",
        "POSTGRES_SUPERUSER_USER": "postgres",
        "POSTGRES_SUPERUSER_PASSWORD": secrets.token_hex(24),
        "MIGRATOR_DB_USER": "sas_migrator",
        "MIGRATOR_DB_PASSWORD": secrets.token_hex(24),
        "API_DB_USER": "sas_api",
        "API_DB_PASSWORD": secrets.token_hex(24),
        "WORKER_DB_USER": "sas_worker",
        "WORKER_DB_PASSWORD": secrets.token_hex(24),
        "DISPATCHER_DB_USER": "sas_dispatcher",
        "DISPATCHER_DB_PASSWORD": secrets.token_hex(24),
        "RECONCILER_DB_USER": "sas_reconciler",
        "RECONCILER_DB_PASSWORD": secrets.token_hex(24),
        "DB_POOL_SIZE": "10",
        "DB_MAX_OVERFLOW": "5",
        "REDIS_HOST": "redis",
        "REDIS_PORT": "6379",
        "REDIS_PASSWORD": secrets.token_hex(24),
        "GARAGE_RPC_SECRET": secrets.token_hex(32),
        "GARAGE_ADMIN_TOKEN": secrets.token_hex(24),
        "GARAGE_ENDPOINT_URL": "http://garage:3900",
        "GARAGE_S3_REGION": "garage",
        "GARAGE_BUCKET_NAME": "sas-private-media",
        "GARAGE_S3_ACCESS_KEY_ID": f"GK{secrets.token_hex(12)}",
        "GARAGE_S3_SECRET_ACCESS_KEY": secrets.token_hex(32),
        "GARAGE_DOWNLOAD_ACCESS_KEY_ID": f"GK{secrets.token_hex(12)}",
        "GARAGE_DOWNLOAD_SECRET_ACCESS_KEY": secrets.token_hex(32),
        "SIGNED_URL_TTL_SECONDS": "60",
        "SESSION_SECRET_KEY": secrets.token_hex(32),
        "CSRF_SECRET_KEY": secrets.token_hex(32),
        "SESSION_TTL_SECONDS": "28800",
        "SESSION_COOKIE_SECURE": "true",
        "PROMPT_CANARY_TOKEN": f"CANARY_{secrets.token_hex(12)}",
        "TURNSTILE_MODE": "bypass_non_prod",
        "TURNSTILE_SITE_KEY": "1x00000000000000000000AA",
        "TURNSTILE_SECRET_KEY": "1x0000000000000000000000000000000AA",
        "TURNSTILE_VERIFY_URL": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        "GENERATOR_MODE": "simulator",
        "ALLOW_FAILURE_INJECTION": "true",
        "JOB_CREDIT_COST": "10",
        "JOB_SOFT_TIME_LIMIT_SECONDS": "360",
        "JOB_HARD_TIME_LIMIT_SECONDS": "420",
        "CELERY_VISIBILITY_TIMEOUT_SECONDS": "900",
        "JOB_LEASE_SECONDS": "180",
        "JOB_LEASE_RENEW_INTERVAL_SECONDS": "60",
        "MAX_JOB_RETRIES": "3",
        "RETRY_BASE_DELAY_SECONDS": "5",
        "RETRY_MAX_DELAY_SECONDS": "60",
        "DISPATCH_POLL_INTERVAL_SECONDS": "1.0",
        "RECONCILE_INTERVAL_SECONDS": "5.0",
        "HTTP_TIMEOUT_SECONDS": "10",
        "MAX_UPLOAD_BYTES": "5242880",
        "LOGIN_RATE_LIMIT_PER_WINDOW": "20",
        "LOGIN_RATE_WINDOW_SECONDS": "60",
        "USER_READ_RATE_LIMIT_PER_WINDOW": "90",
        "USER_WRITE_RATE_LIMIT_PER_WINDOW": "20",
        "ADMIN_RATE_LIMIT_PER_WINDOW": "60",
        "API_RATE_WINDOW_SECONDS": "60",
        "REGISTER_INITIAL_CREDITS": "50",
        "LOG_LEVEL": "INFO",
        "GRAFANA_ADMIN_USER": "admin",
        "GRAFANA_ADMIN_PASSWORD": secrets.token_hex(16),
        "SYNTHETIC_USER_EMAIL": "synthetic.fictional@fictional.invalid",
        "SYNTHETIC_USER_PASSWORD": secrets.token_hex(16),
        "SYNTHETIC_INSECURE_LOCAL_CA": "true",
        "DEP_SCAN_INTERVAL_SECONDS": "86400",
        "SEED_ADMIN_EMAIL": "admin.fictional@fictional.invalid",
        "SEED_ADMIN_PASSWORD": secrets.token_hex(16),
    }
    header = (
        "# Local gitignored environment generated by ops.py init-local (FICTIONAL/SIMULATED).\n"
    )
    env_path.write_text(
        header + "\n".join(f"{k}={v}" for k, v in values.items()) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    write_garage_config(values)
    print(
        f"OK: generated local env at {env_path}, "
        f"Garage config at {GARAGE_CONFIG_PATH}, TLS certs in {TLS_DIR}"
    )
    return values


def cmd_init_local(args: argparse.Namespace) -> int:
    env_path = pathlib.Path(args.env_file).resolve()
    if env_path.exists() and not args.force:
        print(
            f"ERROR: refusing to overwrite existing {env_path} (pass --force if intended)",
            file=sys.stderr,
        )
        return 2
    tag = args.tag if args.tag is not None else get_git_short_sha()
    _generate_local_env(env_path, tag)
    return 0


def _build_images(
    tag: str,
    canary_token: str,
    *,
    frontend_context: pathlib.Path | None = None,
    allow_localhost_drill: bool = False,
) -> None:
    docker_bin = _require_bin("docker")
    fe_ctx = frontend_context if frontend_context is not None else (REPO_ROOT / "frontend")
    targets = (
        (f"sas-backend:{tag}", REPO_ROOT / "backend"),
        (f"sas-frontend:{tag}", fe_ctx),
        (f"sas-edge:{tag}", REPO_ROOT / "infra" / "edge"),
        (f"sas-obs-hub:{tag}", REPO_ROOT / "infra" / "observability"),
        (f"sas-synthetic:{tag}", REPO_ROOT / "infra" / "synthetic"),
        (f"sas-dep-scanner:{tag}", REPO_ROOT / "infra" / "dep-scanner"),
    )
    for image_ref, context in targets:
        print(f"Building {image_ref} from {context} ...")
        proc = subprocess.run(  # noqa: S603 - explicit argv docker build
            [docker_bin, "build", "-t", image_ref, str(context)],
            cwd=REPO_ROOT,
            timeout=BUILD_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"docker build failed for {image_ref}")
    run_bundle_gate_for_image(
        f"sas-frontend:{tag}", canary_token, allow_localhost_drill=allow_localhost_drill
    )


def cmd_build(args: argparse.Namespace) -> int:
    env_path = pathlib.Path(args.env_file).resolve()
    values = parse_env_file(env_path)
    validate_env_values(values)
    allow_drill = bool(args.drill_allow_localhost_bundle)
    if allow_drill and values["APP_ENV"] == "production":
        print(
            "ERROR: --drill-allow-localhost-bundle is forbidden when APP_ENV=production",
            file=sys.stderr,
        )
        return 2
    fe_ctx = pathlib.Path(args.frontend_context).resolve() if args.frontend_context else None
    tag = args.tag if args.tag is not None else values["IMAGE_TAG"]
    _build_images(
        tag,
        values["PROMPT_CANARY_TOKEN"],
        frontend_context=fe_ctx,
        allow_localhost_drill=allow_drill,
    )
    print(f"OK: built and verified images tagged '{tag}'")
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    env_path = pathlib.Path(args.env_file).resolve()
    if not env_path.exists():
        if not args.bootstrap_local:
            print(
                f"ERROR: missing {env_path}; run init-local or pass --bootstrap-local",
                file=sys.stderr,
            )
            return 2
        tag = args.tag if args.tag is not None else get_git_short_sha()
        values = _generate_local_env(env_path, tag)
    else:
        values = parse_env_file(env_path)
        validate_env_values(values)
        write_garage_config(values)
        tag = args.tag if args.tag is not None else values["IMAGE_TAG"]

    if not args.no_build:
        _build_images(tag, values["PROMPT_CANARY_TOKEN"])

    overrides = {"IMAGE_TAG": tag}
    for step_args in (["up", "-d", "postgres", "redis", "garage"],):
        res = compose_cmd(env_path, step_args, overrides)
        if res.returncode != 0:
            return res.returncode

    init_garage_single_node(env_path, values)

    for one_shot in (
        ["--profile", "ops", "run", "--rm", "migrator"],
        ["--profile", "ops", "run", "--rm", "seeder"],
    ):
        res = compose_cmd(env_path, one_shot, overrides)
        if res.returncode != 0:
            return res.returncode

    res = compose_cmd(
        env_path,
        [
            "up",
            "-d",
            "api",
            "worker",
            "dispatcher",
            "reconciler",
            "frontend",
            "edge",
            "prometheus",
            "obs-hub",
            "alertmanager",
            "synthetic-monitor",
            "dep-scanner",
            "grafana",
        ],
        overrides,
    )
    if res.returncode != 0:
        return res.returncode

    wait_for_readiness(values["APP_ORIGIN"], READINESS_TIMEOUT_SECONDS)
    run_smoke_journey(values["APP_ORIGIN"], values)
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    DEPLOYED_TAG_FILE.write_text(tag + "\n", encoding="utf-8", newline="\n")
    print(f"OK: stack up and smoke-verified (tag={tag})")
    return 0


def _promote_tag(
    env_path: pathlib.Path,
    values: dict[str, str],
    tag: str,
    *,
    skip_smoke_drill: bool = False,
) -> None:
    overrides = {"IMAGE_TAG": tag}
    mig = compose_cmd(env_path, ["--profile", "ops", "run", "--rm", "migrator"], overrides)
    if mig.returncode != 0:
        raise RuntimeError(f"Migration failed for tag={tag}")
    up = compose_cmd(
        env_path,
        ["up", "-d", "--no-build", "api", "worker", "dispatcher", "reconciler", "frontend", "edge"],
        overrides,
    )
    if up.returncode != 0:
        raise RuntimeError(f"Start failed for tag={tag}")
    wait_for_readiness(values["APP_ORIGIN"], READINESS_TIMEOUT_SECONDS)
    if not skip_smoke_drill:
        run_smoke_journey(values["APP_ORIGIN"], values)


def cmd_deploy(args: argparse.Namespace) -> int:
    env_path = pathlib.Path(args.env_file).resolve()
    values = parse_env_file(env_path)
    validate_env_values(values)
    allow_drill = bool(args.drill_allow_localhost_bundle)
    skip_smoke = bool(args.drill_skip_smoke)
    if (allow_drill or skip_smoke) and values["APP_ENV"] == "production":
        print(
            "ERROR: DRILL deploy overrides are forbidden when APP_ENV=production",
            file=sys.stderr,
        )
        return 2
    if skip_smoke and not allow_drill:
        print(
            "ERROR: --drill-skip-smoke requires --drill-allow-localhost-bundle",
            file=sys.stderr,
        )
        return 2
    new_tag = args.tag
    if args.previous_tag is not None:
        prev_tag = args.previous_tag
    elif DEPLOYED_TAG_FILE.is_file():
        prev_tag = DEPLOYED_TAG_FILE.read_text(encoding="utf-8").strip()
    else:
        raise RuntimeError("No previous deployed tag recorded; pass --previous-tag explicitly")

    # Preflight: frozen baseline + no-fallbacks + bundle gate on target tag
    if cmd_check_frozen(argparse.Namespace(root=None, baseline=None, out=None)) != 0:
        return 1
    if cmd_check_no_fallbacks(argparse.Namespace()) != 0:
        return 1
    run_bundle_gate_for_image(
        f"sas-frontend:{new_tag}",
        values["PROMPT_CANARY_TOKEN"],
        allow_localhost_drill=allow_drill,
    )

    started = time.monotonic()
    try:
        _promote_tag(env_path, values, new_tag, skip_smoke_drill=skip_smoke)
    except RuntimeError as exc:
        print(
            f"ERROR: deploy of {new_tag} failed ({exc}); rolling back to {prev_tag}",
            file=sys.stderr,
        )
        rb_start = time.monotonic()
        _promote_tag(env_path, values, prev_tag)
        rb_elapsed = time.monotonic() - rb_start
        print(f"ROLLBACK COMPLETE: restored {prev_tag} in {rb_elapsed:.2f}s", file=sys.stderr)
        return 1

    DEPLOYED_TAG_FILE.write_text(new_tag + "\n", encoding="utf-8", newline="\n")
    print(f"OK: deployed {new_tag} in {time.monotonic() - started:.2f}s")
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    env_path = pathlib.Path(args.env_file).resolve()
    values = parse_env_file(env_path)
    validate_env_values(values)
    started = time.monotonic()
    _promote_tag(env_path, values, args.to_tag)
    elapsed = time.monotonic() - started
    DEPLOYED_TAG_FILE.write_text(args.to_tag + "\n", encoding="utf-8", newline="\n")
    print(f"OK: rolled back to {args.to_tag} in {elapsed:.2f}s")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    runner = REPO_ROOT / "scripts" / "eval_runner.py"
    if not runner.is_file():
        print(f"ERROR: missing eval runner {runner}", file=sys.stderr)
        return 2
    cmd = [sys.executable, str(runner), args.suite, "--env-file", str(args.env_file)]
    if args.smoke:
        cmd.append("--smoke")
    if args.traffic_path is not None:
        cmd.extend(["--traffic-path", args.traffic_path])
    if args.out_dir is not None:
        cmd.extend(["--out-dir", args.out_dir])
    if args.trials is not None:
        cmd.extend(["--trials", str(args.trials)])
    if args.runs is not None:
        cmd.extend(["--runs", str(args.runs)])
    if args.vus is not None:
        cmd.extend(["--vus", str(args.vus)])
    if args.jobs_per_vu is not None:
        cmd.extend(["--jobs-per-vu", str(args.jobs_per_vu)])
    if args.idle_wait_max_seconds is not None:
        cmd.extend(["--idle-wait-max-seconds", str(args.idle_wait_max_seconds)])
    proc = subprocess.run(cmd, cwd=REPO_ROOT, timeout=args.timeout, check=False)  # noqa: S603
    return proc.returncode


BASELINE_PLAN: tuple[tuple[str, tuple[str, ...], int], ...] = (
    ("m5", ("M-5",), 600),
    ("m6", ("M-6",), 600),
    ("m7", ("M-7",), 900),
    ("m3_direct", ("M-3", "--traffic-path", "direct-api"), 21600),
    ("m1", ("M-1",), 21600),
    ("m3_edge", ("M-3", "--traffic-path", "via-edge"), 21600),
)


def _run_logged_step(
    cmd: list[str],
    log_path: pathlib.Path,
    timeout: int,
    env_overrides: dict[str, str] | None = None,
) -> tuple[int, bool]:
    proc_env = os.environ.copy()
    proc_env["PYTHONUNBUFFERED"] = "1"
    if env_overrides is not None:
        proc_env.update(env_overrides)
    try:
        with log_path.open("w", encoding="utf-8") as log_f:
            proc = subprocess.run(  # noqa: S603 - explicit argv list, shell=False
                cmd,
                cwd=REPO_ROOT,
                env=proc_env,
                stdout=log_f,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        return proc.returncode, False
    except subprocess.TimeoutExpired:
        with log_path.open("a", encoding="utf-8") as log_f:
            log_f.write(f"\nTIMEOUT after {timeout}s\n")
        return 124, True


def _classify_baseline_suite_outcome(
    exit_code: int, timed_out: bool, summary_path: pathlib.Path
) -> tuple[str, bool]:
    """Return (status_label, should_continue). Stop ONLY on refusal (exit 2); continue on crash."""
    if timed_out:
        return "TIMEOUT", True
    if exit_code == 2:
        return "REFUSED", False
    if exit_code not in (0, 1):
        return f"CRASH_EXIT_{exit_code}", True
    if not summary_path.is_file():
        return "CRASH_NO_SUMMARY", True
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        statuses = [str(r["status"]) for r in summary["results"]]
    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        return "CRASH_BAD_SUMMARY", True
    if not statuses:
        return "CRASH_EMPTY_SUMMARY", True
    if any(s == "INCOMPLETE" for s in statuses):
        return "INCOMPLETE", True
    if any(s == "FAIL" or s.endswith("FAIL") for s in statuses):
        return "FAIL", True
    if exit_code == 0 and all(s in {"PASS", "SMOKE_PASS"} for s in statuses):
        return "PASS", True
    return f"CRASH_STATUS_{statuses[0]}", True


def _resolve_baseline_plan(
    suites_arg: str | None,
) -> tuple[tuple[str, tuple[str, ...], int], ...]:
    """Return ordered baseline plan tuples; validate comma-separated --suites overrides."""
    if suites_arg is None:
        return BASELINE_PLAN
    by_slug = {item[0]: item for item in BASELINE_PLAN}
    raw_items = [part.strip() for part in suites_arg.split(",") if part.strip()]
    if not raw_items:
        raise ValueError(f"--suites cannot be empty; valid values: {', '.join(by_slug)}")
    seen: set[str] = set()
    selected: list[tuple[str, tuple[str, ...], int]] = []
    for slug in raw_items:
        if slug not in by_slug:
            raise ValueError(f"Unknown suite {slug!r}; valid values: {', '.join(by_slug)}")
        if slug in seen:
            raise ValueError(f"Duplicate suite {slug!r} in --suites")
        seen.add(slug)
        selected.append(by_slug[slug])
    return tuple(selected)


def cmd_baseline(args: argparse.Namespace) -> int:
    try:
        selected_plan = _resolve_baseline_plan(args.suites)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    env_path = pathlib.Path(args.env_file).resolve()
    values = parse_env_file(env_path)
    validate_env_values(values)
    tag = get_git_short_sha()
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    run_dir = REPO_ROOT / "outputs" / "baseline" / f"{stamp}_{tag}"
    runner = REPO_ROOT / "scripts" / "eval_runner.py"
    if not runner.is_file():
        print(f"ERROR: missing eval runner {runner}", file=sys.stderr)
        return 2

    if args.dry_run:
        print(f"DRY RUN baseline tag={tag} log_dir={run_dir}")
        print("  0. check clean tree (excluding measured-run outputs)")
        print(f"  1. build images sas-backend/sas-frontend/sas-edge:{tag}")
        print(f"  2. force-recreate api worker dispatcher reconciler frontend edge for {tag}")
        for idx, (slug, extra_args, timeout_s) in enumerate(selected_plan, start=3):
            print(
                f"  {idx}. eval {' '.join(extra_args)} "
                f"(timeout={timeout_s}s, idle_wait_max={args.idle_wait_max_seconds}s, "
                f"slug={slug})"
            )
        return 0

    if run_dir.exists():
        print(f"ERROR: refusing to overwrite {run_dir}", file=sys.stderr)
        return 2
    run_dir.mkdir(parents=True, exist_ok=False)

    step_records: list[dict[str, object]] = []
    # Pre-check tree cleanliness before spending time building images.
    rc_clean, to_clean = _run_logged_step(
        [sys.executable, str(runner), "--check-clean-tree-only"],
        run_dir / "00_check_clean_tree.log",
        timeout=60,
    )
    if to_clean or rc_clean != 0:
        print(
            f"STOPPED: clean-tree preflight refused (exit={rc_clean}); "
            f"see {run_dir / '00_check_clean_tree.log'}",
            file=sys.stderr,
        )
        return 2

    print(f"[baseline] building images for HEAD {tag} -> {run_dir / '01_build.log'}", flush=True)
    rc_build, to_build = _run_logged_step(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "ops.py"),
            "build",
            "--env-file",
            str(env_path),
            "--tag",
            tag,
        ],
        run_dir / "01_build.log",
        timeout=BUILD_TIMEOUT_SECONDS,
    )
    if to_build or rc_build != 0:
        print(
            f"STOPPED: build failed (exit={rc_build}); see {run_dir / '01_build.log'}",
            file=sys.stderr,
        )
        return 2

    print(
        f"[baseline] force-recreating app/edge containers for {tag} -> "
        f"{run_dir / '02_recreate.log'}",
        flush=True,
    )
    rc_up, to_up = _run_logged_step(
        [
            _require_bin("docker"),
            "compose",
            "-f",
            str(COMPOSE_FILE),
            "--env-file",
            str(env_path),
            "up",
            "-d",
            "--no-build",
            "--force-recreate",
            "api",
            "worker",
            "dispatcher",
            "reconciler",
            "frontend",
            "edge",
        ],
        run_dir / "02_recreate.log",
        timeout=STACK_TIMEOUT_SECONDS,
        env_overrides={"IMAGE_TAG": tag},
    )
    if to_up or rc_up != 0:
        print(
            f"STOPPED: force-recreate failed (exit={rc_up}); see {run_dir / '02_recreate.log'}",
            file=sys.stderr,
        )
        return 2
    wait_for_readiness(values["APP_ORIGIN"], READINESS_TIMEOUT_SECONDS)

    halted_reason: str | None = None
    for idx, (slug, extra_args, timeout_s) in enumerate(selected_plan, start=1):
        suite_out = run_dir / f"raw_{idx:02d}_{slug}"
        log_path = run_dir / f"{idx:02d}_{slug}.log"
        cmd = [
            sys.executable,
            str(runner),
            *extra_args,
            "--env-file",
            str(env_path),
            "--out-dir",
            str(suite_out),
            "--idle-wait-max-seconds",
            str(args.idle_wait_max_seconds),
        ]
        started_utc = utc_now_iso()
        t0 = time.monotonic()
        print(f"[baseline {idx}/{len(selected_plan)}] running {slug} -> {log_path}", flush=True)
        exit_code, timed_out = _run_logged_step(cmd, log_path, timeout=timeout_s)
        elapsed_s = round(time.monotonic() - t0, 2)
        finished_utc = utc_now_iso()
        status_label, should_continue = _classify_baseline_suite_outcome(
            exit_code, timed_out, suite_out / "summary.json"
        )
        step_records.append(
            {
                "step": idx,
                "slug": slug,
                "args": list(extra_args),
                "started_utc": started_utc,
                "finished_utc": finished_utc,
                "elapsed_s": elapsed_s,
                "exit_code": exit_code,
                "timed_out": timed_out,
                "status": status_label,
                "log_path": str(log_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            }
        )
        print(
            f"[baseline {idx}/{len(selected_plan)}] {slug}: {status_label} "
            f"(exit={exit_code}, elapsed={elapsed_s}s)",
            flush=True,
        )
        if not should_continue:
            halted_reason = f"{slug}: {status_label} (exit={exit_code})"
            break

    crashed_steps = [
        str(s["slug"])
        for s in step_records
        if str(s["status"]).startswith("CRASH_") or str(s["status"]) == "TIMEOUT"
    ]
    summary_payload = {
        "tag": tag,
        "run_dir": str(run_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "halted_reason": halted_reason,
        "crashed_steps": crashed_steps,
        "steps": step_records,
    }
    (run_dir / "baseline_summary.json").write_text(
        json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8"
    )
    print(f"[baseline] summary written to {run_dir / 'baseline_summary.json'}", flush=True)
    if halted_reason is not None:
        print(f"STOPPED: {halted_reason}", file=sys.stderr, flush=True)
        return 2
    if crashed_steps or any(str(s["status"]) in {"FAIL", "INCOMPLETE"} for s in step_records):
        return 1
    return 0


def cmd_scorecard(_args: argparse.Namespace) -> int:
    runner = REPO_ROOT / "scripts" / "eval_runner.py"
    if not runner.is_file():
        print(f"ERROR: missing eval runner {runner}", file=sys.stderr)
        return 2
    proc = subprocess.run(  # noqa: S603 - explicit argv eval_runner scorecard rebuild
        [sys.executable, str(runner), "--rebuild-scorecard-only"],
        cwd=REPO_ROOT,
        timeout=60,
        check=False,
    )
    return proc.returncode


def cmd_down(args: argparse.Namespace) -> int:
    env_path = pathlib.Path(args.env_file).resolve()
    res = compose_cmd(env_path, ["down"])
    return res.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="secure-ad-studio operational CLI")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_tools = sub.add_parser("check-tools", help="Inspect installed host tools and versions")
    p_tools.add_argument("--out", help="Optional text output path (also writes sibling .json)")
    p_tools.set_defaults(func=cmd_check_tools)

    p_fb = sub.add_parser("check-no-fallbacks", help="Run scripts/check_no_fallbacks.py")
    p_fb.set_defaults(func=cmd_check_no_fallbacks)

    p_fr = sub.add_parser(
        "check-frozen", help="Verify LF-normalized SHA-256 against scripts/frozen_baseline.json"
    )
    p_fr.add_argument("--root", help="Optional repository root override (for temporary tests)")
    p_fr.add_argument("--baseline", help="Optional baseline JSON path override")
    p_fr.add_argument("--out", help="Optional text output path (also writes sibling .json)")
    p_fr.set_defaults(func=cmd_check_frozen)

    p_ev = sub.add_parser("evidence", help="Run a command and capture output + metadata")
    p_ev.add_argument("--out-dir", required=True, help="New directory for captured evidence")
    p_ev.add_argument(
        "--timeout", type=int, required=True, help="Explicit command timeout in seconds"
    )
    p_ev.add_argument(
        "--env-file", default=str(DEFAULT_ENV_FILE), help="Env file for secret redaction"
    )
    p_ev.add_argument(
        "--sanitize",
        action="store_true",
        help="Redact secrets, local paths, and usernames for committed evidence/",
    )
    p_ev.add_argument("command", nargs=argparse.REMAINDER, help="Command to run after --")
    p_ev.set_defaults(func=cmd_evidence)

    p_init = sub.add_parser(
        "init-local", help="Generate local gitignored .env, Garage config, and TLS certs"
    )
    p_init.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_init.add_argument("--tag", help="Explicit IMAGE_TAG (defaults to git short SHA)")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init_local)

    p_build = sub.add_parser(
        "build", help="Build backend, frontend, edge, obs images and run D-7 bundle gate"
    )
    p_build.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_build.add_argument("--tag", help="Explicit IMAGE_TAG override")
    p_build.add_argument("--frontend-context", help="Optional frontend build context (DRILL only)")
    p_build.add_argument(
        "--drill-allow-localhost-bundle",
        action="store_true",
        help="O-7 DRILL ONLY (forbidden in production): allow localhost/127.0.0.1 in bundle",
    )
    p_build.set_defaults(func=cmd_build)

    p_up = sub.add_parser("up", help="Bring up the full stack (D-1)")
    p_up.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_up.add_argument("--tag", help="Explicit IMAGE_TAG override")
    p_up.add_argument(
        "--bootstrap-local", action="store_true", help="Generate local .env/certs if missing"
    )
    p_up.add_argument("--no-build", action="store_true")
    p_up.set_defaults(func=cmd_up)

    p_dep = sub.add_parser(
        "deploy", help="Preflight, migrate, promote, readiness, smoke, auto-rollback (D-5)"
    )
    p_dep.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_dep.add_argument("--tag", required=True)
    p_dep.add_argument("--previous-tag")
    p_dep.add_argument(
        "--drill-allow-localhost-bundle",
        action="store_true",
        help="O-7 DRILL ONLY (forbidden in production): allow localhost/127.0.0.1 in bundle",
    )
    p_dep.add_argument(
        "--drill-skip-smoke",
        action="store_true",
        help="O-7 DRILL ONLY (requires --drill-allow-localhost-bundle): skip smoke auto-rollback",
    )
    p_dep.set_defaults(func=cmd_deploy)

    p_rb = sub.add_parser(
        "rollback", help="Roll back runtime services to a previous image tag (D-6)"
    )
    p_rb.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_rb.add_argument("--to-tag", required=True)
    p_rb.set_defaults(func=cmd_rollback)

    p_ev_run = sub.add_parser(
        "eval", help="Run versioned evals from evals/v1/suite.json (E-1, E-2)"
    )
    p_ev_run.add_argument("suite", choices=["M-1", "M-2", "M-3", "M-5", "M-6", "M-7", "all"])
    p_ev_run.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_ev_run.add_argument("--smoke", action="store_true", help="Tiny SMOKE profile (excluded)")
    p_ev_run.add_argument("--traffic-path", choices=["direct-api", "via-edge"])
    p_ev_run.add_argument("--out-dir")
    p_ev_run.add_argument("--trials", type=int)
    p_ev_run.add_argument("--runs", type=int)
    p_ev_run.add_argument("--vus", type=int)
    p_ev_run.add_argument("--jobs-per-vu", type=int)
    p_ev_run.add_argument(
        "--idle-wait-max-seconds",
        type=int,
        help="Max seconds to wait for zero queued/running jobs before M-1 / each M-3 run",
    )
    p_ev_run.add_argument(
        "--timeout",
        type=int,
        default=14400,
        help="Subprocess timeout in seconds (default 14400 = 4h for M-1 / M-3)",
    )
    p_ev_run.set_defaults(func=cmd_eval)

    p_bl = sub.add_parser(
        "baseline",
        help="Build/recreate HEAD images and run M-5, M-6, M-7, M-3 direct, M-1, M-3 edge",
    )
    p_bl.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_bl.add_argument(
        "--idle-wait-max-seconds",
        type=int,
        default=9000,
        help="Max seconds to wait for zero queued/running jobs before M-1 / each M-3 run",
    )
    p_bl.add_argument(
        "--suites",
        help="Optional comma-separated suite subset in order (e.g. m3_direct,m1,m3_edge)",
    )
    p_bl.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned baseline commands without building or running evals",
    )
    p_bl.set_defaults(func=cmd_baseline)

    p_sc = sub.add_parser(
        "scorecard",
        help="Rebuild evidence/scorecard.json and docs/SCORECARD.md from evidence/eval_runs/",
    )
    p_sc.set_defaults(func=cmd_scorecard)

    p_down = sub.add_parser("down", help="Stop containers without deleting volumes")
    p_down.add_argument("--env-file", default=str(DEFAULT_ENV_FILE))
    p_down.set_defaults(func=cmd_down)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
