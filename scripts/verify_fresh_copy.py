#!/usr/bin/env python3
"""Verify clean fresh-copy startup with brand-new Docker volumes.

Never touches the primary stack's .env or volumes, and stops via `down` (no `-v`, HR-C3).
"""

from __future__ import annotations

import argparse
import datetime
import os
import pathlib
import shutil
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
COPY_ITEMS = ("backend", "frontend", "infra", "scripts", ".env.example")


def _docker_bin() -> str:
    exe = shutil.which("docker")
    if exe is None:
        raise FileNotFoundError("docker executable not found on PATH")
    return exe


def _ignore(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n in {"__pycache__", ".pytest_cache", "node_modules", ".venv"}}


def _run(
    cmd: list[str],
    cwd: pathlib.Path,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> None:
    print(f"$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, check=False)  # noqa: S603 - explicit argv
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit={proc.returncode}): {' '.join(cmd)}")


def main() -> int:
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    default_copy = REPO_ROOT / "outputs" / "fresh_copy_runs" / stamp
    parser = argparse.ArgumentParser(description="Verify fresh-copy Compose startup on new volumes")
    parser.add_argument("--copy-dir", default=str(default_copy))
    parser.add_argument("--project-name", default=f"sas-fresh-{stamp.lower()}")
    parser.add_argument("--port", default="8444")
    parser.add_argument("--tag", default=f"fresh-{stamp.lower()}")
    args = parser.parse_args()

    copy_dir = pathlib.Path(args.copy_dir).resolve()
    if copy_dir.exists():
        print(f"ERROR: refusing to overwrite {copy_dir}", file=sys.stderr)
        return 2
    copy_dir.mkdir(parents=True, exist_ok=False)

    for item in COPY_ITEMS:
        src = REPO_ROOT / item
        dst = copy_dir / item
        if src.is_dir():
            shutil.copytree(src, dst, ignore=_ignore)
        else:
            shutil.copy2(src, dst)

    compose_path = copy_dir / "infra" / "compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8")
    updated = compose_text.replace("name: secure-ad-studio", f"name: {args.project_name}", 1)
    if updated == compose_text:
        raise RuntimeError("Failed to rewrite Compose project name in fresh copy")
    compose_path.write_text(updated, encoding="utf-8", newline="\n")

    py = sys.executable
    _run([py, "scripts/ops.py", "init-local", "--tag", args.tag], cwd=copy_dir, timeout=120)

    env_path = copy_dir / ".env"
    env_text = env_path.read_text(encoding="utf-8")
    env_text = env_text.replace("EDGE_HTTPS_PORT=8443", f"EDGE_HTTPS_PORT={args.port}")
    env_text = env_text.replace(
        "APP_ORIGIN=https://127.0.0.1:8443",
        f"APP_ORIGIN=https://127.0.0.1:{args.port}",
    )
    env_path.write_text(env_text, encoding="utf-8", newline="\n")

    docker_bin = _docker_bin()
    try:
        _run([py, "scripts/ops.py", "up", "--tag", args.tag], cwd=copy_dir, timeout=420)
        print("=== FRESH COPY VOLUMES ===")
        subprocess.run(  # noqa: S603 - explicit argv docker call
            [docker_bin, "volume", "ls", "--filter", f"name={args.project_name}"],
            timeout=30,
            check=False,
        )
        print("=== FRESH COPY CONTAINERS ===")
        subprocess.run(  # noqa: S603 - explicit argv docker compose call
            [
                docker_bin,
                "compose",
                "-f",
                str(compose_path),
                "--env-file",
                str(env_path),
                "ps",
                "-a",
            ],
            cwd=copy_dir,
            timeout=30,
            check=False,
        )
    finally:
        # Stop containers without deleting volumes (HR-C3)
        subprocess.run(  # noqa: S603 - explicit argv ops.py down call
            [py, "scripts/ops.py", "down"],
            cwd=copy_dir,
            env=os.environ.copy(),
            timeout=120,
            check=False,
        )

    print("OK: fresh copy started with new volumes, passed readiness + smoke journey, and stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
