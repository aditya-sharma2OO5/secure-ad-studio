#!/usr/bin/env python3
"""Frontend bundle security gate (docs/BRIEF.md D-7, S-7, ADR-0007).

Fails non-zero if built static assets contain:
  - localhost or 127.0.0.1
  - source map files (*.map) or sourceMappingURL comments
  - high-confidence secret patterns (PEM keys, cloud/git tokens)
  - PROMPT_CANARY_TOKEN (supplied via environment, never logged in full)
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("local_url", re.compile(r"localhost|127\.0\.0\.1", re.IGNORECASE)),
    ("sourcemap_comment", re.compile(r"sourceMappingURL=")),
)

TEXT_SUFFIXES = frozenset({".js", ".mjs", ".css", ".html", ".json", ".txt", ".svg"})


def scan_dist(
    dist_dir: pathlib.Path, canary: str | None, *, allow_localhost_drill: bool = False
) -> list[str]:
    if not dist_dir.is_dir():
        raise FileNotFoundError(f"Bundle directory does not exist: {dist_dir}")
    findings: list[str] = []
    scanned = 0
    for path in sorted(dist_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(dist_dir).as_posix()
        if path.suffix.lower() == ".map":
            findings.append(f"{rel}: forbidden source map file")
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in SECRET_PATTERNS:
            if allow_localhost_drill and label == "local_url":
                continue
            if pattern.search(text):
                findings.append(f"{rel}: matched forbidden pattern '{label}'")
        if canary is not None and canary in text:
            findings.append(f"{rel}: matched server-side PROMPT_CANARY_TOKEN")
    if scanned == 0:
        findings.append(f"{dist_dir}: no text bundle files scanned")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect built frontend bundle (D-7, S-7)")
    parser.add_argument("dist_dir", help="Path to built frontend dist directory")
    parser.add_argument(
        "--require-canary-env",
        action="store_true",
        help="Fail if PROMPT_CANARY_TOKEN environment variable is missing",
    )
    parser.add_argument(
        "--allow-localhost-drill",
        action="store_true",
        help="O-7 DRILL ONLY: skip local_url check (still blocks maps, secrets, canary)",
    )
    args = parser.parse_args()

    canary = os.environ.get("PROMPT_CANARY_TOKEN")
    if args.require_canary_env and (canary is None or not canary.strip()):
        print("FAIL: PROMPT_CANARY_TOKEN env var is required", file=sys.stderr)
        return 2
    if args.allow_localhost_drill:
        print(
            "DRILL OVERRIDE: --allow-localhost-drill enabled (O-7 non-production drill ONLY)",
            file=sys.stderr,
        )
    findings = scan_dist(
        pathlib.Path(args.dist_dir).resolve(),
        canary,
        allow_localhost_drill=bool(args.allow_localhost_drill),
    )
    if findings:
        for item in findings:
            print(f"FAIL: {item}")
        return 1
    print(f"OK: bundle gate passed for {args.dist_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
