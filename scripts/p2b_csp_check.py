#!/usr/bin/env python3
"""Verify zero CSP/console style violations in headless Chromium under strict style-src 'self'."""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402

PW_IMAGE = (
    "mcr.microsoft.com/playwright/python:v1.58.0-noble"
    "@sha256:678457c4c323b981d8b4befc57b95366bb1bb6aa30057b1269f6b171e8d9975a"
)


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)
    edge_cid_proc = eval_runner._compose(env_path, "ps", "-q", "edge", timeout=15)
    edge_cid = edge_cid_proc.stdout.strip()
    if edge_cid_proc.returncode != 0 or not edge_cid:
        raise RuntimeError(f"Could not find edge container ID: {edge_cid_proc.stderr}")

    inner_py = """
import json, os
from playwright.sync_api import sync_playwright

base = os.environ["APP_ORIGIN"]
console_errors = []
page_errors = []
csp_violations = []
with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    ctx = b.new_context(ignore_https_errors=True)
    page = ctx.new_page()
    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    page.goto(base + "/", wait_until="networkidle", timeout=30000)
    page.evaluate('''() => {
        window.__csp = [];
        document.addEventListener(
            "securitypolicyviolation",
            e => window.__csp.push(e.violatedDirective)
        );
    }''')
    page.wait_for_timeout(500)
    csp_violations = page.evaluate("() => window.__csp")
    title = page.title()
    dom_len = page.evaluate("() => document.body.innerText.length")
    b.close()

# Ignore expected 401 console error from initial anonymous /api/auth/me check.
non_auth_errors = [e for e in console_errors if "401" not in e]
csp_console = [e for e in console_errors if "Content Security Policy" in e]
print(json.dumps({
    "title": title,
    "dom_text_length": dom_len,
    "csp_event_violations": csp_violations,
    "csp_console_errors": csp_console,
    "non_401_console_errors": non_auth_errors,
    "page_errors": page_errors,
}, indent=2))
raise SystemExit(1 if (csp_violations or csp_console or non_auth_errors or page_errors) else 0)
"""
    cmd = [
        eval_runner._bin("docker"),
        "run",
        "-i",
        "--rm",
        "--network",
        f"container:{edge_cid}",
        "-e",
        f"APP_ORIGIN={env['APP_ORIGIN']}",
        PW_IMAGE,
        "sh",
        "-c",
        "pip install --no-cache-dir -q playwright==1.58.0 && python -",
    ]
    proc = eval_runner._run_argv(cmd, timeout=180, input_text=inner_py)
    if proc.stdout:
        print(proc.stdout, end="")
    if proc.returncode != 0 and proc.stderr:
        print(proc.stderr[-500:], file=sys.stderr, end="")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
