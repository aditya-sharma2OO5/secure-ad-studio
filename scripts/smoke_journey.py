#!/usr/bin/env python3
"""Live post-deploy smoke journey against the Edge HTTPS endpoint (D-5, O-3)."""

from __future__ import annotations

import argparse
import os
import sys
import uuid

import httpx


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke journey against live stack")
    parser.add_argument(
        "--base-url", required=True, help="Edge base URL, e.g. https://127.0.0.1:8443"
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    parser.add_argument("--insecure-tls", action="store_true", help="Allow self-signed local CA")
    args = parser.parse_args()

    email = os.environ["SYNTHETIC_USER_EMAIL"]
    password = os.environ["SYNTHETIC_USER_PASSWORD"]
    base = args.base_url.rstrip("/")
    req_id = f"smoke-{uuid.uuid4().hex[:16]}"

    with httpx.Client(
        base_url=base,
        timeout=args.timeout,
        verify=not args.insecure_tls,
        headers={"X-Request-ID": req_id},
    ) as client:
        # 1. Edge-served SPA HTML must load and must not reference localhost/127.0.0.1
        home = client.get("/")
        if home.status_code != 200 or '<div id="root">' not in home.text:
            print(f"FAIL: SPA root check status={home.status_code}", file=sys.stderr)
            return 1
        if "localhost" in home.text.lower() or "127.0.0.1" in home.text:
            print("FAIL: SPA HTML contains local host reference", file=sys.stderr)
            return 1

        # 2. Readiness check
        ready = client.get("/api/health/ready")
        if ready.status_code != 200 or ready.json().get("status") != "ready":
            print(
                f"FAIL: readiness check status={ready.status_code} body={ready.text}",
                file=sys.stderr,
            )
            return 1

        # 3. Login as FICTIONAL synthetic user
        login = client.post(
            "/api/auth/login",
            json={"email": email, "password": password, "turnstile_token": None},
        )
        if login.status_code != 200:
            print(f"FAIL: synthetic login status={login.status_code}", file=sys.stderr)
            return 1
        csrf_token = login.json()["csrf_token"]

        # 4. Authenticated reads
        for path in ("/api/auth/me", "/api/credits", "/api/jobs", "/api/products"):
            resp = client.get(path)
            if resp.status_code != 200:
                print(f"FAIL: GET {path} status={resp.status_code}", file=sys.stderr)
                return 1

        # 5. Logout with CSRF
        out = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
        if out.status_code != 200:
            print(f"FAIL: logout status={out.status_code}", file=sys.stderr)
            return 1

    print(f"OK: smoke journey passed (request_id={req_id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
