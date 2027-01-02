#!/usr/bin/env python3
"""Outside-in synthetic browser journey monitor (O-1, O-4, O-7, Reference Incident).

Uses a local TCP loopback relay (127.0.0.1:<edge_port> -> edge:8443) so headless Chromium
sends the exact APP_ORIGIN (https://127.0.0.1:8443) without weakening require_same_origin.
If the frontend bundle calls http://localhost:8000/api, Chromium hits localhost:8000 inside
this container (refused) AND the off-origin request listener marks the journey failed.
"""

from __future__ import annotations

import base64
import json
import os
import re
import select
import signal
import socket
import threading
import time
import urllib.parse
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from playwright.sync_api import ConsoleMessage, Page, Request, Response

# Valid 1x1 RGB PNG (base64) for one-time synthetic product upload (fictional probe asset).
_SYNTH_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if val is None or not val.strip():
        raise RuntimeError(f"Missing required env var: {name}")
    return val.strip()


def _pipe_sockets(client_sock: socket.socket, upstream_sock: socket.socket) -> None:
    try:
        while True:
            readable, _, _ = select.select([client_sock, upstream_sock], [], [], 30.0)
            if not readable:
                break
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                target = upstream_sock if sock is client_sock else client_sock
                target.sendall(data)
    except OSError:
        return
    finally:
        client_sock.close()
        upstream_sock.close()


def _start_loopback_relay(listen_port: int, upstream_host: str, upstream_port: int) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port))
    srv.listen(64)

    def _accept_loop() -> None:
        while True:
            try:
                client_sock, _ = srv.accept()
            except OSError:
                return
            try:
                upstream_sock = socket.create_connection((upstream_host, upstream_port), timeout=5)
            except OSError:
                client_sock.close()
                continue
            threading.Thread(
                target=_pipe_sockets, args=(client_sock, upstream_sock), daemon=True
            ).start()

    threading.Thread(target=_accept_loop, daemon=True).start()


def _post_result(ingest_url: str, payload: dict[str, object]) -> None:
    import http.client

    parsed = urllib.parse.urlparse(ingest_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported OBS_HUB_INGEST_URL scheme: {ingest_url}")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    path = parsed.path if parsed.path else "/"
    body = json.dumps(payload).encode("utf-8")
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    conn = conn_cls(parsed.hostname, port, timeout=5)
    try:
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
    except OSError as exc:
        print(
            json.dumps({"event": "obs_hub_ingest_error", "error": type(exc).__name__}),
            flush=True,
        )
    finally:
        conn.close()


def parse_credits_text(text: str) -> tuple[int, int]:
    avail_m = re.search(r"Available:\s*(\d+)\s*credits", text)
    res_m = re.search(r"Reserved \(in flight\):\s*(\d+)\s*credits", text)
    if avail_m is None or res_m is None:
        raise RuntimeError(f"credits_unreadable:{text[:120]}")
    return int(avail_m.group(1)), int(res_m.group(1))


def parse_job_cost_text(text: str) -> int:
    cost_m = re.search(r"Cost per job:\s*(\d+)\s*credits", text)
    if cost_m is None:
        raise RuntimeError(f"job_cost_unreadable:{text[:120]}")
    return int(cost_m.group(1))


def evaluate_credit_state(available: int, reserved: int, job_cost: int) -> str | None:
    if job_cost <= 0:
        raise ValueError(f"Invalid job_cost: {job_cost}")
    if available < job_cost:
        return f"credits_exhausted:available={available},required={job_cost},reserved={reserved}"
    return None


def _read_credits_and_cost(page: Page) -> tuple[tuple[int, int], int]:
    text = page.locator("section.card:has(h2:has-text('Credits'))").inner_text(timeout=8000)
    return parse_credits_text(text), parse_job_cost_text(text)


def _read_credits(page: Page) -> tuple[int, int]:
    text = page.locator("section.card:has(h2:has-text('Credits'))").inner_text(timeout=8000)
    return parse_credits_text(text)


def _cleanup_queued_jobs(page: Page, max_cancel: int = 10) -> tuple[int, list[str]]:
    cleaned = 0
    errors: list[str] = []
    skip_idx = 0
    for _ in range(max_cancel):
        buttons = page.locator("tr:has(span.badge-queued) button:has-text('Cancel')")
        count = buttons.count()
        if count <= skip_idx:
            break
        target_btn = buttons.nth(skip_idx)
        try:
            with page.expect_response(
                lambda r: (
                    "/api/jobs/" in r.url
                    and r.url.endswith("/cancel")
                    and r.request.method == "POST"
                ),
                timeout=12000,
            ) as cancel_info:
                target_btn.click()
            status = cancel_info.value.status
            if status != 200:
                errors.append(f"leftover_cancel_status:{status}")
                skip_idx += 1
                continue
            cleaned += 1
            page.wait_for_load_state("networkidle", timeout=10000)
        except Exception as exc:  # noqa: BLE001 - record leftover cancel failure without looping
            errors.append(f"leftover_cancel_error:{type(exc).__name__}")
            skip_idx += 1
    return cleaned, errors


def _retry_cancel_job(page: Page, job_id: str) -> bool:
    short_id = job_id[:8]
    cancel_btn = page.locator(f"tr:has-text('{short_id}') button:has-text('Cancel')")
    if cancel_btn.count() == 0:
        return False
    try:
        with page.expect_response(
            lambda r: f"/api/jobs/{job_id}/cancel" in r.url and r.request.method == "POST",
            timeout=10000,
        ) as cancel_info:
            cancel_btn.first.click()
        if cancel_info.value.status != 200:
            return False
        page.locator(f"tr:has-text('{short_id}') span.badge-cancelled").wait_for(
            state="visible", timeout=10000
        )
        return True
    except Exception as exc:  # noqa: BLE001 - log retry error without masking original failure
        print(
            json.dumps(
                {
                    "event": "synthetic_cleanup_retry_failed",
                    "job_id": job_id,
                    "error_type": type(exc).__name__,
                }
            ),
            flush=True,
        )
        return False


def _ensure_synthetic_product(page: Page) -> str:
    options = page.locator("#gen-product option")
    if options.count() <= 1:
        page.fill("#prod-name", "Synthetic Probe Product (FICTIONAL)")
        page.set_input_files(
            "#prod-file",
            {
                "name": "synthetic_probe.png",
                "mimeType": "image/png",
                "buffer": _SYNTH_PNG_BYTES,
            },
        )
        with page.expect_response(
            lambda r: "/api/products" in r.url and r.request.method == "POST",
            timeout=15000,
        ) as resp_info:
            page.click('button:has-text("Upload product")')
        up_resp = resp_info.value
        if up_resp.status != 201:
            raise RuntimeError(f"synthetic_product_upload_failed:{up_resp.status}")
        page.wait_for_function(
            "() => document.querySelectorAll('#gen-product option').length > 1",
            timeout=10000,
        )
    value = options.nth(1).get_attribute("value")
    if not value:
        raise RuntimeError("synthetic_product_value_missing")
    return value


def run_once(
    app_origin: str, email: str, password: str, insecure_local_ca: bool
) -> dict[str, object]:
    from playwright.sync_api import sync_playwright

    req_id = f"synth-{uuid.uuid4().hex[:16]}"
    origin_parsed = urllib.parse.urlparse(app_origin)
    expected_origin = f"{origin_parsed.scheme}://{origin_parsed.netloc}".lower()
    off_origin_urls: list[str] = []
    failed_requests: list[str] = []
    api_5xx: list[str] = []
    t0 = time.monotonic()
    failure_reason: str | None = None
    generated_job_id: str | None = None
    credits_before: tuple[int, int] | None = None
    credits_after: tuple[int, int] | None = None
    leftovers_cleaned = 0
    cleanup_retry_succeeded: bool | None = None
    cancel_confirmed = False

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(
                ignore_https_errors=insecure_local_ca,
                extra_http_headers={"X-Request-ID": req_id},
            )
            page = ctx.new_page()

            def _on_request(req: Request) -> None:
                parsed = urllib.parse.urlparse(req.url)
                if parsed.scheme in ("http", "https"):
                    req_origin = f"{parsed.scheme}://{parsed.netloc}".lower()
                    if req_origin != expected_origin:
                        off_origin_urls.append(f"{parsed.scheme}://{parsed.netloc}{parsed.path}")

            def _on_req_failed(req: Request) -> None:
                failed_requests.append(f"{req.method} {req.url}")

            def _on_response(resp: Response) -> None:
                if resp.status >= 500 and resp.url.startswith(expected_origin + "/api/"):
                    api_5xx.append(f"{resp.status} {resp.url}")

            def _on_console(msg: ConsoleMessage) -> None:
                text = msg.text
                if "Content Security Policy" in text or "Refused to connect to" in text:
                    m = re.search(r"https?://[^\s'\"\\]+", text)
                    if m is not None:
                        off_origin_urls.append(m.group(0))
                    else:
                        off_origin_urls.append(text[:120])

            page.on("request", _on_request)
            page.on("requestfailed", _on_req_failed)
            page.on("response", _on_response)
            page.on("console", _on_console)

            try:
                page.goto(app_origin.rstrip("/") + "/", wait_until="networkidle", timeout=15000)
                page.wait_for_selector("#auth-email", timeout=10000)
                if off_origin_urls:
                    raise RuntimeError(f"off_origin_request:{off_origin_urls[0]}")
                page.fill("#auth-email", email)
                page.fill("#auth-password", password)
                page.click('button[type="submit"]')
                page.wait_for_selector('h2:has-text("Credits")', timeout=12000)
                page.wait_for_load_state("networkidle", timeout=10000)

                product_id = _ensure_synthetic_product(page)
                leftovers_cleaned, leftover_errors = _cleanup_queued_jobs(page)
                if leftovers_cleaned > 0:
                    page.wait_for_load_state("networkidle", timeout=10000)

                credits_before, job_cost = _read_credits_and_cost(page)
                credit_err = evaluate_credit_state(credits_before[0], credits_before[1], job_cost)
                if credit_err is not None:
                    raise RuntimeError(credit_err)
                if leftover_errors:
                    raise RuntimeError(f"leftover_cleanup_failed:{leftover_errors[0]}")

                # Click Generate -> confirm accepted (202) -> cancel -> confirm released.
                page.select_option("#gen-product", product_id)
                page.fill("#gen-prompt", f"Synthetic health probe {req_id} (fictional)")
                with page.expect_response(
                    lambda r: "/api/generate" in r.url and r.request.method == "POST",
                    timeout=12000,
                ) as gen_info:
                    page.click('button[type="submit"]:has-text("Generate")')
                gen_resp = gen_info.value
                if off_origin_urls:
                    raise RuntimeError(f"off_origin_request:{off_origin_urls[0]}")
                if gen_resp.status == 402:
                    raise RuntimeError(
                        f"credits_exhausted:http_402,available={credits_before[0]},"
                        f"required={job_cost},reserved={credits_before[1]}"
                    )
                if gen_resp.status != 202:
                    raise RuntimeError(f"generate_status:{gen_resp.status}")
                gen_body = gen_resp.json()
                generated_job_id = str(gen_body["job_id"])
                short_id = generated_job_id[:8]

                cancel_btn = page.locator(f"tr:has-text('{short_id}') button:has-text('Cancel')")
                cancel_btn.wait_for(state="visible", timeout=10000)
                with page.expect_response(
                    lambda r: (
                        f"/api/jobs/{generated_job_id}/cancel" in r.url
                        and r.request.method == "POST"
                    ),
                    timeout=12000,
                ) as cancel_info:
                    cancel_btn.click()
                if cancel_info.value.status != 200:
                    raise RuntimeError(f"cancel_status:{cancel_info.value.status}")

                cancelled_badge = page.locator(f"tr:has-text('{short_id}') span.badge-cancelled")
                cancelled_badge.wait_for(state="visible", timeout=10000)
                cancel_confirmed = True
                page.wait_for_load_state("networkidle", timeout=10000)
                credits_after = _read_credits(page)
                if credits_before[1] == 0:
                    if credits_after != credits_before:
                        raise RuntimeError(
                            f"credits_not_released:before={credits_before},after={credits_after}"
                        )
                elif credits_after[0] != credits_before[0] or credits_after[1] > credits_before[1]:
                    raise RuntimeError(
                        f"credits_not_released:before={credits_before},after={credits_after}"
                    )

                if off_origin_urls:
                    raise RuntimeError(f"off_origin_request:{off_origin_urls[0]}")
                if api_5xx:
                    raise RuntimeError(f"api_5xx:{api_5xx[0]}")
                if failed_requests:
                    raise RuntimeError(f"request_failed:{failed_requests[0]}")
                page.click('button:has-text("Log out")', timeout=8000)
                page.wait_for_selector("#auth-email", timeout=10000)
            except Exception as exc:  # noqa: BLE001 - report any journey failure honestly
                if off_origin_urls:
                    failure_reason = f"off_origin_request:{off_origin_urls[0]}"
                else:
                    failure_reason = str(exc)[:200]
                if generated_job_id is not None and not cancel_confirmed:
                    cleanup_retry_succeeded = _retry_cancel_job(page, generated_job_id)
            finally:
                ctx.close()
        finally:
            browser.close()

    duration_s = round(time.monotonic() - t0, 4)
    return {
        "success": failure_reason is None,
        "duration_seconds": duration_s,
        "failure_reason": failure_reason,
        "request_id": req_id,
        "job_id": generated_job_id,
        "leftovers_cleaned": leftovers_cleaned,
        "cleanup_retry_succeeded": cleanup_retry_succeeded,
        "credits_before": list(credits_before) if credits_before is not None else None,
        "credits_after": list(credits_after) if credits_after is not None else None,
    }


def main() -> int:
    app_env = _require_env("APP_ENV")
    app_origin = _require_env("APP_ORIGIN")
    email = _require_env("SYNTHETIC_USER_EMAIL")
    password = _require_env("SYNTHETIC_USER_PASSWORD")
    obs_ingest_url = _require_env("OBS_HUB_INGEST_URL")
    upstream_host = _require_env("EDGE_UPSTREAM_HOST")
    upstream_port = int(_require_env("EDGE_UPSTREAM_PORT"))
    interval_s = float(_require_env("SYNTHETIC_INTERVAL_SECONDS"))
    insecure_raw = _require_env("SYNTHETIC_INSECURE_LOCAL_CA").lower()
    insecure_local_ca = insecure_raw == "true"
    if app_env == "production" and insecure_local_ca:
        raise RuntimeError("SYNTHETIC_INSECURE_LOCAL_CA=true is forbidden in production")

    parsed = urllib.parse.urlparse(app_origin)
    listen_port = (
        parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    )
    if parsed.hostname in ("127.0.0.1", "localhost"):
        _start_loopback_relay(listen_port, upstream_host, upstream_port)

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(
        json.dumps(
            {
                "event": "synthetic_monitor_started",
                "target": app_origin,
                "interval_seconds": interval_s,
            }
        ),
        flush=True,
    )
    while not stop_event.is_set():
        res = run_once(app_origin, email, password, insecure_local_ca)
        _post_result(obs_ingest_url, res)
        print(json.dumps({"event": "synthetic_journey_run", **res}), flush=True)
        stop_event.wait(timeout=interval_s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
