#!/usr/bin/env python3
"""Headless Chromium driver for TASK P2b-FE-FIX browser verification.

Reuses p2b_fe_traffic_inner helpers for the 1/2/3-tab traffic matrix and adds:
- forced_429_initial_load_drill (GET /api/auth/me -> 429 Retry-After: 2)
- action_error_survives_poll_drill (POST /api/generate -> 400 while polling)
- forced_429_retry_after_and_clear_drill (GET /api/jobs -> 429 Retry-After: 2)
- forced_429_credit_refresh_drill (first post-terminal GET /api/credits -> 429 Retry-After: 2)
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import time

from playwright.sync_api import Page, Response, Route, sync_playwright

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import p2b_fe_traffic_inner as base  # noqa: E402

EM_DASH = "\u2014"


def _run_forced_429_initial_load_drill(rec: base.Recorder, page: Page) -> dict[str, object]:
    scen_id = "forced_429_initial_load_drill"
    rec.active_scenario = scen_id
    state: dict[str, object] = {
        "intercept_count": 0,
        "t_intercepted": None,
        "t_next_real": None,
        "next_real_status": None,
    }

    def _handler(route: Route) -> None:
        if route.request.method != "GET":
            route.continue_()
            return
        if int(str(state["intercept_count"])) == 0:
            state["intercept_count"] = 1
            state["t_intercepted"] = time.monotonic()
            route.fulfill(
                status=429,
                headers={"Content-Type": "application/json", "Retry-After": "2"},
                body='{"detail":"Too many requests"}',
            )
            return
        resp = route.fetch()
        if state["t_next_real"] is None:
            state["t_next_real"] = time.monotonic()
            state["next_real_status"] = int(resp.status)
        route.fulfill(response=resp)

    t0 = time.monotonic()
    alert_after_429: str | None = None
    alert_after_recovery: str | None = None
    retry_gap_s: float | None = None
    dashboard_visible = False
    page.route("**/api/auth/me", _handler)
    try:
        page.reload(wait_until="domcontentloaded", timeout=30000)
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            if state["t_intercepted"] is not None and alert_after_429 is None:
                b = base._read_ui_banners(page)  # noqa: SLF001
                if b["alert_text"] is not None:
                    alert_after_429 = str(b["alert_text"])
                    base._capture_shot(rec, page, "drill_initial_429_banner")  # noqa: SLF001
            if state["t_next_real"] is not None:
                page.wait_for_selector("text=Credits", timeout=15000)
                page.wait_for_load_state("networkidle", timeout=10000)
                page.wait_for_timeout(300)
                b = base._read_ui_banners(page)  # noqa: SLF001
                alert_after_recovery = str(b["alert_text"]) if b["alert_text"] is not None else None
                dashboard_visible = True
                retry_gap_s = round(
                    float(str(state["t_next_real"])) - float(str(state["t_intercepted"])), 3
                )
                base._capture_shot(rec, page, "drill_initial_429_recovered")  # noqa: SLF001
                break
            page.wait_for_timeout(150)
    finally:
        page.unroute("**/api/auth/me", _handler)

    return {
        "scenario_id": scen_id,
        "label": "DRILL_ROUTE_INTERCEPT",
        "duration_s": round(time.monotonic() - t0, 2),
        "intercept_count": state["intercept_count"],
        "next_real_status": state["next_real_status"],
        "retry_gap_seconds": retry_gap_s,
        "backoff_respected": retry_gap_s is not None and retry_gap_s >= 1.8,
        "alert_after_429": alert_after_429,
        "has_real_em_dash": alert_after_429 is not None and EM_DASH in alert_after_429,
        "alert_after_recovery": alert_after_recovery,
        "dashboard_visible_after_recovery": dashboard_visible,
        "banner_cleared_after_recovery": (
            alert_after_429 is not None and alert_after_recovery is None and dashboard_visible
        ),
    }


def _run_action_error_and_settlement_drill(rec: base.Recorder, page: Page) -> dict[str, object]:
    """Start one job, confirm a failed action survives polling, then 429 post-job credits."""
    scen_id = "action_error_and_settlement_drill"
    rec.active_scenario = scen_id
    job_poll_200_count = 0

    def _on_resp(resp: Response) -> None:
        nonlocal job_poll_200_count
        if resp.request.method == "GET" and resp.url.endswith("/api/jobs") and resp.status == 200:
            job_poll_200_count += 1

    page.on("response", _on_resp)
    gen_intercepted = False

    def _fail_generate(route: Route) -> None:
        nonlocal gen_intercepted
        if route.request.method != "POST":
            route.continue_()
            return
        gen_intercepted = True
        route.fulfill(
            status=400,
            headers={"Content-Type": "application/json"},
            body='{"detail":"Simulated action failure"}',
        )

    settle_state: dict[str, object] = {
        "intercept_count": 0,
        "t_intercepted": None,
        "t_next_real": None,
        "next_real_status": None,
    }

    def _fail_first_credits(route: Route) -> None:
        if route.request.method != "GET":
            route.continue_()
            return
        if int(str(settle_state["intercept_count"])) == 0:
            settle_state["intercept_count"] = 1
            settle_state["t_intercepted"] = time.monotonic()
            route.fulfill(
                status=429,
                headers={"Content-Type": "application/json", "Retry-After": "2"},
                body='{"detail":"Too many requests"}',
            )
            return
        resp = route.fetch()
        if settle_state["t_next_real"] is None:
            settle_state["t_next_real"] = time.monotonic()
            settle_state["next_real_status"] = int(resp.status)
        route.fulfill(response=resp)

    t0 = time.monotonic()
    action_alert_initial: str | None = None
    action_alert_after_poll: str | None = None
    polls_after_action_error = 0
    settle_alert_after_429: str | None = None
    settle_alert_after_recovery: str | None = None
    settle_retry_gap_s: float | None = None
    terminal_state = "timeout"

    try:
        initial_badge_count = page.locator("table .badge").count()
        page.fill("#gen-prompt", "P2b-FE-FIX action+settlement DRILL (fictional)")
        page.click('button:has-text("Generate (")')
        page.wait_for_function(
            f"() => document.querySelectorAll('table .badge').length > {initial_badge_count}",
            timeout=30000,
        )

        # Phase A: trigger a failed action while the active job is polling.
        page.route("**/api/generate", _fail_generate)
        try:
            page.fill("#gen-prompt", "Should fail cleanly without charging")
            page.click('button:has-text("Generate (")')
            page.wait_for_selector('[role="alert"]', timeout=10000)
            action_alert_initial = str(base._read_ui_banners(page)["alert_text"])  # noqa: SLF001
            polls_before = job_poll_200_count
            poll_deadline = time.monotonic() + 14.0
            while time.monotonic() < poll_deadline and job_poll_200_count < polls_before + 1:
                page.wait_for_timeout(200)
            page.wait_for_timeout(300)
            polls_after_action_error = job_poll_200_count - polls_before
            b_after = base._read_ui_banners(page)  # noqa: SLF001
            action_alert_after_poll = (
                str(b_after["alert_text"]) if b_after["alert_text"] is not None else None
            )
            base._capture_shot(rec, page, "drill_action_error_survived_poll")  # noqa: SLF001
        finally:
            page.unroute("**/api/generate", _fail_generate)

        # Phase B: arm settlement GET /api/credits 429 before the active job completes.
        page.route("**/api/credits", _fail_first_credits)
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            b_now = base._read_ui_banners(page)  # noqa: SLF001
            raw_badges = b_now["job_badges"]
            badges = raw_badges if isinstance(raw_badges, list) else []
            if badges and str(badges[0]) in ("succeeded", "failed", "cancelled"):
                terminal_state = str(badges[0])
            if settle_state["t_intercepted"] is not None and settle_alert_after_429 is None:
                page.wait_for_timeout(200)
                b_s = base._read_ui_banners(page)  # noqa: SLF001
                if b_s["alert_text"] is not None:
                    settle_alert_after_429 = str(b_s["alert_text"])
                    base._capture_shot(rec, page, "drill_settlement_429_banner")  # noqa: SLF001
            if settle_state["t_next_real"] is not None:
                page.wait_for_timeout(400)
                b_r = base._read_ui_banners(page)  # noqa: SLF001
                settle_alert_after_recovery = (
                    str(b_r["alert_text"]) if b_r["alert_text"] is not None else None
                )
                settle_retry_gap_s = round(
                    float(str(settle_state["t_next_real"]))
                    - float(str(settle_state["t_intercepted"])),
                    3,
                )
                base._capture_shot(rec, page, "drill_settlement_429_recovered")  # noqa: SLF001
                break
            page.wait_for_timeout(200)
    finally:
        page.unroute("**/api/credits", _fail_first_credits)
        page.remove_listener("response", _on_resp)

    return {
        "action_error_survives_poll_drill": {
            "scenario_id": "action_error_survives_poll_drill",
            "label": "DRILL_ROUTE_INTERCEPT",
            "generate_intercepted": gen_intercepted,
            "action_alert_initial": action_alert_initial,
            "polls_after_action_error": polls_after_action_error,
            "action_alert_after_poll": action_alert_after_poll,
            "action_error_survived_poll": (
                action_alert_initial == "Simulated action failure"
                and polls_after_action_error >= 1
                and action_alert_after_poll == "Simulated action failure"
            ),
        },
        "forced_429_credit_refresh_drill": {
            "scenario_id": "forced_429_credit_refresh_drill",
            "label": "DRILL_ROUTE_INTERCEPT",
            "duration_s": round(time.monotonic() - t0, 2),
            "intercept_count": settle_state["intercept_count"],
            "next_real_status": settle_state["next_real_status"],
            "retry_gap_seconds": settle_retry_gap_s,
            "backoff_respected": settle_retry_gap_s is not None and settle_retry_gap_s >= 1.8,
            "alert_after_429": settle_alert_after_429,
            "has_real_em_dash": (
                settle_alert_after_429 is not None and EM_DASH in settle_alert_after_429
            ),
            "alert_after_recovery": settle_alert_after_recovery,
            "banner_cleared_after_recovery": (
                settle_alert_after_429 is not None and settle_alert_after_recovery is None
            ),
            "terminal_state": terminal_state,
        },
    }


def _run_fix_user_group(
    browser: object,
    base_url: str,
    tab_count: int,
    email: str,
    password: str,
    shots_dir: pathlib.Path | None,
    include_initial_loads: bool,
) -> dict[str, object]:
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900})  # type: ignore[attr-defined]
    rec = base.Recorder(base_url, shots_dir)
    rec.attach_context(ctx)
    summaries: list[dict[str, object]] = []
    drills: dict[str, object] = {}

    try:
        p1 = ctx.new_page()
        rec.register_page(p1, 1)

        if include_initial_loads:
            rec.active_scenario = "logged_out_page_load"
            t0 = time.monotonic()
            p1.goto(base_url + "/", wait_until="networkidle", timeout=30000)
            p1.wait_for_timeout(5000)
            summaries.append(rec.summarize_scenario("logged_out_page_load", time.monotonic() - t0))

            rec.active_scenario = "login_and_initial_load"
            t0 = time.monotonic()
            base._login_ui(p1, email, password)  # noqa: SLF001
            p1.wait_for_timeout(5000)
            summaries.append(
                rec.summarize_scenario("login_and_initial_load", time.monotonic() - t0)
            )

            rec.active_scenario = "authenticated_reload_1t"
            t0 = time.monotonic()
            p1.reload(wait_until="networkidle", timeout=30000)
            p1.wait_for_timeout(5000)
            summaries.append(
                rec.summarize_scenario("authenticated_reload_1t", time.monotonic() - t0)
            )
        else:
            rec.active_scenario = f"setup_login_{tab_count}t"
            p1.goto(base_url + "/", wait_until="networkidle", timeout=30000)
            base._login_ui(p1, email, password)  # noqa: SLF001
            p1.wait_for_timeout(2000)

        pages: list[Page] = [p1]
        for idx in range(2, tab_count + 1):
            pn = ctx.new_page()
            rec.register_page(pn, idx)
            rec.active_scenario = f"setup_open_tab_{tab_count}t"
            pn.goto(base_url + "/", wait_until="networkidle", timeout=30000)
            pn.wait_for_selector("text=Credits", timeout=30000)
            pages.append(pn)

        p1.wait_for_timeout(2000)

        idle_id = f"idle_65s_{tab_count}t"
        rec.active_scenario = idle_id
        t0 = time.monotonic()
        p1.wait_for_timeout(65000)
        idle_summary = rec.summarize_scenario(idle_id, time.monotonic() - t0)
        idle_summary["tab_count"] = tab_count
        summaries.append(idle_summary)

        job_id_scen = f"job_submit_to_terminal_{tab_count}t"
        rec.active_scenario = job_id_scen
        t0 = time.monotonic()
        p1.fill("#gen-prompt", f"P2b-FE-FIX traffic measurement {tab_count}t (fictional)")
        p1.click('button:has-text("Generate (")')
        p1.wait_for_selector("table .badge", timeout=30000)
        for pn in pages[1:]:
            pn.click('button:has-text("Refresh")', timeout=10000)

        terminal_reached = False
        terminal_state = "timeout"
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            b1 = base._read_ui_banners(p1)  # noqa: SLF001
            raw_badges = b1["job_badges"]
            badges = raw_badges if isinstance(raw_badges, list) else []
            if badges and str(badges[0]) in ("succeeded", "failed", "cancelled"):
                terminal_reached = True
                terminal_state = str(badges[0])
                break
            p1.wait_for_timeout(1000)

        post_term_start = time.monotonic()
        p1.wait_for_timeout(6000)
        post_term_reqs = sum(
            1
            for e in rec.events
            if e["scenario"] == job_id_scen
            and float(str(e["ts_req_mono"])) >= post_term_start
            and str(e["path"]).startswith("/api/")
        )
        job_summary = rec.summarize_scenario(job_id_scen, time.monotonic() - t0)
        job_summary["tab_count"] = tab_count
        job_summary["terminal_reached"] = terminal_reached
        job_summary["terminal_state"] = terminal_state
        job_summary["api_requests_in_6s_after_terminal"] = post_term_reqs
        job_summary["final_ui_banners_by_tab"] = [
            base._read_ui_banners(pg)  # noqa: SLF001
            for pg in pages
        ]
        summaries.append(job_summary)

        if include_initial_loads:
            drills["forced_429_initial_load_drill"] = _run_forced_429_initial_load_drill(rec, p1)
            combined = _run_action_error_and_settlement_drill(rec, p1)
            drills["action_error_survives_poll_drill"] = combined[
                "action_error_survives_poll_drill"
            ]
            drills["forced_429_credit_refresh_drill"] = combined["forced_429_credit_refresh_drill"]
            poll_drill = base._run_forced_429_drill(rec, p1)  # noqa: SLF001
            poll_alert = poll_drill.get("alert_after_429")
            poll_drill["has_real_em_dash"] = isinstance(poll_alert, str) and EM_DASH in poll_alert
            drills["forced_429_retry_after_and_clear_drill"] = poll_drill

        return {
            "tab_count": tab_count,
            "summaries": summaries,
            "drills": drills if drills else None,
            "ui_observations": {
                "tab_count": tab_count,
                "console_errors_count": len(
                    [e for e in rec.console_errors if "401" not in e["text"]]
                ),
                "console_errors_sample": [e for e in rec.console_errors if "401" not in e["text"]][
                    :10
                ],
                "page_errors": rec.page_errors,
            },
        }
    finally:
        ctx.close()


def main() -> int:
    base_url = base._require_env("BASE_URL")  # noqa: SLF001
    creds_path = pathlib.Path(base._require_env("CREDS_FILE"))  # noqa: SLF001
    shots_dir_str = os.environ.get("SHOTS_DIR")
    shots_dir = pathlib.Path(shots_dir_str) if shots_dir_str is not None else None
    if shots_dir is not None:
        shots_dir.mkdir(parents=True, exist_ok=True)
    creds = json.loads(creds_path.read_text(encoding="utf-8"))
    all_groups: list[dict[str, object]] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            for g in creds["groups"]:
                print(
                    f"[p2b-fe-fix-traffic] starting tab_count={g['tab_count']}",
                    file=sys.stderr,
                    flush=True,
                )
                all_groups.append(
                    _run_fix_user_group(
                        browser=browser,
                        base_url=base_url,
                        tab_count=int(g["tab_count"]),
                        email=str(g["email"]),
                        password=str(g["password"]),
                        shots_dir=shots_dir,
                        include_initial_loads=bool(g["include_initial_loads"]),
                    )
                )
        finally:
            browser.close()
    print(json.dumps({"groups": all_groups}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
