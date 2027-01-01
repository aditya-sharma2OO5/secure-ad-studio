#!/usr/bin/env python3
"""Headless Chromium driver for TASK P2b-FE frontend traffic + forced-429 drill measurement.

Runs inside pinned mcr.microsoft.com/playwright/python:v1.58.0-noble attached to the
edge container network namespace. Reads ephemeral FICTIONAL user credentials from
CREDS_FILE (deleted by host wrapper) and never prints passwords, tokens, or emails.
"""

from __future__ import annotations

import collections
import json
import os
import pathlib
import sys
import time
import urllib.parse

from playwright.sync_api import BrowserContext, Page, Request, Response, Route, sync_playwright


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if val is None or not val.strip():
        raise RuntimeError(f"Missing required env var: {name}")
    return val.strip()


def _norm_path(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    parts = parsed.path.split("/")
    out: list[str] = []
    for p in parts:
        if len(p) == 36 and p.count("-") == 4:
            out.append("{id}")
        else:
            out.append(p)
    joined = "/".join(out)
    return joined if joined else "/"


def _peak_sliding_window(timestamps_s: list[float], window_s: float) -> int:
    if not timestamps_s:
        return 0
    ts = sorted(timestamps_s)
    best = 0
    left = 0
    for right in range(len(ts)):
        while ts[right] - ts[left] > window_s:
            left += 1
        span = right - left + 1
        if span > best:
            best = span
    return best


class Recorder:
    def __init__(self, base_url: str, shots_dir: pathlib.Path | None) -> None:
        self.base_url = base_url.rstrip("/")
        self.shots_dir = shots_dir
        self.events: list[dict[str, object]] = []
        self.http_429s: list[dict[str, object]] = []
        self.active_scenario = "init"
        self.tab_map: dict[Page, int] = {}
        self.page_errors: list[dict[str, str]] = []
        self.console_errors: list[dict[str, str]] = []
        self.req_times: dict[int, float] = {}
        self.shot_taken: set[str] = set()

    def attach_context(self, ctx: BrowserContext) -> None:
        ctx.on("request", self._on_request)
        ctx.on("response", self._on_response)

    def register_page(self, page: Page, tab_idx: int) -> None:
        self.tab_map[page] = tab_idx
        page.on(
            "pageerror",
            lambda e: self.page_errors.append(
                {"scenario": self.active_scenario, "tab": str(tab_idx), "error": str(e)[:200]}
            ),
        )
        page.on(
            "console",
            lambda m: (
                self.console_errors.append(
                    {"scenario": self.active_scenario, "tab": str(tab_idx), "text": m.text[:200]}
                )
                if m.type == "error"
                else None
            ),
        )

    def _on_request(self, req: Request) -> None:
        if not req.url.startswith(self.base_url):
            return
        self.req_times[id(req)] = time.monotonic()

    def _on_response(self, resp: Response) -> None:
        req = resp.request
        if not req.url.startswith(self.base_url):
            return
        now_m = time.monotonic()
        t_req = self.req_times.pop(id(req), None)
        if t_req is None:
            t_req = now_m
        frame = req.frame
        page_opt = frame.page if frame is not None else None
        tab_val = self.tab_map.get(page_opt) if page_opt is not None else None
        tab_idx = tab_val if tab_val is not None else -1
        path = _norm_path(req.url)
        headers = resp.headers
        ct_opt = headers.get("content-type")
        ct = ct_opt if ct_opt is not None else ""
        ra_opt = headers.get("retry-after")
        ra = ra_opt if ra_opt is not None else ""
        req_id_opt = headers.get("x-request-id")
        req_id = req_id_opt if req_id_opt is not None else ""
        status = int(resp.status)
        ev: dict[str, object] = {
            "scenario": self.active_scenario,
            "tab": tab_idx,
            "ts_mono": round(now_m, 4),
            "ts_req_mono": round(t_req, 4),
            "method": req.method,
            "path": path,
            "status": status,
            "content_type": ct,
            "retry_after": ra,
            "request_id": req_id,
        }
        self.events.append(ev)
        if status == 429:
            body_excerpt = resp.text()[:200].replace("\r", " ").replace("\n", " ")
            src = (
                "application"
                if "application/json" in ct.lower() and "too many requests" in body_excerpt.lower()
                else "edge"
            )
            self.http_429s.append({**ev, "source_from_http": src, "body_excerpt": body_excerpt})

    def summarize_scenario(self, scenario_id: str, duration_s: float) -> dict[str, object]:
        evs = [e for e in self.events if e["scenario"] == scenario_id]
        by_mp: collections.Counter[str] = collections.Counter()
        status_counts: collections.Counter[str] = collections.Counter()
        t_all: list[float] = []
        t_api: list[float] = []
        t_reads: list[float] = []
        t_by_mp: dict[str, list[float]] = {}
        for e in evs:
            mp = f"{e['method']} {e['path']}"
            by_mp[mp] += 1
            st = str(e["status"])
            status_counts[st] += 1
            t = float(str(e["ts_req_mono"]))
            t_all.append(t)
            t_by_mp.setdefault(mp, []).append(t)
            if str(e["path"]).startswith("/api/"):
                t_api.append(t)
                if e["method"] == "GET":
                    t_reads.append(t)
        r429 = [e for e in self.http_429s if e["scenario"] == scenario_id]
        r429_sources: collections.Counter[str] = collections.Counter(
            str(e["source_from_http"]) for e in r429
        )
        return {
            "scenario_id": scenario_id,
            "duration_s": round(duration_s, 2),
            "total_requests": len(evs),
            "api_requests": len(t_api),
            "api_read_requests": len(t_reads),
            "requests_by_method_path": dict(sorted(by_mp.items())),
            "status_counts": dict(sorted(status_counts.items())),
            "peak_1s_all": _peak_sliding_window(t_all, 1.0),
            "peak_1s_api": _peak_sliding_window(t_api, 1.0),
            "peak_1s_api_reads": _peak_sliding_window(t_reads, 1.0),
            "peak_60s_all": _peak_sliding_window(t_all, 60.0),
            "peak_60s_api": _peak_sliding_window(t_api, 60.0),
            "peak_60s_api_reads": _peak_sliding_window(t_reads, 60.0),
            "peak_1s_by_endpoint": {
                k: _peak_sliding_window(v, 1.0) for k, v in sorted(t_by_mp.items())
            },
            "peak_60s_by_endpoint": {
                k: _peak_sliding_window(v, 60.0) for k, v in sorted(t_by_mp.items())
            },
            "http_429_count": len(r429),
            "http_429_by_source_http": dict(sorted(r429_sources.items())),
            "http_429_events": r429[:20],
        }


def _read_ui_banners(page: Page) -> dict[str, object]:
    return page.evaluate(
        """() => {
            const alertEl = document.querySelector('[role="alert"]');
            const noticeEl = document.querySelector('.notice');
            const badges = Array.from(document.querySelectorAll('table .badge'))
                .map(e => e.textContent.trim());
            return {
                alert_text: alertEl ? alertEl.textContent.trim() : null,
                notice_text: noticeEl ? noticeEl.textContent.trim() : null,
                job_badges: badges
            };
        }"""
    )


def _login_ui(page: Page, email: str, password: str) -> None:
    page.fill("#auth-email", email)
    page.fill("#auth-password", password)
    page.click('button[type="submit"]')
    page.wait_for_selector("text=Credits", timeout=30000)
    page.wait_for_load_state("networkidle", timeout=30000)


def _capture_shot(rec: Recorder, page: Page, name: str) -> None:
    if rec.shots_dir is None or name in rec.shot_taken:
        return
    rec.shot_taken.add(name)
    page.screenshot(path=str(rec.shots_dir / f"{name}.png"), full_page=False)


def _run_forced_429_drill(rec: Recorder, page: Page) -> dict[str, object]:
    """DRILL_ROUTE_INTERCEPT: force one 429 + Retry-After: 2 poll and verify backoff + clear."""
    scen_id = "forced_429_retry_after_and_clear_drill"
    rec.active_scenario = scen_id
    state: dict[str, object] = {
        "intercept_count": 0,
        "t_intercepted": None,
        "t_next_real_poll": None,
        "next_real_status": None,
    }

    def _route_handler(route: Route) -> None:
        if route.request.method != "GET":
            route.continue_()
            return
        cnt = int(str(state["intercept_count"]))
        if cnt == 0:
            state["intercept_count"] = 1
            state["t_intercepted"] = time.monotonic()
            route.fulfill(
                status=429,
                headers={"Content-Type": "application/json", "Retry-After": "2"},
                body='{"detail":"Too many requests"}',
            )
            return
        resp = route.fetch()
        if state["t_next_real_poll"] is None:
            state["t_next_real_poll"] = time.monotonic()
            state["next_real_status"] = int(resp.status)
        route.fulfill(response=resp)

    t0 = time.monotonic()
    alert_after_429: str | None = None
    alert_after_recovery: str | None = None
    retry_gap_s: float | None = None
    terminal_state = "timeout"
    try:
        initial_badge_count = page.locator("table .badge").count()
        page.fill("#gen-prompt", "P2b-FE forced 429 DRILL (fictional)")
        page.click('button:has-text("Generate (")')
        page.wait_for_function(
            f"() => document.querySelectorAll('table .badge').length > {initial_badge_count}",
            timeout=30000,
        )
        # Attach intercept only after refreshData renders the new active job, so the
        # injected 429 hits the active-job poll loop directly.
        page.route("**/api/jobs", _route_handler)

        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            if state["t_intercepted"] is not None and alert_after_429 is None:
                page.wait_for_timeout(200)
                b = _read_ui_banners(page)
                if b["alert_text"] is not None:
                    alert_after_429 = str(b["alert_text"])
                    _capture_shot(rec, page, "drill_forced_429_banner")
            if state["t_next_real_poll"] is not None and alert_after_recovery is None:
                page.wait_for_timeout(300)
                b = _read_ui_banners(page)
                alert_after_recovery = str(b["alert_text"]) if b["alert_text"] is not None else None
                t_int = float(str(state["t_intercepted"]))
                t_nxt = float(str(state["t_next_real_poll"]))
                retry_gap_s = round(t_nxt - t_int, 3)
                _capture_shot(rec, page, "drill_forced_429_recovered")
            b_now = _read_ui_banners(page)
            raw_badges = b_now["job_badges"]
            badges = raw_badges if isinstance(raw_badges, list) else []
            if badges and str(badges[0]) in ("succeeded", "failed", "cancelled"):
                terminal_state = str(badges[0])
                break
            page.wait_for_timeout(500)
    finally:
        page.unroute("**/api/jobs", _route_handler)

    return {
        "scenario_id": scen_id,
        "label": "DRILL_ROUTE_INTERCEPT",
        "duration_s": round(time.monotonic() - t0, 2),
        "intercept_count": state["intercept_count"],
        "next_real_status": state["next_real_status"],
        "retry_gap_seconds": retry_gap_s,
        "backoff_respected": retry_gap_s is not None and retry_gap_s >= 1.8,
        "alert_after_429": alert_after_429,
        "alert_after_recovery": alert_after_recovery,
        "banner_cleared_after_recovery": (
            alert_after_429 is not None and alert_after_recovery is None
        ),
        "terminal_state": terminal_state,
    }


def _run_user_group(
    browser: object,
    base_url: str,
    tab_count: int,
    email: str,
    password: str,
    shots_dir: pathlib.Path | None,
    include_initial_loads: bool,
) -> dict[str, object]:
    ctx = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900})  # type: ignore[attr-defined]
    rec = Recorder(base_url, shots_dir)
    rec.attach_context(ctx)
    summaries: list[dict[str, object]] = []
    drill_result: dict[str, object] | None = None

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
            _login_ui(p1, email, password)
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
            _login_ui(p1, email, password)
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
        p1.fill("#gen-prompt", f"P2b-FE traffic measurement {tab_count}t (fictional)")
        p1.click('button:has-text("Generate (")')
        p1.wait_for_selector("table .badge", timeout=30000)
        for pn in pages[1:]:
            pn.click('button:has-text("Refresh")', timeout=10000)

        terminal_reached = False
        terminal_state = "timeout"
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            b1 = _read_ui_banners(p1)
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
        job_summary["final_ui_banners_by_tab"] = [_read_ui_banners(pg) for pg in pages]
        summaries.append(job_summary)

        if include_initial_loads:
            drill_result = _run_forced_429_drill(rec, p1)

        return {
            "tab_count": tab_count,
            "summaries": summaries,
            "forced_429_drill": drill_result,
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
    base_url = _require_env("BASE_URL")
    creds_path = pathlib.Path(_require_env("CREDS_FILE"))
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
                    f"[p2b-fe-traffic] starting tab_count={g['tab_count']}",
                    file=sys.stderr,
                    flush=True,
                )
                all_groups.append(
                    _run_user_group(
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
