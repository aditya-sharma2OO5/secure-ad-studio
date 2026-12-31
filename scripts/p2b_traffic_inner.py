#!/usr/bin/env python3
"""Headless Chromium driver for TASK P2b-M real frontend traffic measurement.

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

from playwright.sync_api import BrowserContext, Page, Request, Response, sync_playwright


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
        self.warnings: list[str] = []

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
        now_wall = time.time()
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
            "ts_wall": round(now_wall, 3),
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
            source_guess = (
                "application"
                if "application/json" in ct.lower() and "too many requests" in body_excerpt.lower()
                else "edge"
            )
            self.http_429s.append(
                {
                    **ev,
                    "source_from_http": source_guess,
                    "body_excerpt": body_excerpt,
                }
            )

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
            path = str(e["path"])
            if path.startswith("/api/"):
                t_api.append(t)
                if e["method"] == "GET":
                    t_reads.append(t)
        r429 = [e for e in self.http_429s if e["scenario"] == scenario_id]
        r429_sources: collections.Counter[str] = collections.Counter()
        for e in r429:
            r429_sources[str(e["source_from_http"])] += 1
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
        p1.fill("#gen-prompt", f"P2b-M traffic measurement {tab_count}t (fictional)")
        p1.click('button:has-text("Generate (")')
        p1.wait_for_selector("table .badge", timeout=30000)
        for pn in pages[1:]:
            pn.click('button:has-text("Refresh")', timeout=10000)

        seen_429_ui: list[dict[str, object]] = []
        last_429_seen_count = 0
        terminal_reached = False
        terminal_state = "timeout"
        deadline = time.monotonic() + 180.0
        while time.monotonic() < deadline:
            cur_429s = [e for e in rec.http_429s if e["scenario"] == job_id_scen]
            if len(cur_429s) > last_429_seen_count:
                last_429_seen_count = len(cur_429s)
                for idx, pg in enumerate(pages, start=1):
                    banners = _read_ui_banners(pg)
                    if banners["alert_text"] is not None:
                        seen_429_ui.append(
                            {
                                "tab": idx,
                                "elapsed_s": round(time.monotonic() - t0, 2),
                                **banners,
                            }
                        )
                        _capture_shot(rec, pg, f"{job_id_scen}_tab{idx}_429")
            b1 = _read_ui_banners(p1)
            raw_badges = b1["job_badges"]
            badges = raw_badges if isinstance(raw_badges, list) else []
            if badges and str(badges[0]) in ("succeeded", "failed", "cancelled"):
                terminal_reached = True
                terminal_state = str(badges[0])
                break
            p1.wait_for_timeout(1000)

        post_term_start = time.monotonic()
        p1.wait_for_timeout(5000)
        post_term_reqs = sum(
            1
            for e in rec.events
            if e["scenario"] == job_id_scen
            and float(str(e["ts_req_mono"])) >= post_term_start
            and str(e["path"]).startswith("/api/")
        )
        final_banners = [_read_ui_banners(pg) for pg in pages]
        job_summary = rec.summarize_scenario(job_id_scen, time.monotonic() - t0)
        job_summary["tab_count"] = tab_count
        job_summary["terminal_reached"] = terminal_reached
        job_summary["terminal_state"] = terminal_state
        job_summary["api_requests_in_5s_after_terminal"] = post_term_reqs
        job_summary["ui_alerts_observed_on_429"] = seen_429_ui[:10]
        job_summary["final_ui_banners_by_tab"] = final_banners
        summaries.append(job_summary)

        ui_observations = {
            "tab_count": tab_count,
            "seen_429_ui_count": len(seen_429_ui),
            "console_errors_count": len([e for e in rec.console_errors if "401" not in e["text"]]),
            "console_errors_sample": [e for e in rec.console_errors if "401" not in e["text"]][:10],
            "page_errors": rec.page_errors,
            "warnings": rec.warnings,
        }
        return {
            "tab_count": tab_count,
            "summaries": summaries,
            "ui_observations": ui_observations,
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
    groups = creds["groups"]

    all_groups: list[dict[str, object]] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            for g in groups:
                print(
                    f"[traffic] starting tab_count={g['tab_count']}",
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
