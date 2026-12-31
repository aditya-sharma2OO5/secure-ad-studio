#!/usr/bin/env python3
"""S-10 controlled scraping test on fictional demo content (P2a, unhardened baseline)."""

from __future__ import annotations

import json
import pathlib
import sys
import time

import httpx

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402


def _prom_query_scalar(query: str) -> float:
    resp = httpx.get("http://127.0.0.1:9090/api/v1/query", params={"query": query}, timeout=10.0)
    resp.raise_for_status()
    result = resp.json()["data"]["result"]
    if not isinstance(result, list) or not result:
        return 0.0
    value = result[0]["value"]
    if not isinstance(value, list) or len(value) < 2:
        raise RuntimeError(f"Unexpected Prometheus value payload: {value!r}")
    return float(value[1])


def _run_k6_profile(
    env: dict[str, str],
    out_dir: pathlib.Path,
    profile_name: str,
    email: str,
    password: str,
    items: int,
    sleep_s: str,
) -> dict[str, object]:
    out_name = f"{profile_name}.json"
    cmd = [
        eval_runner._bin("docker"),
        "run",
        "--rm",
        "--network",
        "secure-ad-studio_edge_net",
        "-v",
        f"{REPO_ROOT / 'load'}:/load:ro",
        "-v",
        f"{out_dir}:/out",
        "-e",
        "BASE_URL=https://edge:8443",
        "-e",
        f"APP_ORIGIN={env['APP_ORIGIN']}",
        "-e",
        f"PROFILE={profile_name}",
        "-e",
        f"USER_EMAIL={email}",
        "-e",
        f"USER_PASSWORD={password}",
        "-e",
        f"ITEMS_COUNT={items}",
        "-e",
        f"SLEEP_SECONDS={sleep_s}",
        "-e",
        f"SUMMARY_OUT=/out/{out_name}",
        "-e",
        "RUN_LABEL=P2A_S10",
        "-e",
        "INSECURE_SKIP_TLS_VERIFY=true",
        eval_runner.K6_IMAGE,
        "run",
        "/load/k6_scraping.js",
    ]
    proc = eval_runner._run_argv(cmd, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(f"k6 {profile_name} failed: {proc.stderr[-300:]}")
    raw = json.loads((out_dir / out_name).read_text(encoding="utf-8"))
    metrics = raw["metrics"]

    def _cnt(name: str, m: dict[str, object] = metrics) -> int:
        entry = m.get(name)
        return int(entry["values"]["count"]) if isinstance(entry, dict) else 0

    return {
        "profile": profile_name,
        "sleep_seconds": float(sleep_s),
        "requests_total": _cnt("scrape_requests_total"),
        "items_returned": _cnt("scrape_items_returned"),
        "blocked_403_429": _cnt("scrape_blocked_403_429"),
        "edge_blocked": _cnt("scrape_edge_blocked"),
        "app_validation_rejected": _cnt("scrape_app_validation_rejected"),
        "app_auth_authz_ratelimit_rejected": _cnt("scrape_app_auth_authz_ratelimit_rejected"),
        "other_errors": _cnt("scrape_other_errors"),
    }


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)
    out_dir = REPO_ROOT / "outputs" / "P2a" / "s10_k6"
    out_dir.mkdir(parents=True, exist_ok=True)
    base = env["APP_ORIGIN"]

    # Seed one dedicated FICTIONAL user with 15 fictional products (no queued video jobs).
    client_setup, _me, email_fast, pw_fast = eval_runner._register_login(env_path, env, credits=50)
    csrf = str(client_setup.get("/api/auth/me").json()["csrf_token"])
    for idx in range(15):
        eval_runner._upload_product(client_setup, csrf, f"Fictional Demo Product {idx + 1:02d}")
    client_setup.close()

    # Record Prometheus rate-limit counter baseline before scraping.
    rl_before_val = _prom_query_scalar('sum(sas_rate_limit_hits_total{job="api"})')

    # 1. Fast API scraper via k6 (60 requests, 0s sleep).
    fast_api = _run_k6_profile(env, out_dir, "fast_scraper_api", email_fast, pw_fast, 60, "0")

    # 2. High-rate SPA page + bulk API pagination extraction.
    cli = eval_runner._client(base, base, timeout=20.0)
    page_ok = 0
    page_blocked = 0
    bulk_products_extracted = 0
    bulk_jobs_extracted = 0
    bulk_ledger_extracted = 0
    bulk_blocked = 0
    try:
        r_login = cli.post(
            "/api/auth/login",
            json={"email": email_fast, "password": pw_fast, "turnstile_token": None},
        )
        if r_login.status_code != 200:
            raise RuntimeError(f"S-10 bulk login failed: {r_login.status_code}")
        t0 = time.monotonic()
        for _ in range(30):
            rp = cli.get("/")
            if rp.status_code == 200:
                page_ok += 1
            elif rp.status_code in {403, 429}:
                page_blocked += 1
        page_elapsed_s = round(time.monotonic() - t0, 3)

        # Bulk pagination extraction at maximum allowed limit=100.
        r_p = cli.get("/api/products?limit=100&offset=0")
        if r_p.status_code == 200:
            bulk_products_extracted = len(r_p.json())
        elif r_p.status_code in {403, 429}:
            bulk_blocked += 1
        r_j = cli.get("/api/jobs?limit=100&offset=0")
        if r_j.status_code == 200:
            bulk_jobs_extracted = len(r_j.json())
        elif r_j.status_code in {403, 429}:
            bulk_blocked += 1
        r_c = cli.get("/api/credits?limit=100&offset=0")
        if r_c.status_code == 200:
            bulk_ledger_extracted = len(r_c.json()["ledger"])
        elif r_c.status_code in {403, 429}:
            bulk_blocked += 1
    finally:
        cli.close()

    # 3. Slow scraper staying under limits (20 requests, 2.0s sleep).
    c_slow, _ms, email_slow, pw_slow = eval_runner._register_login(env_path, env, credits=50)
    c_slow.close()
    slow_api = _run_k6_profile(
        env, out_dir, "slow_scraper_under_limits", email_slow, pw_slow, 20, "2.0"
    )

    # 4. Normal browsing control user (10 requests, 1.0s sleep).
    c_norm, _mn, email_norm, pw_norm = eval_runner._register_login(env_path, env, credits=50)
    c_norm.close()
    normal_api = _run_k6_profile(env, out_dir, "normal_browsing", email_norm, pw_norm, 10, "1.0")

    # Wait one Prometheus scrape cycle check via delta query.
    rl_after_val = _prom_query_scalar('sum(sas_rate_limit_hits_total{job="api"})')

    # Check whether Prometheus/Alertmanager has any alert rules loaded.
    rules_resp = httpx.get("http://127.0.0.1:9090/api/v1/rules", timeout=10.0)
    rule_groups = rules_resp.json()["data"]["groups"] if rules_resp.status_code == 200 else []
    alerts_resp = httpx.get("http://127.0.0.1:9090/api/v1/alerts", timeout=10.0)
    active_alerts = alerts_resp.json()["data"]["alerts"] if alerts_resp.status_code == 200 else []

    payload = {
        "target": "https://edge:8443 (local unhardened Nginx edge, FICTIONAL data only)",
        "fast_scraper_api": fast_api,
        "high_rate_spa_pages": {
            "requests": 30,
            "http_200": page_ok,
            "blocked_403_429": page_blocked,
            "elapsed_s": page_elapsed_s,
        },
        "bulk_pagination_extraction": {
            "products_seeded": 15,
            "products_extracted_single_request": bulk_products_extracted,
            "jobs_extracted_single_request": bulk_jobs_extracted,
            "ledger_rows_extracted_single_request": bulk_ledger_extracted,
            "blocked_403_429": bulk_blocked,
        },
        "slow_scraper_under_limits": slow_api,
        "normal_browsing_control": normal_api,
        "rate_limit_metric_delta": rl_after_val - rl_before_val,
        "prometheus_alert_rule_groups_loaded": len(rule_groups),
        "prometheus_active_alerts": len(active_alerts),
        "detection_status": {
            "fast_scraper": "unblocked_and_unalerted"
            if (fast_api["blocked_403_429"] == 0 and len(active_alerts) == 0)
            else "mitigated_or_alerted",
            "slow_scraper": "unblocked_and_unalerted"
            if (slow_api["blocked_403_429"] == 0 and len(active_alerts) == 0)
            else "mitigated_or_alerted",
            "normal_browsing_false_blocks": normal_api["blocked_403_429"],
        },
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
