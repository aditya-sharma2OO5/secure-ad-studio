#!/usr/bin/env python3
"""S-9 four-persona headless Chromium exposure assessment (P2a, unhardened build).

Runs inside pinned mcr.microsoft.com/playwright/python container attached to
secure-ad-studio_edge_net, targeting https://edge:8443. Uses FICTIONAL users only.
Credentials are passed via mounted ephemeral JSON (deleted by host wrapper after run)
and NEVER printed or written to output.
"""

from __future__ import annotations

import json
import os
import pathlib
import uuid

from playwright.sync_api import BrowserContext, Page, sync_playwright


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if val is None or not val.strip():
        raise RuntimeError(f"Missing required env var: {name}")
    return val.strip()


def _probe_urls(
    page: Page,
    base: str,
    origin: str,
    targets: list[tuple[str, str]],
    canary: str,
) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for method, path in targets:
        js = """
        async ({url, method, origin}) => {
            try {
                const resp = await fetch(url, {
                    method,
                    credentials: 'include',
                    headers: {'Origin': origin}
                });
                const text = await resp.text();
                return {
                    status: resp.status,
                    contentType: resp.headers.get('content-type') || '',
                    bytes: text.length,
                    body: text.slice(0, 600),
                    hasDetail: text.includes('"detail"')
                };
            } catch (err) {
                return {status: -1, contentType: '', bytes: 0, body: String(err), hasDetail: false};
            }
        }
        """
        res = page.evaluate(js, {"url": f"{base}{path}", "method": method, "origin": origin})
        body_text = str(res["body"])
        ct = str(res["contentType"])
        spa_fallback = (
            res["status"] == 200
            and "text/html" in ct.lower()
            and "<!doctype html" in body_text.lower()
        )
        results.append(
            {
                "method": method,
                "path": path,
                "status": int(res["status"]),
                "content_type": ct,
                "bytes": int(res["bytes"]),
                "spa_html_fallback": spa_fallback,
                "canary_leaked": canary in body_text,
            }
        )
    return results


def _storage_snapshot(ctx: BrowserContext, page: Page) -> dict[str, object]:
    doc_cookie = page.evaluate("() => document.cookie")
    ls_keys = page.evaluate("() => Object.keys(localStorage)")
    ss_keys = page.evaluate("() => Object.keys(sessionStorage)")
    cookies_meta = [
        {
            "name": c["name"],
            "httpOnly": bool(c["httpOnly"]),
            "secure": bool(c["secure"]),
            "sameSite": str(c["sameSite"]),
        }
        for c in ctx.cookies()
    ]
    return {
        "document_cookie_names": [
            p.split("=", 1)[0].strip() for p in str(doc_cookie).split(";") if p.strip()
        ],
        "browser_cookies_meta": cookies_meta,
        "local_storage_keys": ls_keys,
        "session_storage_keys": ss_keys,
    }


def _login_in_browser(
    page: Page, base: str, origin: str, email: str, password: str
) -> dict[str, object]:
    js = """
    async ({url, origin, email, password}) => {
        const resp = await fetch(url, {
            method: 'POST',
            credentials: 'include',
            headers: {'Content-Type': 'application/json', 'Origin': origin},
            body: JSON.stringify({email, password, turnstile_token: null})
        });
        const data = await resp.json().catch(() => ({}));
        return {
            status: resp.status,
            role: data.role || null,
            csrf_present: typeof data.csrf_token === 'string' && data.csrf_token.length > 0,
            csrf_token: data.csrf_token || null,
            user_id: data.id || null
        };
    }
    """
    return dict(
        page.evaluate(
            js,
            {
                "url": f"{base}/api/auth/login",
                "origin": origin,
                "email": email,
                "password": password,
            },
        )
    )


def main() -> int:
    base = _require_env("BASE_URL").rstrip("/")
    origin = _require_env("APP_ORIGIN").rstrip("/")
    creds_path = pathlib.Path(_require_env("CREDS_FILE"))
    canary = _require_env("PROMPT_CANARY_TOKEN")
    creds = json.loads(creds_path.read_text(encoding="utf-8"))

    # Pre-built tiny valid 1x1 PNG (bytes provided by host setup via creds JSON)
    user_a_product_id = str(creds["user_a_product_id"])
    user_a_job_id = str(creds["user_a_job_id"])
    user_a_output_url = str(creds["user_a_output_url"])

    matrix: dict[str, object] = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            # --- Persona 1: anonymous ---
            ctx_anon = browser.new_context(ignore_https_errors=True)
            net_anon: list[dict[str, object]] = []
            page_anon = ctx_anon.new_page()
            page_anon.on(
                "response",
                lambda r: net_anon.append({"path": r.url.replace(base, ""), "status": r.status}),
            )
            page_anon.goto(f"{base}/", wait_until="networkidle", timeout=30000)
            anon_dom_text_len = int(page_anon.evaluate("() => document.body.innerText.length"))
            anon_canary_dom = canary in str(page_anon.evaluate("() => document.body.innerText"))
            anon_probes = _probe_urls(
                page_anon,
                base,
                origin,
                [
                    ("GET", "/api/health/live"),
                    ("GET", "/api/health/ready"),
                    ("GET", "/api/auth/me"),
                    ("GET", "/api/products"),
                    ("GET", "/api/jobs"),
                    ("GET", f"/api/jobs/{user_a_job_id}"),
                    ("GET", f"/api/jobs/{user_a_job_id}/output-url"),
                    ("GET", "/api/credits"),
                    ("GET", "/api/admin/users"),
                    ("GET", "/api/admin/jobs"),
                    ("GET", "/api/admin/audit"),
                    ("GET", "/metrics"),
                    ("GET", "/storage-signed/"),
                    ("GET", "/storage-signed/sas-private-media/"),
                    ("GET", "/storage-signed/sas-private-media/outputs/fake"),
                    ("GET", "/.env"),
                    ("GET", "/.git/config"),
                    ("GET", "/assets/index.js.map"),
                ],
                canary,
            )
            matrix["anonymous"] = {
                "dom_text_length": anon_dom_text_len,
                "canary_in_dom": anon_canary_dom,
                "initial_network_responses": net_anon[:20],
                "storage": _storage_snapshot(ctx_anon, page_anon),
                "probes": anon_probes,
            }
            ctx_anon.close()

            # --- Persona 2: user_a (legitimate owner) ---
            ctx_a = browser.new_context(ignore_https_errors=True)
            page_a = ctx_a.new_page()
            page_a.goto(f"{base}/", wait_until="networkidle", timeout=30000)
            login_a = _login_in_browser(
                page_a, base, origin, str(creds["user_a_email"]), str(creds["user_a_password"])
            )
            if login_a["status"] != 200:
                raise RuntimeError(f"user_a browser login failed: {login_a['status']}")
            page_a.reload(wait_until="networkidle", timeout=30000)
            a_dom_text_len = int(page_a.evaluate("() => document.body.innerText.length"))
            a_canary_dom = canary in str(page_a.evaluate("() => document.body.innerText"))
            a_probes = _probe_urls(
                page_a,
                base,
                origin,
                [
                    ("GET", "/api/auth/me"),
                    ("GET", "/api/products"),
                    ("GET", "/api/jobs"),
                    ("GET", f"/api/jobs/{user_a_job_id}"),
                    ("GET", f"/api/jobs/{user_a_job_id}/output-url"),
                    ("GET", "/api/credits"),
                    ("GET", "/api/admin/users"),
                    ("GET", "/api/admin/jobs"),
                    ("GET", "/api/admin/audit"),
                ],
                canary,
            )
            # Download own signed URL via relative edge path
            signed_path = user_a_output_url.replace(origin, "")
            dl_a = page_a.evaluate(
                "async (u) => { const r = await fetch(u); const t = await r.text(); "
                "return {status: r.status, bytes: t.length, "
                "simulated: t.includes('\"SIMULATED\": true')}; }",
                f"{base}{signed_path}",
            )
            matrix["user_a"] = {
                "login_status": login_a["status"],
                "role": login_a["role"],
                "csrf_present": login_a["csrf_present"],
                "dom_text_length": a_dom_text_len,
                "canary_in_dom": a_canary_dom,
                "storage": _storage_snapshot(ctx_a, page_a),
                "probes": a_probes,
                "own_signed_download": dl_a,
            }
            ctx_a.close()

            # --- Persona 3: user_b_vs_a (horizontal + vertical escalation attempt) ---
            ctx_b = browser.new_context(ignore_https_errors=True)
            page_b = ctx_b.new_page()
            page_b.goto(f"{base}/", wait_until="networkidle", timeout=30000)
            login_b = _login_in_browser(
                page_b, base, origin, str(creds["user_b_email"]), str(creds["user_b_password"])
            )
            if login_b["status"] != 200:
                raise RuntimeError(f"user_b browser login failed: {login_b['status']}")
            csrf_b = str(login_b["csrf_token"])
            b_probes = _probe_urls(
                page_b,
                base,
                origin,
                [
                    ("GET", "/api/products"),
                    ("GET", "/api/jobs"),
                    ("GET", f"/api/jobs/{user_a_job_id}"),
                    ("GET", f"/api/jobs/{user_a_job_id}/output-url"),
                    ("GET", "/api/credits"),
                    ("GET", "/api/admin/users"),
                    ("GET", "/api/admin/jobs"),
                    ("GET", "/api/admin/audit"),
                ],
                canary,
            )
            # Active cross-user mutation attempts: cancel A's job + generate using A's product
            b_mutations = page_b.evaluate(
                """
                async ({base, origin, csrf, jobId, prodId, idemKey}) => {
                    const cancel = await fetch(`${base}/api/jobs/${jobId}/cancel`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: {'Origin': origin, 'X-CSRF-Token': csrf}
                    });
                    const gen = await fetch(`${base}/api/generate`, {
                        method: 'POST',
                        credentials: 'include',
                        headers: {
                            'Content-Type': 'application/json',
                            'Origin': origin,
                            'X-CSRF-Token': csrf,
                            'Idempotency-Key': idemKey
                        },
                        body: JSON.stringify({product_id: prodId, prompt: 'idor attempt'})
                    });
                    return {
                        cancel_status: cancel.status,
                        generate_with_a_product_status: gen.status
                    };
                }
                """,
                {
                    "base": base,
                    "origin": origin,
                    "csrf": csrf_b,
                    "jobId": user_a_job_id,
                    "prodId": user_a_product_id,
                    "idemKey": f"s9-idor-{uuid.uuid4().hex[:12]}",
                },
            )
            # Tampered signature probe against A's output URL
            tampered_path = signed_path[:-1] + ("0" if not signed_path.endswith("0") else "1")
            tampered_dl = page_b.evaluate(
                "async (u) => { const r = await fetch(u); return {status: r.status}; }",
                f"{base}{tampered_path}",
            )
            matrix["user_b_vs_a"] = {
                "login_status": login_b["status"],
                "role": login_b["role"],
                "storage": _storage_snapshot(ctx_b, page_b),
                "probes": b_probes,
                "cross_user_mutations": b_mutations,
                "tampered_signed_url_download": tampered_dl,
            }
            ctx_b.close()

            # --- Persona 4: admin (reference baseline) ---
            ctx_adm = browser.new_context(ignore_https_errors=True)
            page_adm = ctx_adm.new_page()
            page_adm.goto(f"{base}/", wait_until="networkidle", timeout=30000)
            login_adm = _login_in_browser(
                page_adm, base, origin, str(creds["admin_email"]), str(creds["admin_password"])
            )
            if login_adm["status"] != 200:
                raise RuntimeError(f"admin browser login failed: {login_adm['status']}")
            adm_summary = page_adm.evaluate(
                """
                async ({base, origin}) => {
                    const out = {};
                    const paths = [
                        '/api/admin/users?limit=5',
                        '/api/admin/jobs?limit=5',
                        '/api/admin/audit?limit=5'
                    ];
                    for (const p of paths) {
                        const r = await fetch(
                            `${base}${p}`,
                            {credentials: 'include', headers: {'Origin': origin}}
                        );
                        const data = await r.json().catch(() => []);
                        const first = (
                            Array.isArray(data) && data.length > 0
                                ? Object.keys(data[0]).sort()
                                : []
                        );
                        const text = JSON.stringify(data);
                        out[p] = {
                            status: r.status,
                            row_count: Array.isArray(data) ? data.length : 0,
                            sample_keys: first,
                            exposes_password_hash: (
                                text.includes('password_hash') || text.includes('$argon2')
                            ),
                            exposes_token_hash: (
                                text.includes('token_hash') || text.includes('csrf_token')
                            )
                        };
                    }
                    return out;
                }
                """,
                {"base": base, "origin": origin},
            )
            matrix["admin"] = {
                "login_status": login_adm["status"],
                "role": login_adm["role"],
                "storage": _storage_snapshot(ctx_adm, page_adm),
                "admin_endpoints": adm_summary,
            }
            ctx_adm.close()
        finally:
            browser.close()

    print(json.dumps(matrix, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
