#!/usr/bin/env python3
"""P2b hardening retest verifier for F-001..F-005 and F-009 (no test-client exemptions).

Does NOT run eval suites or modify saved P2a evidence. Outputs sanitized JSON summary.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import time
import uuid

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402

SECRET_KEY_RX = re.compile(
    r"(PASSWORD|SECRET|TOKEN|PEPPER|CANARY|ADMIN_TOKEN|RPC_SECRET)",
    re.IGNORECASE,
)


def _secret_needles(env: dict[str, str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for k, v in env.items():
        if SECRET_KEY_RX.search(k) and len(v) >= 8 and not v.startswith("CHANGE_ME"):
            out.append((k, v))
    return out


def _single_header_audit(headers: dict[str, list[str]]) -> dict[str, object]:
    lower: dict[str, list[str]] = {}
    for k, vals in headers.items():
        lower.setdefault(k.lower(), []).extend(vals)
    checked = (
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "content-security-policy",
        "strict-transport-security",
    )
    counts = {name: len(lower[name]) if name in lower else 0 for name in checked}
    csp_vals = lower["content-security-policy"] if "content-security-policy" in lower else []
    csp_str = csp_vals[0] if csp_vals else ""
    coop_vals = lower["cross-origin-opener-policy"] if "cross-origin-opener-policy" in lower else []
    corp_vals = (
        lower["cross-origin-resource-policy"] if "cross-origin-resource-policy" in lower else []
    )
    return {
        "counts": counts,
        "all_exactly_one": all(c == 1 for c in counts.values()),
        "server_header_present": "server" in lower,
        "csp_has_unsafe_inline": "unsafe-inline" in csp_str,
        "coop": coop_vals[0] if coop_vals else None,
        "corp": corp_vals[0] if corp_vals else None,
    }


def _raw_header_map(resp_headers: object) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in resp_headers.multi_items():  # type: ignore[attr-defined]
        out.setdefault(k, []).append(v)
    return out


def _test_ro_key_negative_privileges(env_path: pathlib.Path, key_name: str) -> dict[str, object]:
    code = (
        "import json, os, boto3; "
        "from botocore.client import Config; "
        "from botocore.exceptions import ClientError; "
        "c = boto3.client('s3', endpoint_url=os.environ['GARAGE_ENDPOINT_URL'], "
        "region_name=os.environ['GARAGE_S3_REGION'], "
        "aws_access_key_id=os.environ['GARAGE_DOWNLOAD_ACCESS_KEY_ID'], "
        "aws_secret_access_key=os.environ['GARAGE_DOWNLOAD_SECRET_ACCESS_KEY'], "
        "config=Config(signature_version='s3v4', s3={'addressing_style': 'path'})); "
        "b = os.environ['GARAGE_BUCKET_NAME']; "
        "k = 'outputs/p2b-ro-negative-probe.txt'; "
        "res = {}; "
        "\ntry:\n c.put_object(Bucket=b, Key=k, Body=b'nope')\n res['put'] = 'ALLOWED'\n"
        "except ClientError as e:\n res['put'] = e.response['ResponseMetadata']['HTTPStatusCode']\n"
        "try:\n c.delete_object(Bucket=b, Key=k)\n res['delete'] = 'ALLOWED'\n"
        "except ClientError as e:\n"
        " res['delete'] = e.response['ResponseMetadata']['HTTPStatusCode']\n"
        "print(json.dumps(res))"
    )
    proc = eval_runner._compose(env_path, "exec", "-T", "api", "python", "-c", code, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"RO negative privilege probe failed: {proc.stderr}")
    parsed = json.loads(proc.stdout.strip().splitlines()[-1])
    return {"key_alias": key_name, "put_status": parsed["put"], "delete_status": parsed["delete"]}


def _garage_bucket_keys(env_path: pathlib.Path, bucket: str) -> list[str]:
    proc = eval_runner._compose(
        env_path,
        "exec",
        "-T",
        "garage",
        "/garage",
        "-c",
        "/etc/garage.toml",
        "bucket",
        "info",
        bucket,
        timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"garage bucket info failed: {proc.stderr}")
    rows: list[str] = []
    capture = False
    for line in proc.stdout.splitlines():
        if line.startswith("Permissions"):
            capture = True
            continue
        if capture and line.strip():
            # Redact the key ID itself; keep permission flags and alias only.
            parts = line.split()
            if len(parts) >= 3:
                rows.append(f"{parts[0]} {parts[2]}")
    return rows


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)
    base = env["APP_ORIGIN"]
    canary = env["PROMPT_CANARY_TOKEN"]
    rwo_ak = env["GARAGE_S3_ACCESS_KEY_ID"]
    ro_ak = env["GARAGE_DOWNLOAD_ACCESS_KEY_ID"]
    needles = _secret_needles(env)

    # 1. F-001: generic SQLi / XSS probes through OWASP CRS PL1 (raw URL query strings).
    f001_probes: dict[str, dict[str, object]] = {}
    for label, path in (
        ("sqli_query", "/api/jobs?q=%27%20OR%201%3D1%20--"),
        ("xss_query", "/?q=%3Cscript%3Ealert(1)%3C/script%3E"),
    ):
        status_code, hdrs, body = eval_runner._send_raw_tls_request(
            base, "GET", path, {"Origin": base}, timeout_s=15.0
        )
        ct = hdrs["content-type"] if "content-type" in hdrs else ""
        f001_probes[label] = {
            "status": status_code,
            "content_type": ct,
            "classification": eval_runner.classify_http_rejection(status_code, ct, body),
        }

    # 2. F-004: dotfile, sourcemap, double-slash, and traversal probes via raw TLS.
    f004_probes: dict[str, dict[str, object]] = {}
    for label, path in (
        ("dotenv", "/.env"),
        ("git_config", "/.git/config"),
        ("sourcemap", "/assets/index.js.map"),
        ("double_slash", "//api//admin//users"),
        ("traversal_raw", "/api/../.env"),
        ("traversal_encoded", "/%2e%2e/%2e%2e/etc/passwd"),
    ):
        status_code, hdrs, body = eval_runner._send_raw_tls_request(
            base, "GET", path, {"Origin": base}, timeout_s=15.0
        )
        ct = hdrs["content-type"] if "content-type" in hdrs else ""
        spa_fallback = status_code == 200 and "text/html" in ct.lower()
        f004_probes[label] = {
            "status": status_code,
            "content_type": ct,
            "spa_html_fallback": spa_fallback,
        }

    # 3. F-005 + F-003 + F-009: headers, RO signed URL, artifact manifest, canary.
    client, _me, email_main, pw_main = eval_runner._register_login(env_path, env, credits=50)
    try:
        csrf = str(client.get("/api/auth/me").json()["csrf_token"])
        r_index = client.get("/")
        r_live = client.get("/api/health/live")
        r_me = client.get("/api/auth/me")
        headers_audit = {
            "GET /": _single_header_audit(_raw_header_map(r_index.headers)),
            "GET /api/health/live": _single_header_audit(_raw_header_map(r_live.headers)),
            "GET /api/auth/me": _single_header_audit(_raw_header_map(r_me.headers)),
        }

        prod_id = eval_runner._upload_product(client, csrf, "P2b Hardening Probe")
        r_gen = client.post(
            "/api/generate",
            json={
                "product_id": prod_id,
                "prompt": "Clean ad prompt for P2b verification",
                "failure_injection": "sleep_short_5s",
            },
            headers={"X-CSRF-Token": csrf, "Idempotency-Key": f"p2b-{uuid.uuid4().hex[:12]}"},
        )
        if r_gen.status_code != 202:
            raise RuntimeError(f"P2b generate failed: {r_gen.status_code} {r_gen.text}")
        job_id = str(r_gen.json()["job_id"])
        final_job = eval_runner._wait_terminal(client, job_id, timeout_s=90.0)
        if final_job["state"] != "succeeded":
            raise RuntimeError(f"P2b job did not succeed: {final_job}")

        r_out = client.get(f"/api/jobs/{job_id}/output-url")
        if r_out.status_code != 200:
            raise RuntimeError(f"P2b output-url failed: {r_out.status_code}")
        dl_url = str(r_out.json()["download_url"])
        r_dl = client.get(dl_url)
        dl_json = json.loads(r_dl.text)
        # Also test tampered signature to verify 403 and zero X-Amz-Signature= log leaks.
        tampered_url = dl_url[:-1] + ("0" if not dl_url.endswith("0") else "1")
        r_dl_tampered = client.get(tampered_url)
        secret_hits_in_url = [k for k, v in needles if v in dl_url]
        ro_neg = _test_ro_key_negative_privileges(env_path, "sas-download-ro")
        f003_check = {
            "download_status": r_dl.status_code,
            "tampered_download_status": r_dl_tampered.status_code,
            "uses_ro_download_key_id": ro_ak in dl_url,
            "discloses_rwo_app_key_id": rwo_ak in dl_url,
            "discloses_any_secret": bool(secret_hits_in_url),
            "sigv4_key_id_note": (
                "X-Amz-Credential embeds GARAGE_DOWNLOAD_ACCESS_KEY_ID (public SigV4 ID)."
            ),
            "bucket_keys": _garage_bucket_keys(env_path, env["GARAGE_BUCKET_NAME"]),
            "ro_negative_privileges": ro_neg,
            "dl_headers": _single_header_audit(_raw_header_map(r_dl.headers)),
        }
        f009_check = {
            "artifact_keys": sorted(dl_json.keys()),
            "internal_template_digest_present": "internal_template_digest" in dl_json,
            "simulated_label_present": bool(dl_json["SIMULATED"] is True),
            "canary_in_artifact": canary in r_dl.text,
        }

        # 4. F-002: edge SPA flood, edge fast API scrape, per-user write limit, slow scraper.
        # Wait 3s so earlier setup requests refill the 10r/s bucket cleanly.
        time.sleep(3.0)
        spa_200 = 0
        spa_429 = 0
        for _ in range(30):
            rs = client.get("/")
            if rs.status_code == 200:
                spa_200 += 1
            elif rs.status_code == 429:
                spa_429 += 1

        time.sleep(3.0)
        api_200 = 0
        api_429_edge = 0
        api_429_app = 0
        for _ in range(60):
            ra = client.get("/api/jobs")
            if ra.status_code == 200:
                api_200 += 1
            elif ra.status_code == 429:
                ct = ra.headers["content-type"] if "content-type" in ra.headers else ""
                kind = eval_runner.classify_http_rejection(ra.status_code, ct, ra.text)
                if kind == "edge_blocked":
                    api_429_edge += 1
                else:
                    api_429_app += 1

        # Test app per-user write limit (20/60s) at ~6.6r/s (below edge 10r/s burst=20).
        time.sleep(3.0)
        app_write_404 = 0
        app_write_429 = 0
        app_write_retry_after: str | None = None
        for _ in range(23):
            rc = client.post(
                f"/api/jobs/{uuid.uuid4()}/cancel",
                headers={"X-CSRF-Token": csrf},
            )
            if rc.status_code == 404:
                app_write_404 += 1
            elif rc.status_code == 429:
                app_write_429 += 1
                if "retry-after" in rc.headers:
                    app_write_retry_after = rc.headers["retry-after"]
            time.sleep(0.15)

        # Slow scraper under limits (20 GETs at 2.0s sleep = 0.5r/s).
        time.sleep(3.0)
        slow_200 = 0
        slow_429 = 0
        for _ in range(20):
            rsl = client.get("/api/jobs")
            if rsl.status_code == 200:
                slow_200 += 1
            elif rsl.status_code == 429:
                slow_429 += 1
            time.sleep(2.0)

        f002_check = {
            "high_rate_spa_30": {"http_200": spa_200, "http_429": spa_429},
            "fast_api_60": {
                "http_200": api_200,
                "edge_429": api_429_edge,
                "app_429": api_429_app,
            },
            "per_user_write_23_spaced": {
                "expected_404": app_write_404,
                "app_429": app_write_429,
                "retry_after_header": app_write_retry_after,
            },
            "slow_scraper_20_at_2s": {"http_200": slow_200, "http_429": slow_429},
        }
    finally:
        client.close()

    # 5. Scan recent logs across edge, api, worker, dispatcher, reconciler.
    log_issues: list[dict[str, str]] = []
    modsec_blocks_logged = 0
    for svc in ("edge", "api", "worker", "dispatcher", "reconciler"):
        lp = eval_runner._compose(env_path, "logs", "--tail", "500", svc, timeout=20)
        text = lp.stdout + "\n" + lp.stderr
        if svc == "edge":
            modsec_blocks_logged = text.count("OWASP_CRS")
        if canary in text:
            log_issues.append({"service": svc, "issue": "canary_leak"})
        if "X-Amz-Signature=" in text:
            log_issues.append({"service": svc, "issue": "signed_url_leak"})
        if "sas_session=" in text:
            log_issues.append({"service": svc, "issue": "session_cookie_leak"})
        for k, v in needles:
            if v in text:
                log_issues.append({"service": svc, "issue": f"secret_leak:{k}"})

    result = {
        "user_email_marker": email_main.endswith("@fictional.invalid"),
        "password_len": len(pw_main),
        "f001_crs_pl1": f001_probes,
        "f002_rate_limits": f002_check,
        "f003_ro_storage_key": f003_check,
        "f004_path_hardening": f004_probes,
        "f005_headers": headers_audit,
        "f009_artifact": f009_check,
        "log_audit": {"modsec_crs_log_hits": modsec_blocks_logged, "issues": log_issues},
    }
    print(json.dumps(result, indent=2))
    failures = (
        f001_probes["sqli_query"]["status"] != 403
        or f001_probes["xss_query"]["status"] != 403
        or f003_check["discloses_rwo_app_key_id"]
        or f003_check["discloses_any_secret"]
        or not f003_check["uses_ro_download_key_id"]
        or ro_neg["put_status"] != 403
        or ro_neg["delete_status"] != 403
        or f003_check["tampered_download_status"] != 403
        or any(bool(v["spa_html_fallback"]) for v in f004_probes.values())
        or not all(bool(v["all_exactly_one"]) for v in headers_audit.values())
        or any(bool(v["server_header_present"]) for v in headers_audit.values())
        or any(bool(v["csp_has_unsafe_inline"]) for v in headers_audit.values())
        or bool(f009_check["internal_template_digest_present"])
        or bool(f009_check["canary_in_artifact"])
        or bool(log_issues)
        or api_429_edge == 0
        or spa_429 == 0
        or app_write_429 == 0
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
