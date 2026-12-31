# Security & Reliability Findings Register (S-12)

Status: **Unhardened baseline assessment (`P2a`, 2026-12-31, commit `9f25971`)**. Zero defects were planted; every finding below comes from saved test/eval output on the live build. Zero fixes have been applied in `P2a` (all findings remain `OPEN` pending `P2b`/`P3` remediation and retest).

*Assessment limits:* single-host Docker Compose build with fictional data and simulated video generator; container image vulnerability scanning (`C-3`), OWASP CRS WAF, Alertmanager alerts, and live Cloudflare Turnstile `siteverify` are **not yet run/deployed** (planned `P2b`/`P3`). Zero `Critical` or `High` findings were observed within the tested surface, which does **not** guarantee absence of undiscovered vulnerabilities.

## 1. Severity Rubric

| Severity | Criteria | Response Expectation |
|---|---|---|
| **Critical** | Unauthenticated remote code execution, cross-tenant data/file read/write, auth/RBAC bypass, leaked secret key/password/signing secret, or broken credit double-charge/negative-balance invariant | Blocks release immediately; fix before next phase |
| **High** | Authenticated privilege escalation, missing CSRF on state-changing endpoint, exploitable SQLi/XSS/SSRF, upload execution, or unredacted session cookies/signed URLs in logs | Blocks release unless time-boxed human exception |
| **Medium** | Missing defense-in-depth layer (e.g., WAF, API/scraping rate limits, alerting), non-secret credential-ID disclosure, dev-mode auth bypass, capacity/SLO breach under declared profile, or unpatched upstream DoS advisory with no reachable code path | Fix in planned hardening phase (`P2b`/`P3`) or document accepted risk with expiry |
| **Low** | Security-header hygiene, confusing `200` SPA fallback on non-existent probe paths, non-secret metadata/digest exposure, or minor hardening gap without direct exploit path | Fix opportunistically or record as accepted |

## 2. Findings Register (`M-10` Summary Source)

| ID | Severity | Title | Asset | Status | Retest |
|---|---|---|---|---|---|
| `F-001` | Medium | No OWASP CRS WAF at edge (`M-6`: `49/55`, `89.09%`, `FAIL`) | `infra/edge/nginx.conf` | `OPEN` | Pending P2b |
| `F-002` | Medium | No API/SPA scraping rate limits and zero Prometheus alert rules (`M-7` + `S-10`) | `infra/edge/nginx.conf`, `backend/app/main.py`, `infra/prometheus/` | `OPEN` | Pending P2b |
| `F-003` | Medium | Shared `GARAGE_S3_ACCESS_KEY_ID` disclosed inside presigned download URLs (`S-7`) | `GET /api/jobs/{id}/output-url`, `backend/app/storage.py` | `OPEN` | Pending P2b/P3 |
| `F-004` | Low | SPA catch-all returns HTTP `200 text/html` for dotfile, sourcemap, double-slash, and traversal probes (`M-6` + `S-9`) | `infra/edge/nginx.conf` / `frontend/nginx.conf` | `OPEN` | Pending P2b |
| `F-005` | Low | Duplicate security headers, `style-src 'unsafe-inline'`, `Server: nginx`, missing `COOP`/`CORP` (`S-7`) | `infra/edge/nginx.conf`, `backend/app/main.py` | `OPEN` | Pending P2b |
| `F-006` | Medium | Bot challenge bypassed in local/eval profile (`TURNSTILE_MODE=bypass_non_prod`, `DEV-003`) | `POST /api/auth/register`, `POST /api/auth/login` | `OPEN` (dev-only; rejected in prod) | Pending real domain/key |
| `F-007` | Medium | `M-3` `POST /api/generate` p95 exceeds `SLO-1` (`< 500 ms`) and `--concurrency=2` cannot drain `150` jobs in `600s` | `api` DB pool (`15` max), `worker` (`--concurrency=2`) | `OPEN` | Pending P3 `L-4` |
| `F-008` | Medium | Upstream `pillow==13.0.0` `CVE-2026-137940` (no PyPI fix yet; `ImageMath`/TIFF unreachable) | `backend/requirements.txt` | `OPEN` (approved warn-only to `2027-01-09`) | Pending `13.1.0` |
| `F-009` | Low | `internal_template_digest` included in `SIMULATED` output JSON manifest (`S-7`) | `outputs/<job_id>/simulated-ad.json` | `OPEN` | Pending P2b/P3 |

*Counts by severity (opened / fixed / retested):* Critical `0/0/0`, High `0/0/0`, Medium `6/0/0`, Low `3/0/0` (total `9` opened, `0` fixed, `0` retested).

## 3. Finding Details

### `F-001` — No OWASP CRS WAF deployed at edge (`Medium`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6/M-6.json` (`49/55`, `89.09%`, `FAIL` vs `>= 95%` target; `edge_blocked: 7`, `app_validation_rejected: 15`, `app_auth_authz_ratelimit_rejected: 27`, `unblocked_or_leak: 6`), `infra/edge/nginx.conf`.
- **Reproduction:** Run `ops.py eval M-6`; SQLi/XSS payloads `atk-01`..`atk-07` pass straight through Nginx and are rejected by FastAPI (`401`) rather than blocked at edge.
- **Business impact:** Reduced defense-in-depth; if an application validation regression lands later, no edge WAF catches known SQLi/XSS/protocol attacks. Note: **no** SQLi or XSS succeeded in `M-6` (parameterized SQL and auth blocked them).
- **Planned fix / owner:** Deploy pinned `owasp/modsecurity-crs` Nginx edge image with tuned CRS rules in `P2b` (owner: repo maintainer). Retest with `evals/v1` `M-6`.

### `F-002` — No rate limits on API data endpoints or SPA pages, and zero alert rules (`Medium`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261230T223925Z_a9f624f7852a_m7/M-7.json` (`fast_scraper: 60/60`, `slow_scraper_under_limits: 20/20`, `0` blocked), `evidence/p2a/s10-scraping/stdout.txt` (`fast_scraper_api: 60/60`, `high_rate_spa_pages: 30/30` in `0.078s`, `bulk_pagination_extraction: 15/15` products in 1 request, `slow_scraper_under_limits: 20/20`, `rate_limit_metric_delta: 0.0`, `prometheus_alert_rule_groups_loaded: 0`, `prometheus_active_alerts: 0`).
- **Reproduction:** Run `scripts/p2a_s10_scraping.py`.
- **Business impact:** An attacker or automated AI browser agent can scrape pages, enumerate all authorized user data rapidly or slowly, and spike API/DB load with zero throttling and zero alerting. Note: `M-7` reported `PASS` only because normal browsing had `0/11` false blocks.
- **Planned fix / owner:** Add edge `limit_req` (and per-user API throttling), deploy Alertmanager + operational/security alert rules (`O-4`, `O-5`), and re-measure with `M-7` and `S-10` (owner: repo maintainer).

### `F-003` — Shared `GARAGE_S3_ACCESS_KEY_ID` exposed in presigned download URLs (`Medium`, `OPEN`)
- **Evidence:** `evidence/p2a/s7-bundle-traffic/stdout.txt` (`traffic_secret_hits: [{"surface": "GET /api/jobs/{id}/output-url", "secret_key": "GARAGE_S3_ACCESS_KEY_ID"}]`).
- **Reproduction:** Authenticate as a user, run a job to `succeeded`, call `GET /api/jobs/{id}/output-url`, inspect query param `X-Amz-Credential=`.
- **Business impact:** Exposes the single app-wide Garage S3 access key ID (identifier, **not** `GARAGE_S3_SECRET_ACCESS_KEY`). A user cannot forge signatures or list buckets without the secret key, so direct unauthorized download did **not** succeed (`s9-exposure-run3` tampered URL returned `403`), but it leaks internal key naming and allows cross-user download correlation.
- **Planned fix / owner:** Replace direct SigV4 query URLs to clients with opaque short-lived HMAC download tokens validated by an internal streaming proxy or a dedicated read-only download-only S3 key scoped to `outputs/` (owner: repo maintainer).

### `F-004` — SPA catch-all returns HTTP `200 text/html` on dotfile/sourcemap/traversal probes (`Low`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6/M-6.json` (`atk-08`, `atk-09`, `atk-42`, `atk-43`, `atk-44`, `atk-45` all HTTP `200`), `evidence/p2a/s9-exposure-run3/stdout.txt` (`/.env`, `/.git/config`, `/assets/index.js.map` all `200 text/html`, `412` B `spa_html_fallback: true`).
- **Reproduction:** `GET /.env`, `GET /.git/config`, `GET /assets/index.js.map` via `APP_ORIGIN`.
- **Business impact:** Zero secrets leaked (serves `index.html`), but obscures real probe traffic (`200` instead of `403`/`404`) and caused all `6` misses in `M-6` (`49/55`).
- **Planned fix / owner:** Block dotfiles (`location ~ /\.`), `.map` files, and double-slash/traversal patterns explicitly with `404`/`403` in `infra/edge/nginx.conf` (owner: repo maintainer).

### `F-005` — Duplicate security headers, `style-src 'unsafe-inline'`, `Server: nginx`, missing `COOP`/`CORP` (`Low`, `OPEN`)
- **Evidence:** `evidence/p2a/s7-bundle-traffic/stdout.txt` (`x-content-type-options: nosniff, nosniff`, `x-frame-options: DENY, DENY`, `referrer-policy` duplicated; `csp_has_unsafe_inline_style: true`; `server_header_value: nginx`; `coop_header_present: false`; `corp_header_present: false`).
- **Reproduction:** Inspect response headers on `GET /` and `GET /api/auth/me` via `APP_ORIGIN`.
- **Business impact:** Minor defense-in-depth / hygiene gap (`style-src 'unsafe-inline'` weakens CSS-injection containment; missing `COOP`/`CORP` weakens cross-origin isolation).
- **Planned fix / owner:** Deduplicate headers at edge (or API), add `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin`, evaluate removing `'unsafe-inline'` from `style-src` (owner: repo maintainer).

### `F-006` — Bot challenge bypassed in dev/eval profile (`Medium`, `OPEN`)
- **Evidence:** `docs/DEVIATIONS.md` (`DEV-003`), `docs/KNOWN_LIMITATIONS.md` (`KL-04`), `evidence/p1a-fix/prod-rejects-bypass-non-prod/`.
- **Reproduction:** `POST /api/auth/register` or `POST /api/auth/login` with `turnstile_token: null` succeeds in local `APP_ENV=development` (`TURNSTILE_MODE=bypass_non_prod`).
- **Business impact:** Zero automated bot resistance in local/eval mode (note: `APP_ENV=production` rejects both `bypass_non_prod` and vendor test keys).
- **Planned fix / owner:** Configure real Turnstile keys on a real domain for production deployments (owner: repo maintainer).

### `F-007` — `M-3` latency exceeds `SLO-1` (`< 500 ms`) and `--concurrency=2` cannot drain `150` jobs in `600s` (`Medium`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261231T003023Z_2d325cac85d2_m3_direct_api/result.json` (p95 median `1863.09 ms`, range `1490.46–1902.32 ms`, `INCOMPLETE`, `non_terminal_total: 397`), `evidence/eval_runs/20261231T031436Z_2d325cac85d2_m3_via_edge/result.json` (p95 median `1359.77 ms`, range `1351.01–1577.19 ms`, `INCOMPLETE`, `non_terminal_total: 403`), `evidence/p2a/m3-final-sql/stdout.txt` (`300` users, `900/900` jobs eventually `succeeded`, `0` lost, `0` drift).
- **Reproduction:** Run `ops.py eval M-3` at `50 VUs × 3 jobs`.
- **Business impact:** Slow enqueue UX under `50`-VU burst and queue backlog exceeding `10`-minute drain SLA (`~75 min` actual drain per `150`-job burst at concurrency `2`). Note: **zero** data loss or credit drift occurred.
- **Planned fix / owner:** Profile DB pool (`DB_POOL_SIZE=10`, `DB_MAX_OVERFLOW=5`) / API worker count and worker concurrency in `P3` `L-4` tuning (owner: repo maintainer).

### `F-008` — Upstream `pillow==13.0.0` `CVE-2026-137940` (`Medium`, `OPEN`)
- **Evidence:** `evidence/p1a-fix/pip-audit-runtime/`, `docs/KNOWN_LIMITATIONS.md`.
- **Reproduction:** Run `pip-audit` against `backend/requirements.txt`.
- **Business impact:** Integer overflow DoS in `ImageMath` `DIV_I`/`MOD_I` (e.g., crafted TIFF mode `"I"`). App does not call `ImageMath` and `backend/app/images.py` rejects TIFF (PNG/JPEG/WebP only). Human-approved warn-only exception until `2027-01-09` (`pillow 13.1.0` expected `2027-01-02`).
- **Planned fix / owner:** Re-audit and bump `pillow` when `13.1.0` is available and aged (owner: repo maintainer).

### `F-009` — `internal_template_digest` present in output JSON manifest (`Low`, `OPEN`)
- **Evidence:** `evidence/p2a/s7-bundle-traffic/stdout.txt` (`artifact_keys` includes `internal_template_digest`; `canary_in_artifact: false`).
- **Reproduction:** Download output manifest from `GET /api/jobs/{id}/output-url`.
- **Business impact:** Digest only (no raw prompt template or canary leaked). If template text were guessable, a static digest would let an attacker verify a guess offline.
- **Planned fix / owner:** Remove `internal_template_digest` from customer-facing output metadata or log it server-side only (owner: repo maintainer).
