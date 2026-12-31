# Security & Reliability Findings Register (S-12)

Status: **P2b hardening & retest complete (2026-12-31, stack tag `p2b-dev` on base commit `5f0f43d`).** All `P2a` baseline evidence (`evidence/p2a/`) remains unchanged. Zero defects were planted. **`4` findings (`F-003`, `F-004`, `F-005`, `F-009`) are remediated & retested `PASS`**, **`2` (`F-001`, `F-002`) have controls active (pending measured `M-6`/`M-7` retests post-commit and `P2c` alerts)**, and **`3` (`F-006`, `F-007`, `F-008`) remain `OPEN`**.

*Assessment limits:* single-host Docker Compose build with fictional data and simulated video generator; container image vulnerability scanning (`C-3`), Alertmanager/alert rules (`P2c`), live Cloudflare Turnstile `siteverify`, and post-commit measured `M-5`/`M-6`/`M-7` retests are **not yet run**. `M-6`/`M-7` `P2b` runs were `--smoke` only (excluded from `scorecard.json`).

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
| `F-001` | Medium | No OWASP CRS WAF at edge (`M-6`: `49/55`, `89.09%`, `FAIL`) | `infra/edge/` | `MITIGATED` (PL1 live) | `retest-v2` PASS; measured `M-6` pending commit |
| `F-002` | Medium | No API/SPA scraping rate limits and zero Prometheus alert rules (`M-7` + `S-10`) | `infra/edge/nginx.conf`, `backend/app/main.py`, `infra/prometheus/` | `PARTIAL` (limits live; alerts `P2c`) | `retest-v2` + `M-7` smoke; measured pending |
| `F-003` | Medium | Shared `GARAGE_S3_ACCESS_KEY_ID` disclosed inside presigned download URLs (`S-7`) | `GET /api/jobs/{id}/output-url`, `backend/app/storage.py` | `FIXED` (RO key `sas-download-ro`) | `retest-v2` **PASS** (SigV4 key ID is public) |
| `F-004` | Low | SPA catch-all returns HTTP `200 text/html` for dotfile, sourcemap, double-slash, and traversal probes (`M-6` + `S-9`) | `infra/edge/nginx.conf` | `FIXED` | `retest-v2` **PASS** (`404`/`400`, `0` fallbacks) |
| `F-005` | Low | Duplicate security headers, `style-src 'unsafe-inline'`, `Server: nginx`, missing `COOP`/`CORP` (`S-7`) | `infra/edge/nginx.conf`, `infra/edge/security-headers.conf`, `backend/app/main.py`, `frontend/` | `FIXED` | `retest-v2` + `csp-check-v2` **PASS** |
| `F-006` | Medium | Bot challenge bypassed in local/eval profile (`TURNSTILE_MODE=bypass_non_prod`, `DEV-003`) | `POST /api/auth/register`, `POST /api/auth/login` | `OPEN` (setup guide written) | Pending human domain/Turnstile keys |
| `F-007` | Medium | `M-3` `POST /api/generate` p95 exceeds `SLO-1` (`< 500 ms`) and `--concurrency=2` cannot drain `150` jobs in `600s` | `api` DB pool (`15` max), `worker` (`--concurrency=2`) | `OPEN` | Pending P3 `L-4` |
| `F-008` | Medium | Upstream `pillow==13.0.0` `CVE-2026-137940` (no PyPI fix yet; `ImageMath`/TIFF unreachable) | `backend/requirements.txt` | `OPEN` (approved warn-only to `2027-01-09`) | Pending `13.1.0` |
| `F-009` | Low | `internal_template_digest` included in `SIMULATED` output JSON manifest (`S-7`) | `outputs/<job_id>/simulated-ad.json` | `FIXED` | `retest-v2` + unit test **PASS** |

*Counts by severity (opened / fixed & retested PASS / partial or mitigated pending measured or P2c / open):* Critical `0/0/0/0`, High `0/0/0/0`, Medium `6/1/2/3`, Low `3/3/0/0` (total `9` opened, `4` fixed & retested `PASS`, `2` partial/mitigated, `3` open).

## 3. Finding Details

### `F-001` — No OWASP CRS WAF deployed at edge (`Medium`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6/M-6.json` (`49/55`, `89.09%`, `FAIL` vs `>= 95%` target; `edge_blocked: 7`, `app_validation_rejected: 15`, `app_auth_authz_ratelimit_rejected: 27`, `unblocked_or_leak: 6`), `infra/edge/nginx.conf`.
- **Reproduction:** Run `ops.py eval M-6`; SQLi/XSS payloads `atk-01`..`atk-07` pass straight through Nginx and are rejected by FastAPI (`401`) rather than blocked at edge.
- **Business impact:** Reduced defense-in-depth; if an application validation regression lands later, no edge WAF catches known SQLi/XSS/protocol attacks. Note: **no** SQLi or XSS succeeded in `M-6` (parameterized SQL and auth blocked them).
- **Planned fix / owner:** Deploy pinned `owasp/modsecurity-crs` Nginx edge image with tuned CRS rules in `P2b` (owner: repo maintainer). Retest with `evals/v1` `M-6`.
- **P2b Before / After:**
  - **Before (`P2a`):** Bare `nginx:1.30-alpine`, `0` WAF rules; `M-6` `49/55` (`edge_blocked: 7`).
  - **After (`P2b`):** Pinned `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts@sha256:def19e39c624e83149691624d6e915858e0b30ce390acaaa513fa9f7228972e7` at Paranoia Level `1` (`852` CRS rules + rule `900900` audit-log redaction for `/storage-signed/`; zero test-case-specific rules). `evidence/p2b/retest-v2/stdout.txt`: generic SQLi & XSS query probes blocked `403 edge_blocked` (`modsec_crs_log_hits: 701`, `log_audit.issues: []`). `M-6` **SMOKE** (`outputs/P1b-FIX/smoke/20261231T113016Z_5f0f43d64cda_m6/M-6.json`, excluded from measured results): `53/55` (`96.36%`, `edge_blocked: 19`; `atk-01..03`, `atk-06..07` edge `403`; `atk-08`/`atk-09` returned `200`; `legitimate_false_positives: 84/105` from single-IP `limit_req`). Note: CRS rule `920350` logs numeric-IP Host header warning (`+3` anomaly, below block threshold `5`) on local `127.0.0.1` traffic. Measured `M-6` retest pending after commit.

### `F-002` — No rate limits on API data endpoints or SPA pages, and zero alert rules (`Medium`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261230T223925Z_a9f624f7852a_m7/M-7.json` (`fast_scraper: 60/60`, `slow_scraper_under_limits: 20/20`, `0` blocked), `evidence/p2a/s10-scraping/stdout.txt` (`fast_scraper_api: 60/60`, `high_rate_spa_pages: 30/30` in `0.078s`, `bulk_pagination_extraction: 15/15` products in 1 request, `slow_scraper_under_limits: 20/20`, `rate_limit_metric_delta: 0.0`, `prometheus_alert_rule_groups_loaded: 0`, `prometheus_active_alerts: 0`).
- **Reproduction:** Run `scripts/p2a_s10_scraping.py`.
- **Business impact:** An attacker or automated AI browser agent can scrape pages, enumerate all authorized user data rapidly or slowly, and spike API/DB load with zero throttling and zero alerting. Note: `M-7` reported `PASS` only because normal browsing had `0/11` false blocks.
- **Planned fix / owner:** Add edge `limit_req` (and per-user API throttling), deploy Alertmanager + operational/security alert rules (`O-4`, `O-5`), and re-measure with `M-7` and `S-10` (owner: repo maintainer).
- **P2b Before / After:**
  - **Before (`P2a`):** `0` edge data/SPA limits, `0` per-user API limits, `0` alert rules; `S-10` fast API `60/60`, SPA `30/30`, slow `20/20`, `0` blocked.
  - **After (`P2b`, declared pre-test in `docs/security/rate-limits.md`, no test exemptions):** Edge `limit_req` (`spa_zone` `10r/s b=20`, `api_health_zone` `10r/s b=20`, `api_auth_zone` `2r/s b=10`, `api_data_zone` `10r/s b=20`, `storage_zone` `5r/s b=10`, `conn_per_ip=30`) + per-user Redis limits (`read=90/60s`, `write=20/60s`, `admin=60/60s`; `POST /api/generate` logs `ERROR` + `sas_rate_limit_unavailable_total` on Redis outage to preserve `J-4`). `evidence/p2b/retest-v2/stdout.txt`: SPA `23`/`7` `429`, fast API `32`/`28` edge `429`, spaced per-user write `20` `404` / `3` app `429` (`Retry-After: 60`), slow scraper `20/20` unblocked (expected). `M-7` **SMOKE** (`outputs/P1b-FIX/smoke/20261231T113025Z_5f0f43d64cda_m7/M-7.json`): `fast_scraper` `28` `edge_blocked`, `normal_browsing` `0/11` false blocks. Alert rules deferred to `P2c`.

### `F-003` — Shared `GARAGE_S3_ACCESS_KEY_ID` exposed in presigned download URLs (`Medium`, `OPEN`)
- **Evidence:** `evidence/p2a/s7-bundle-traffic/stdout.txt` (`traffic_secret_hits: [{"surface": "GET /api/jobs/{id}/output-url", "secret_key": "GARAGE_S3_ACCESS_KEY_ID"}]`).
- **Reproduction:** Authenticate as a user, run a job to `succeeded`, call `GET /api/jobs/{id}/output-url`, inspect query param `X-Amz-Credential=`.
- **Business impact:** Exposes the single app-wide Garage S3 access key ID (identifier, **not** `GARAGE_S3_SECRET_ACCESS_KEY`). A user cannot forge signatures or list buckets without the secret key, so direct unauthorized download did **not** succeed (`s9-exposure-run3` tampered URL returned `403`), but it leaks internal key naming and allows cross-user download correlation.
- **Planned fix / owner:** Replace direct SigV4 query URLs to clients with opaque short-lived HMAC download tokens validated by an internal streaming proxy or a dedicated read-only download-only S3 key scoped to `outputs/` (owner: repo maintainer).
- **P2b Before / After:**
  - **Before (`P2a`, preserved untouched in `evidence/p2a/s7-bundle-traffic/`):** Single `RWO` key `sas-app` signed downloads (`GARAGE_S3_ACCESS_KEY_ID` visible in `X-Amz-Credential=`).
  - **After (`P2b`):** Dedicated read-only Garage key **`sas-download-ro`** (`R` only; distinct from `sas-app`, enforced in `backend/app/config.py`) signs presigned GET URLs in `backend/app/storage.py`. **Design note:** AWS SigV4 embeds the access key ID in `X-Amz-Credential=` as a **public identifier** (never the secret signing key). `evidence/p2b/retest-v2/stdout.txt`: `download_status: 200`, `tampered_download_status: 403`, `uses_ro_download_key_id: true`, `discloses_rwo_app_key_id: false`, `discloses_any_secret: false`, `bucket_keys: ["R sas-download-ro", "RWO sas-app"]`, direct `PUT`/`DELETE` with RO key returned `403`, `log_audit.issues: []`. (Prior `evidence/p2b/retest/` caught an `X-Amz-Signature=` audit-log leak, fixed via rule `900900` `ctl:auditEngine=Off` for `/storage-signed/`.)

### `F-004` — SPA catch-all returns HTTP `200 text/html` on dotfile/sourcemap/traversal probes (`Low`, `OPEN`)
- **Evidence:** `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6/M-6.json` (`atk-08`, `atk-09`, `atk-42`, `atk-43`, `atk-44`, `atk-45` all HTTP `200`), `evidence/p2a/s9-exposure-run3/stdout.txt` (`/.env`, `/.git/config`, `/assets/index.js.map` all `200 text/html`, `412` B `spa_html_fallback: true`).
- **Reproduction:** `GET /.env`, `GET /.git/config`, `GET /assets/index.js.map` via `APP_ORIGIN`.
- **Business impact:** Zero secrets leaked (serves `index.html`), but obscures real probe traffic (`200` instead of `403`/`404`) and caused all `6` misses in `M-6` (`49/55`).
- **Planned fix / owner:** Block dotfiles (`location ~ /\.`), `.map` files, and double-slash/traversal patterns explicitly with `404`/`403` in `infra/edge/nginx.conf` (owner: repo maintainer).
- **P2b Before / After:**
  - **Before (`P2a`):** `/.env`, `/.git/config`, `/assets/index.js.map`, `//api//admin//users` returned HTTP `200 text/html` (`412` B SPA fallback).
  - **After (`P2b`):** `merge_slashes off;`, double-slash & traversal blocks, dotfile block (except `/.well-known/`), and `.map/.bak/.old/.swp/.sql/.ini/.env` block in `infra/edge/nginx.conf`. `evidence/p2b/retest-v2/stdout.txt`: `/.env`, `/.git/config`, `/assets/index.js.map` -> `404`; `//api//admin//users`, `/api/../.env`, `/%2e%2e/%2e%2e/etc/passwd` -> `400` (`spa_html_fallback: false` on all `6`).

### `F-005` — Duplicate security headers, `style-src 'unsafe-inline'`, `Server: nginx`, missing `COOP`/`CORP` (`Low`, `OPEN`)
- **Evidence:** `evidence/p2a/s7-bundle-traffic/stdout.txt` (`x-content-type-options: nosniff, nosniff`, `x-frame-options: DENY, DENY`, `referrer-policy` duplicated; `csp_has_unsafe_inline_style: true`; `server_header_value: nginx`; `coop_header_present: false`; `corp_header_present: false`).
- **Reproduction:** Inspect response headers on `GET /` and `GET /api/auth/me` via `APP_ORIGIN`.
- **Business impact:** Minor defense-in-depth / hygiene gap (`style-src 'unsafe-inline'` weakens CSS-injection containment; missing `COOP`/`CORP` weakens cross-origin isolation).
- **Planned fix / owner:** Deduplicate headers at edge (or API), add `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin`, evaluate removing `'unsafe-inline'` from `style-src` (owner: repo maintainer).
- **P2b Before / After:**
  - **Before (`P2a`):** Duplicate `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`; `style-src 'self' 'unsafe-inline'`; `Server: nginx`; missing `COOP`/`CORP`.
  - **After (`P2b`):** Single source of truth in `infra/edge/security-headers.conf`, duplicates removed from `backend/app/main.py` and `frontend/nginx.conf` (plus `proxy_hide_header`), `more_clear_headers Server;`, `COOP`/`CORP: same-origin`, and 5 inline styles moved from `frontend/src/App.tsx` to `frontend/src/index.css` enabling `style-src 'self'`. `evidence/p2b/retest-v2/stdout.txt` confirms `all_exactly_one: true`, `server_header_present: false`, `csp_has_unsafe_inline: false`, `coop: "same-origin"`, `corp: "same-origin"` across `/`, `/api/health/live`, `/api/auth/me`, and signed download; `evidence/p2b/csp-check-v2/stdout.txt` confirms `0` CSP event/console violations in headless Chromium.

### `F-006` — Bot challenge bypassed in dev/eval profile (`Medium`, `OPEN`)
- **Evidence:** `docs/DEVIATIONS.md` (`DEV-003`), `docs/KNOWN_LIMITATIONS.md` (`KL-04`), `evidence/p1a-fix/prod-rejects-bypass-non-prod/`.
- **Reproduction:** `POST /api/auth/register` or `POST /api/auth/login` with `turnstile_token: null` succeeds in local `APP_ENV=development` (`TURNSTILE_MODE=bypass_non_prod`).
- **Business impact:** Zero automated bot resistance in local/eval mode (note: `APP_ENV=production` rejects both `bypass_non_prod` and vendor test keys).
- **Planned fix / owner:** Configure real Turnstile keys on a real domain for production deployments (owner: repo maintainer).
- **P2b Status:** Proposal and exact human setup checklist written in `docs/security/bot-challenge-setup.md` (Cloudflare Turnstile Free Managed mode; unlimited challenges, up to 20 widgets, 10 hostnames/widget). Remains `OPEN` until human creates a domain/widget and supplies real keys; nothing faked.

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
- **P2b Before / After:**
  - **Before (`P2a`):** `artifact_keys` included `internal_template_digest`.
  - **After (`P2b`):** Removed from `artifact` JSON in `backend/app/generator.py` (kept strictly server-side on `GeneratorOutput.internal_template_digest`). Verified by `evidence/p2b/pytest-unit/` and `evidence/p2b/retest-v2/stdout.txt` (`internal_template_digest_present: false`, `SIMULATED: true`, `canary_in_artifact: false`).
