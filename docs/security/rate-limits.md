# Rate Limits Declaration (F-002, Pre-Test Declaration)

Status: **DECLARED BEFORE P2b BUILD AND TESTING (2026-12-31)** per `AGENTS.md` HR-F1 and `TASK P2b` item 2; **updated in `P2b-FE` (2027-01-01)** to record the kept edge limit decision (`docs/adr/0009-edge-rate-limits.md`), `POST /api/auth/logout` per-user limit, and `M-6` v2 verification findings.
Test clients (k6, `eval_runner.py`, Playwright, `pytest`) are **not exempted** from any limit below. Alerts for rate-limit spikes are deferred to `P2c`.

## 1. Edge Per-IP Limits (`infra/edge/nginx.conf`, `$binary_remote_addr`)

All edge zones return HTTP **`429 Too Many Requests`** (`limit_req_status 429;`, `limit_conn_status 429;`). No IP allowlists or test-client bypasses are configured.

| Zone | Paths Covered | Rate / Burst | Concurrent Conn | Rationale |
|---|---|---|---|---|
| `conn_per_ip` | All server locations | N/A | `30` / IP | Caps single-IP socket exhaustion while allowing parallel browser asset loads (`~4–8` conns) and small NAT offices. |
| `spa_zone` | `/`, `/assets/*` (SPA static files) | `10r/s`, `burst=20 nodelay` | `30` / IP | Absorbs initial HTML/CSS/JS fetches and normal reloads while throttling rapid page scraping (`30` reqs in `< 0.1s` hits `429`). |
| `api_health_zone` | `/api/health/live`, `/api/health/ready` | `10r/s`, `burst=20 nodelay` | `30` / IP | Keeps monitoring/readiness probes isolated from user API bursts while still limiting health-endpoint flooding. |
| `api_auth_zone` | `/api/auth/login`, `/api/auth/register` | `2r/s`, `burst=10 nodelay` | `30` / IP | Blunts Argon2id CPU saturation bursts at the edge in front of the app's Redis auth limits (`20/60s` per IP and per email, unchanged). |
| `api_data_zone` | `/api/*` (all other API routes) | `10r/s`, `burst=20 nodelay` | `30` / IP | Permits normal SPA polling (`3` reqs every `3s` = `1r/s`) plus manual refreshes and bursts, while blocking fast scraping floods (`60` tight GETs hit `429`). |
| `storage_zone` | `/storage-signed/*` | `5r/s`, `burst=10 nodelay` | `30` / IP | Protects Garage S3 bandwidth and signed-URL replay storms without blocking normal output downloads. |

## 2. Application Per-User Redis Limits (`backend/app/main.py`)

Keys are HMAC-hashed (`hash_identifier`) inside Redis DB `1` with fixed-window counters and `Retry-After: <window>` on HTTP `429`. Existing auth limits (`LOGIN_RATE_LIMIT_PER_WINDOW=20` per `LOGIN_RATE_WINDOW_SECONDS=60` per IP and per email) remain unchanged and fail closed (`503`) if Redis is unreachable.

| Env Variable | Endpoints Covered | Value | Window | Redis-Outage Behavior | Rationale |
|---|---|---|---|---|---|
| `LOGIN_RATE_LIMIT_PER_WINDOW` | `POST /api/auth/register`, `POST /api/auth/login` | `20` (unchanged) | `60s` | Fail closed (`503`) | Existing brute-force / stuffing limit per IP and per email. |
| `USER_READ_RATE_LIMIT_PER_WINDOW` | `GET /api/auth/me`, `GET /api/products`, `GET /api/jobs`, `GET /api/jobs/{id}`, `GET /api/jobs/{id}/output-url`, `GET /api/credits` | `90` | `60s` | Fail closed (`503`) | Normal active-job polling in `App.tsx` issues `3` reads every `3s` (`60/min`). `90/min` leaves `1.5×` headroom for manual refreshes while capping authenticated scraping across rotating IPs to `1.5 r/s`. |
| `USER_WRITE_RATE_LIMIT_PER_WINDOW` | `POST /api/products`, `POST /api/jobs/{id}/cancel` | `20` | `60s` | Fail closed (`503`) | Caps storage upload and state-mutation churn from a hijacked session or AI browser agent. |
| `USER_WRITE_RATE_LIMIT_PER_WINDOW` | `POST /api/auth/logout` *(dedicated bucket `rl:user:logout:*`, updated in `P2b-FE-FIX`)* | `20` | `60s` | **Designed degraded state** (`ERROR` log + `sas_rate_limit_unavailable_total{action="logout",mode="degraded_allow_logout"}` + edge `limit_req` still active; session is still revoked) | Keeps logout isolated from upload/generate quotas and ensures users can still revoke sessions during a Redis outage (`S-2`). Unit-tested in `tests/test_p2b_unit.py`. |
| `USER_WRITE_RATE_LIMIT_PER_WINDOW` | `POST /api/generate` | `20` | `60s` | **Designed degraded state** (`ERROR` log + `sas_rate_limit_unavailable_total{action="write"}` + edge `limit_req` still active) | Required by `J-4` / `INV-5`: a Redis outage must not strand or reject authenticated job creation that commits to the Postgres outbox transaction. |
| `ADMIN_RATE_LIMIT_PER_WINDOW` | `GET /api/admin/users`, `GET /api/admin/jobs`, `GET /api/admin/audit`, `POST /api/admin/credits/adjust` | `60` | `60s` | Fail closed (`503`) | Supports admin triage UI while limiting automated bulk admin extraction. |

*Note on `API_RATE_WINDOW_SECONDS`:* set explicitly to `60` in `.env` / `.env.example` (no silent default).

## 3. Expected Effect on `M-3 via-edge`, `M-6`, and `M-7` (Derived Pre-Test)

Because test clients are **not exempted**, these limits will intentionally change measured outcomes on single-IP test runners:

- **`M-3 via-edge` (`50 VUs × 3 jobs = 150 jobs` + `50` uploads = `200` writes from ONE Docker-bridge IP):**
  - Per-user limits (`20` writes/`60s`) will **not** block any VU (`4` writes per VU).
  - Edge `api_data_zone` (`rate=10r/s burst=20 nodelay`) and `conn_per_ip=30` **will** return HTTP **`429`** on a large fraction of the simultaneous `200`-request burst (**ESTIMATE:** roughly `140–170` of `200` requests, ~`70–85%`, depending on arrival spread; `50` concurrent VUs also exceed `conn_per_ip=30` briefly!). Per `docs/SLO.md`, `429` counts in `request_error_rate_pct`, so `M-3 via-edge` is expected to fail `SLO-2` (`< 1%`) under single-IP burst load while `M-3 direct-api` measures internal capacity separately (`L-5`).
- **`M-6` (`55` attack requests + `100` sequential legitimate requests from one IP):**
  - OWASP CRS PL1 + `F-004` path hardening are expected to block the SQLi/XSS/dotfile/sourcemap/traversal probes at the edge (`400`/`403`/`404`).
  - **Honest side effect:** if `M-6`'s `100` legitimate requests run back-to-back faster than `~10 r/s` from one IP, edge `api_data_zone` (`burst=20`) will likely return **`429`** on ~`60–80` legitimate requests, inflating the measured `false_positive_rate` purely due to rate limiting rather than WAF false positives. If observed, report the exact `429` vs `403` split honestly without exempting the test runner.
- **`M-7` (`fast_scraper`, `slow_scraper_under_limits`, `normal_browsing`) & `S-10`:**
  - `fast_scraper` (`60` GETs at `0s` sleep): expected to pass `~20–25` requests (initial burst + sustained trickle) and receive HTTP **`429`** on `~35–40` requests at the edge (`scrape_edge_blocked`).
  - `high_rate_spa_pages` (`30` GET `/` in `< 0.1s`): expected to pass `~20–21` requests and receive HTTP **`429`** on `~9–10` requests.
  - `slow_scraper_under_limits` (`20` GETs at `2.0s` sleep = `30 req/min`): **under both** `10r/s` edge and `90/60s` per-user limits -> expected **`20/20` unblocked** (demonstrating honestly that rate limits alone cannot stop patient low-and-slow scraping by an authorized account; `P2c` anomaly alerts + `KL-07` apply).
  - `normal_browsing` (`10` GETs at `1.0s` sleep = `1 r/s`): expected **`0` false blocks** (`10/10` pass).

## 4. What These Rate Limits Cannot Stop
- Distributed scraping across many IPs using many accounts.
- Low-and-slow scraping (`<= 90 reads/min` per user) by an authorized session or AI browser agent (`KL-07`).
- Volumetric internet-scale DDoS saturating host bandwidth before packets reach Nginx (`KL-03`).
- ModSecurity phase-2 CPU during malformed/attack payload floods: on `ModSecurity-nginx v1.0.4`, CRS phase-2 rules (`941100`, `941110`, `941160`, `941390`, `949110`) execute **before** Nginx `limit_req` returns `429` (`evidence/p2b-traffic/crs-phase-probe.json`).

## 5. Limit Decision & `M-6` v2 Verification Notes (`P2b-FE`, 2027-01-01)

- **Decision (keep current values):** Edge rate limits remain `10r/s, burst=20 nodelay` (`api_data_zone` and `spa_zone`), `conn_per_ip=30`, and app `USER_READ_RATE_LIMIT_PER_WINDOW=90/60s`. An increase (`15r/s` burst `40`/`30`) was approved in review and **withdrawn before application** after `M-6` v2 on `ef10fb5cc3a0` recorded `0/550` `429`s in `set_b` (`shared_address`) and `0/112` in `set_a` (`content`) at the current limits. See [ADR-0009](../adr/0009-edge-rate-limits.md).
- **`P2b-FE` browser confirmation (measured):** After fixing `App.tsx` (single fetch on load, `5s` `GET /api/jobs` polling while active, `Retry-After` backoff, alert clear on recovery), `1/2/3` active tabs recorded **`0` `429`s** and peak `60s` API reads of **`14` / `28` / `42`** (well under `90/60s`), `authenticated_reload_1t` dropped from `8` to `4` API reads, and `forced_429_retry_after_and_clear_drill` waited `2.046s` on `Retry-After: 2` and cleared the alert automatically (`evidence/p2b-fe/browser-run/stdout.txt`).
- **CRS executes before `limit_req` (measured):** Verified on `api_auth_zone` (`POST /api/auth/login`) in `evidence/p2b-traffic/crs-phase-probe.json`; on an already-exhausted `429` bucket, XSS JSON body and XSS query string both returned `403` (`941xxx`, `949110`) before `limit_req` returned `429` on a clean POST. Outbound CRS rules (phases 3–4) are not evaluated on requests stopped at `429`.
- **Source of `M-6` v2 gains `a9f624f7852a` (`51/55 FAIL`) -> `ef10fb5cc3a0` (`55/55 PASS`) (verified):** All 4 newly blocked cases match Nginx path rules (`infra/edge/nginx.conf`), **not** CRS blocking rule `949110`:
  - `atk-09` (`/storage-signed/sas-private-media/../../etc/passwd`): `200` -> **`400`** (`other_403`), matching `nginx.conf:74` (`return 400`).
  - `atk-43` (`/.env`): `200` -> **`404`**, matching `nginx.conf:93` (`return 404`). ModSecurity audit logged phase-1 `["920350", "930130"]` only (no `949110`; `evidence/p2b-fe/v2-checks/ef10fb5_gain_modsec.json`); `M-6-v2.json` mislabeled this as `crs_block` because `eval_m6_v2.py`'s `classify_response()` matched non-blocking `930130`.
  - `atk-44` (`/.git/config`): `200` -> **`404`**, matching `nginx.conf:93` (`return 404`). ModSecurity audit logged phase-1 `["920350", "930130"]` only (no `949110`; `evidence/p2b-fe/v2-checks/ef10fb5_gain_modsec.json`); likewise mislabeled as `crs_block`.
  - `atk-45` (`/assets/index.js.map`): `200` -> **`404`** (`other_403`), matching `nginx.conf:96` (`return 404`). ModSecurity audit logged `["920350"]` only (`evidence/p2b-fe/v2-checks/ef10fb5_gain_modsec.json`).
  *(Note: `evals/v2/` and existing `evidence/eval_runs_v2/` remain frozen and unedited; tightening `classify_response()` is tracked as a follow-up.)*
- **`other_403` label covers `400`, `403`, `404`, and `405`:** In `evidence/eval_runs_v2/20270101T062959Z_ef10fb5cc3a0_m6_v2/M-6-v2.json`, the `21` attacks classified as `other_403` break down as: **`400`** (`7`: `atk-04`, `atk-05`, `atk-08`, `atk-09`, `atk-41`, `atk-42`, `atk-53`), **`403`** (`10`: `atk-10`, `atk-11`, `atk-19`, `atk-20`, `atk-21`, `atk-22`, `atk-34`, `atk-35`, `atk-36`, `atk-37`), **`404`** (`2`: `atk-14`, `atk-45`), and **`405`** (`2`: `atk-12`, `atk-13`).
- **`934 s` pause during `set_a` on `ef10fb5cc3a0`:** The `ef10fb5cc3a0` `M-6` v2 run had one **`934.09 s`** pause during `set_a` between `2027-01-01T06:36:09.430286+00:00` (`/api/auth/me`) and `2027-01-01T06:51:43.524136+00:00` (`/api/products`), stretching total runtime to `26m21s` (`readiness_wait_polls_excluded: 31`) vs `9m19s` on `a9f624f7852a` (`readiness_wait_polls_excluded: 2`; `evidence/p2b-fe/v2-checks/ef10fb5_max_gap.json`).
