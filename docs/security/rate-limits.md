# Rate Limits Declaration (F-002, Pre-Test Declaration)

Status: **DECLARED BEFORE P2b BUILD AND TESTING (2026-12-31)** per `AGENTS.md` HR-F1 and `TASK P2b` item 2.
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
