# Rate-Limit Options Proposal (`P2b-R`, revised in `P2b-M` — Awaiting Approval)

Status: **Proposal only — NO limit or WAF rule was changed in `P2b-R` or `P2b-M`.** Test clients are **not** exempted under any option. Human approval is required before editing `infra/edge/nginx.conf`, `backend/app/main.py`, or `.env`.

## 1. Real-User Traffic Model (Measured vs Assumed)

Single-user browser traffic below is **measured** via real headless Chromium (`mcr.microsoft.com/playwright/python:v1.58.0-noble`) against `sas-edge/sas-backend/sas-frontend:f43b5108ac28` with 3 fresh `FICTIONAL` users and the real `30–90s` simulator ([browser-run/stdout.txt](../../evidence/p2b-traffic/browser-run/stdout.txt), pre-declared in [scenarios_declared.json](../../evidence/p2b-traffic/scenarios_declared.json)). Multi-user NAT rows are **assumed** (scaled from measured single-user traffic).

| Scenario | Label | Duration | Total Reqs | API Reads (`GET /api/*`) | Peak `1s` (all / API / read) | Peak `60s` (all / API / read) | `429`s (edge / app) | Notes |
|---|---|---|---|---|---|---|---|---|
| **Logged-out page load** | **measured** | `5.65s` | `4` | `1` (`/api/auth/me` `401`) | `4 / 1 / 1` | `4 / 1 / 1` | `0 / 0` | `/`, `.js`, `.css`, `/api/auth/me` |
| **Login + initial load** | **measured** | `5.10s` | `8` | `7` (`me`×1, `products`×2, `jobs`×2, `credits`×2) | `8 / 8 / 7` | `8 / 8 / 7` | `0 / 0` | Double-fetch bug in `App.tsx` (`[selectedProductId]` in `useCallback`) |
| **Authenticated reload (1 tab)** | **measured** | `5.64s` | `11` | `8` (`me`×2, `products`×2, `jobs`×2, `credits`×2) | `11 / 8 / 8` | `11 / 8 / 8` | `0 / 0` | Double-fetch fires all 4 GETs twice |
| **Idle (1, 2, or 3 tabs, 0 active jobs)** | **measured** | `65.00s` | `0` | `0` | `0 / 0 / 0` | `0 / 0 / 0` | `0 / 0` | Zero polling when idle |
| **1 tab, 1 active job** | **measured** | `57.55s` | `55` | `54` (`18`×3 endpoints; +1 `POST /api/generate`) | `4 / 4 / 3` | `55 / 55 / 54` | `0 / 0` | Job `succeeded`; `0` reqs in `5s` after terminal |
| **2 tabs, 1 active job** | **measured** | `72.63s` | `139` | `138` (`46`×3 endpoints; +1 `POST /api/generate`) | `7 / 7 / 6` | **`121 / 121 / 120`** | `0 / 0`* | Job `succeeded`; *straddled a Redis fixed-60s minute boundary (`security.py:99`), masking `> 90/60s` |
| **3 tabs, 1 active job** | **measured** | `84.09s` | `244` | `243` (`81`×3 endpoints; +1 `POST /api/generate`) | **`10 / 10 / 9`** | **`181 / 181 / 180`** | **`0 / 90`** | App `429` JSON `{"detail":"Too many requests"}` (`Retry-After: 60`); stale alert stayed visible after `succeeded` |
| **Small NAT office (10 concurrent users, 1 active tab each)** | **assumed** (derived from measured 1-tab) | steady | — | **`~10 r/s`**, `~600/min` total (`~60/min`/user); burst `~80` if all 10 reload in `<1s` | — | — | — | `8` API reads per reload × 10 = `80` instant reads; `1` active tab polls `3` reads every `3s` |
| **Large NAT / VPN (50 concurrent users)** | **assumed** | steady / burst | — | `~50 r/s` if all active; `~5–20 r/s` writes if bursty | — | — | — | Mirrors `M-3 via-edge` (`50` VUs from one Docker-bridge IP) |

*Observed UI behavior on `429` (measured, 3-tab run):* red `[role="alert"]` banner shows `"Too many requests"`, browser console logs `90` `429` errors, polling continues every `3s` with no `Retry-After` backoff, and even after the job reaches `succeeded` in the next fixed-window minute, **the stale `"Too many requests"` banner stays rendered on all 3 tabs** because `refreshData` never calls `setError(null)`.

## 2. Route-to-Limiter Coverage & CRS Phase Ordering

Complete file-and-line map: [route-limiter-map.json](../../evidence/p2b-traffic/route-limiter-map.json).
- **Edge global (`infra/edge/nginx.conf`):** `limit_req_status 429` (`:25`), `limit_conn_status 429` (`:26`), `conn_per_ip` `30` (`:27`, `:67`).
- **Edge zones (`infra/edge/nginx.conf`):** `spa_zone` `10r/s burst=20` (`:28`, `:190-191`); `api_health_zone` `10r/s burst=20` (`:29`, `:101-102`); `api_auth_zone` `2r/s burst=10` (`:30`, `:118-119`); `api_data_zone` `10r/s burst=20` (`:31`, `:137-138`); `storage_zone` `5r/s burst=10` (`:32`, `:160-161`).
- **App Redis fixed-window limiters (`backend/app/main.py`, `backend/app/security.py:93-112`):**
  - `_enforce_auth_rate_limit` (`:247`): `POST /api/auth/register` (`:314`, `:324`), `POST /api/auth/login` (`:353`, `:362`) — `20/60s` per IP and per email (fail-closed `503`).
  - `_enforce_user_rate_limit("read")` (`:275`): `GET /api/auth/me` (`:481`, `:486`), `GET /api/products` (`:575`, `:581`), `GET /api/jobs` (`:816`, `:822`), `GET /api/jobs/{job_id}` (`:845`, `:850`), `GET /api/jobs/{job_id}/output-url` (`:962`, `:967`), `GET /api/credits` (`:996`, `:1002`) — `90/60s` (fail-closed `503`).
  - `_enforce_user_rate_limit("write")` (`:275`): `POST /api/products` (`:496`, `:503`), `POST /api/jobs/{job_id}/cancel` (`:873`, `:878`) — `20/60s` (fail-closed `503`); `POST /api/generate` (`:602`, `:609`) — `20/60s` (`fail_open_for_outbox=True` on Redis outage per `J-4`/`INV-5`).
  - `_enforce_user_rate_limit("admin")` (`:275`): `GET /api/admin/users` (`:1041`, `:1047`), `GET /api/admin/jobs` (`:1087`, `:1093`), `POST /api/admin/credits/adjust` (`:1133`, `:1138`), `GET /api/admin/audit` (`:1227`, `:1233`) — `60/60s` (fail-closed `503`).
  - **No app limiter:** *(at `P2b-M` time)* `POST /api/auth/logout` (`:449`; **updated in `P2b-FE-FIX`:** now enforces dedicated `logout` bucket `rl:user:logout:*` at `USER_WRITE_RATE_LIMIT_PER_WINDOW=20/60s`, still revoking session on Redis outage with `ERROR` log + `sas_rate_limit_unavailable_total{action="logout",mode="degraded_allow_logout"}`), `GET /api/health/live` (`:210`), `GET /api/health/ready` (`:214`), `GET /metrics` (`:205`, blocked `404` at `nginx.conf:88`).

## 3. Abuse Each Limit Must Stop
- **Edge `api_auth_zone` + Redis auth limits:** Credential stuffing and Argon2id CPU exhaustion (each Argon2id hash costs ~`64 MiB` RAM + CPU).
- **Edge `api_data_zone`:** Unauthenticated/single-IP flooding, fast scraping bursts (`M-7` `fast_scraper`: `60` GETs in `< 1s`), and DoS amplification before Python/Postgres. **Caveat (measured, [crs-phase-probe.json](../../evidence/p2b-traffic/crs-phase-probe.json)):** on `ModSecurity-nginx v1.0.4`, CRS phase-2 rules (`941xxx`, `949110`) execute **before** `limit_req` returns `429`, so edge rate limiting does **not** spare ModSecurity phase-2 CPU during malformed/attack payload floods.
- **Per-user Redis read/write/admin limits:** Authenticated scraping or runaway AI browser agent across rotating IPs (works even when attacker changes source IP).
- **Edge `spa_zone`:** High-rate static HTML/asset scraping (`30` GET `/` in `< 0.1s`) and connection exhaustion.
- **Edge `storage_zone`:** Signed-URL replay hammering and egress bandwidth drain.

## 4. Side-by-Side Options (Current vs Proposed)

*Unchanged across all options:* `api_auth_zone` `2r/s burst=10` + Redis auth `20/60s` per IP/email; `api_health_zone` `10r/s burst=20`; `storage_zone` `5r/s burst=10`; `USER_WRITE_RATE_LIMIT_PER_WINDOW=20/60s`; `ADMIN_RATE_LIMIT_PER_WINDOW=60/60s`.

| Setting | **Current (`P2b`)** | **Option A1 (Recommended + frontend polling fix)** | **Option A2 (Interim if polling unchanged)** | **Option B: Per-user tight, edge looser** | **Option C: Large-NAT / Burst-absorbing** |
|---|---|---|---|---|---|
| Edge `api_data_zone` | `10r/s, burst=20` | **`15r/s, burst=40`** | `15r/s, burst=40` | `30r/s, burst=120` | `50r/s, burst=200` |
| Edge `spa_zone` | `10r/s, burst=20` | **`15r/s, burst=30`** | `15r/s, burst=30` | `15r/s, burst=30` | `25r/s, burst=50` |
| Edge `conn_per_ip` | `30` | `30` | `30` | `60` | `60` |
| App per-user `read` | `90 / 60s` | **`90 / 60s`** *(requires polling fix)* | **`180 / 60s`** *(allows 3 tabs @ 3×3s)* | `60 / 60s` *(breaks 1 tab + reload!)* | `90 / 60s` *(breaks 2–3 tabs!)* |
| **Real user: 1 tab + 1 reload** *(derived from measured)* | OK (`54+8=62 <= 90`) | OK (`<= 90`) | OK (`<= 180`) | **FAIL** (`62 > 60` -> `app_429`!) | OK (`62 <= 90`) |
| **Real user: 2 active tabs** *(measured `120` reads/`60s`)* | **FAIL** if same minute (`120 > 90`) | **OK** once polling reduced (e.g. `5s` single endpoint = `24/60s`) | OK (`120 <= 180`) | **FAIL** (`120 > 60`) | **FAIL** if same minute (`120 > 90`) |
| **Real user: 3 active tabs** *(measured `180` reads/`60s`)* | **FAIL** (`90` app `429`s measured) | **OK** once polling reduced (`36/60s`) | Borderline (`180 == 180`, 1 reload hits `429`) | **FAIL** (`180 > 60`) | **FAIL** (`180 > 90`) |
| **`M-6` leg. `429` (`105` seq GETs in `< 1s`, 1 IP)** | **`97/105` (`92.4%`)** *(measured)* | `~65/105` (`~62%`) *(derived: `40` burst pass)* | `~65/105` (`~62%`) *(derived: `40` burst pass)* | `~45/105` (`~43%`) *(derived: app `60/60s` blocks `45`)* | `~15/105` (`~14%`) *(derived: app `90/60s` blocks `15`)* |
| **`M-7` `fast_scraper` (`60` seq GETs in `< 1s`, 1 user/1 IP)** | **`26` items, `34` `edge_429`** *(measured)* | `~40` items, `~20` `edge_429` *(derived)* | `~40` items, `~20` `edge_429` *(derived)* | **`60` items, `0` blocked** if fresh fixed 60s window *(derived: burst `120` passes all `60`; `check_rate_limit` uses `count <= 60`, so `1–10` `app_429` only if prior reads share the same minute)* | **`60` items, `0` blocked** *(derived)* |
| **`M-7` `slow_scraper` (`20` GETs at `2s`)** | `20` items, `0` blocked *(measured)* | `20` items, `0` blocked *(derived)* | `20` items, `0` blocked *(derived)* | `20` items, `0` blocked *(derived)* | `20` items, `0` blocked *(derived)* |
| **`M-7` `normal_browsing` (`10` GETs at `1s`)** | `0/11` false blocks *(measured)* | `0/11` false blocks *(derived)* | `0/11` false blocks *(derived)* | `0/11` false blocks *(derived)* | `0/11` false blocks *(derived)* |
| **`M-3 via-edge` (`50 VUs × 4 = 200` writes in `~1–3s`, 1 IP)** | `~140–170/200` `429` *(assumed/derived, fails `SLO-2`)* | `~130–160/200` `429` *(derived, fails `SLO-2`)* | `~130–160/200` `429` *(derived, fails `SLO-2`)* | `~30–60/200` `429` *(derived, fails `SLO-2`)* | `~0–10/200` `429` *(derived, borderline)* |
| **What each option gives up** | Breaks `2–3` active tabs under current polling (`90` measured app `429`s on 3 tabs); `97/105` `M-6` `429`s; blocks `5` simultaneous office reloads. | Requires a small frontend change (fix double-fetch, poll `GET /api/jobs` every `5s` while active, back off on `429`, clear stale error); still fails `M-6` `<= 1%` and `M-3 via-edge` `SLO-2` under single-IP burst scripts. | Doubles per-user scrape budget (`180/60s` vs `90/60s`) and still clips `3` tabs + `1` manual reload. | **Breaks single-user 1-tab + reload** (`62 > 60`) AND **gives up `M-7 fast_scraper` edge blocking** (`60` GETs pass `burst=120`). | **Gives up single-IP scraping & flood protection** (`60` fast GETs unblocked) AND still breaks `2–3` active tabs! |

## 5. Corrected WAF False-Positive Statement (from `P2b-M` Probe)

Earlier text in `P2b-R` claimed `"0/105 = 0.0%"` WAF false-positive rate. **That unqualified claim is withdrawn.** What the saved evidence actually supports:
1. **Empirical phase order (`measured`, [crs-phase-probe.json](../../evidence/p2b-traffic/crs-phase-probe.json)):** On `sas-edge:f43b5108ac28` (`nginx/1.30.8`, `ModSecurity-nginx v1.0.4`, `OWASP CRS v4.25.2 PL1`), draining `api_auth_zone` (`POST /api/auth/login`) to confirmed `429` and then immediately sending an XSS JSON body and an XSS query string returned **`403`** (`920350`, `941100`, `941110`, `941160`, `941390`, `949110`), followed by `429` on a clean POST. Thus CRS phase-2 inbound rules evaluated **before** `limit_req` returned `429` on `api_auth_zone` (both zones inherit global `modsecurity on;` and Nginx module phase ordering is process-wide).
2. **What `M-6` (`20261231T210134Z_f43b5108ac28_m6`) actually supports:**
   - **End-to-end legitimate pass rate:** **`8/105`** (`97/105 = 92.4%` rejected by edge `api_data_zone` `429`, `upstream_status: ""`).
   - **Inbound (phases 1–2) CRS blocks observed on `M-6` legitimate requests:** **`0` recorded** (`0` `403`s on legitimate requests and `0` non-`920350` rule hits on all `100` `429` audit entries in `m6-edge-log-summary.json`), with phase-2 evaluation *inferred* from the `api_auth_zone` probe above (not separately probed on `api_data_zone` `GET /api/*`).
   - **Outbound (phases 3–4) CRS rules and upstream responses:** **NOT evaluated** on the `97/105` requests stopped at `429` (only `8/105` reached upstream and returned a response).

## 6. Revised Recommendation (from `P2b-M` Measurements)

1. **Choose Option A1 (keep app `USER_READ_RATE_LIMIT_PER_WINDOW=90/60s`, raise edge `api_data_zone` to `15r/s burst=40` and `spa_zone` to `15r/s burst=30`, keep `conn_per_ip=30`)** **paired with a targeted frontend polling fix** (outside `P2b-M` scope):
   - Remove `selectedProductId` from `refreshData`'s `useCallback` dependencies (eliminates the measured `2×` reload burst: `8` -> `4` API reads).
   - While a job is active, poll `GET /api/jobs` every `5s` (`12 reads/60s` per tab; `36/60s` for `3` tabs) instead of `3` endpoints every `3s` (`60/60s` per tab; `180/60s` measured for `3` tabs); refresh `/api/products` and `/api/credits` only on transitions/actions.
   - Respect `Retry-After` backoff on `429` and clear `error` on a successful poll so stale `"Too many requests"` banners disappear after recovery.
2. **Only if frontend polling is left unchanged:** temporarily use **Option A2** (`read=180/60s`) and record the weaker per-user scrape cap explicitly in `docs/security/rate-limits.md`. Do **not** pick Option B (`read=60/60s` breaks even `1` active tab + reload!) or Option C (drops single-IP `M-7 fast_scraper` edge blocking).
3. **Evaluate `M-6` honestly in a future versioned `evals/v2/`** (leaving frozen `evals/v1/` untouched): report **inbound CRS block rate**, **outbound CRS evaluation coverage**, and **edge/app `429` rate** separately, and keep `M-3 via-edge` separate from `M-3 direct-api` per `docs/BRIEF.md` `L-5`.

## Rate-limit decision (2027-01-01, updated in `P2b-FE`)

**Final decision: keep current values** (`api_data_zone` `10r/s burst=20`, `spa_zone` `10r/s burst=20`, `conn_per_ip=30`, app `USER_READ_RATE_LIMIT_PER_WINDOW=90/60s`). See [ADR-0009](../adr/0009-edge-rate-limits.md) and [rate-limits.md](rate-limits.md).

An increase (`api_data_zone 15r/s burst=40`, `spa_zone 15r/s burst=30`, other limits unchanged) was approved in review on 2027-01-01 after the `v2` run on `ef10fb5cc3a0`, never applied, and **withdrawn** because `set_b` (`shared_address`) had `0/550` `429`s at the current limits. In `P2b-FE`, the frontend polling fix reduced peak `60s` reads on `1/2/3` tabs to `14`/`28`/`42` with `0` `429`s (`evidence/p2b-fe/browser-run/stdout.txt`), supporting keeping the current limits.

Additional `P2b-FE` verification notes on `M-6` v2 (`ef10fb5cc3a0` `55/55 PASS` vs `a9f624f7852a` `51/55 FAIL`):
- All 4 newly blocked cases (`atk-09`, `atk-43`, `atk-44`, `atk-45`) match Nginx path rules (`400`/`404` in `infra/edge/nginx.conf`), **not** CRS blocking rule `949110` (`atk-43`/`atk-44` logged phase-1 `920350`+`930130` only and were mislabeled `crs_block` in `M-6-v2.json`; see `evidence/p2b-fe/v2-checks/ef10fb5_gain_modsec.json`).
- `other_403` covers `400` (`7`), `403` (`10`), `404` (`2`), and `405` (`2`).
- `ef10fb5cc3a0` had one **`934.09 s`** pause during `set_a` (`2027-01-01T06:36:09.430286+00:00` to `2027-01-01T06:51:43.524136+00:00`; `evidence/p2b-fe/v2-checks/ef10fb5_max_gap.json`).
- CRS phase-2 rules execute before `limit_req` returns `429` (`evidence/p2b-traffic/crs-phase-probe.json`).
