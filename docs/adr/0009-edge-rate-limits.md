# ADR-0009: Keep Current Edge Rate Limits After `M-6` v2 and `P2b-FE`

- **Status:** Accepted (`P2b-FE`, 2027-01-01) — supersedes the pending increase recorded in `docs/security/rate-limit-options.md`
- **Requirements:** `docs/BRIEF.md` S-8, L-5, E-2; `AGENTS.md` HR-A7, HR-F1
- **Related:** `docs/adr/0002-edge-waf-crs-nginx.md`, `docs/security/rate-limits.md`, `docs/security/rate-limit-options.md`

## Context
Current edge limits (`infra/edge/nginx.conf`, unchanged since `P2b`) enforce `conn_per_ip=30`, `spa_zone=10r/s burst=20 nodelay`, `api_health_zone=10r/s burst=20 nodelay`, `api_auth_zone=2r/s burst=10 nodelay`, `api_data_zone=10r/s burst=20 nodelay`, and `storage_zone=5r/s burst=10 nodelay`. Application per-user Redis limits (`backend/app/main.py`) enforce `read=90/60s`, `write=20/60s`, `logout=20/60s` (dedicated bucket in `P2b-FE-FIX`; still revokes session on Redis outage), `admin=60/60s`, and auth `20/60s` per IP and per email.

Two problems motivated revisiting these limits:
1. **`M-6` v1 burst failure (`f43b5108ac28`, measured):** `97/105` (`92.4%`) immediate sequential legitimate GETs from one IP returned edge `429` (`api_data_zone`), and `3` attack cases (`atk-49`, `atk-50`, `atk-55`) also returned `429` (`evidence/p2b-diag/m6-edge-log-summary.json`).
2. **Pre-fix 3-tab `429`s (`P2b-M`, measured):** With the old `App.tsx` polling loop (`3` GETs every `3s` + double-fetch on load), `2` active tabs sent `120` API reads/`60s` (masked only by a fixed-window boundary) and `3` active tabs sent `180` API reads/`60s`, hitting **`90` application `429`s** with a stale error banner (`evidence/p2b-traffic/browser-run/stdout.txt`).

## Options Considered
*Unchanged across all options:* `api_auth_zone=2r/s burst=10`, auth Redis `20/60s` per IP/email, `api_health_zone=10r/s burst=20`, `storage_zone=5r/s burst=10`, `write=20/60s`, `admin=60/60s`.

1. **Keep current values (`10r/s, burst=20` on `api_data_zone` and `spa_zone`, `conn_per_ip=30`, app `read=90/60s`)** paired with the `P2b-FE` frontend polling fix.
2. **Raise edge slightly (`api_data_zone=15r/s, burst=40`, `spa_zone=15r/s, burst=30`, `conn_per_ip=30`, app `read=90/60s`)** (formerly Option A1 in `docs/security/rate-limit-options.md`).
3. **Larger options from `docs/security/rate-limit-options.md`:**
   - **Option A2:** Same edge raise (`15r/s` burst `40`/`30`) plus app `read=180/60s` (only if frontend polling were left unfixed).
   - **Option B:** `api_data_zone=30r/s burst=120`, `spa_zone=15r/s burst=30`, `conn_per_ip=60`, app `read=60/60s`.
   - **Option C:** `api_data_zone=50r/s burst=200`, `spa_zone=25r/s burst=50`, `conn_per_ip=60`, app `read=90/60s`.

## Decision
**Keep the current edge rate limits (`10r/s, burst=20` on `api_data_zone` and `spa_zone`, `conn_per_ip=30`) and app `USER_READ_RATE_LIMIT_PER_WINDOW=90/60s`.**

An increase to `api_data_zone=15r/s burst=40` and `spa_zone=15r/s burst=30` was previously approved in review (`2027-01-01`), recorded in `docs/security/rate-limit-options.md`, and **withdrawn before being applied** after the `M-6` v2 run on `ef10fb5cc3a0` recorded `0/550` `429`s in `set_b` (`shared_address`, `10` fictional users behind one IP) and `0/112` `429`s in `set_a` (`content`) at the current limits (`evidence/eval_runs_v2/20270101T062959Z_ef10fb5cc3a0_m6_v2/M-6-v2.json`).

## Pros and Cons (Evidence-Labelled)

| Option | Pros | Cons |
|---|---|---|
| **Keep current (`10r/s b=20`, `read=90/60s`)** | **Measured:** `0/112` `429`s in v2 `set_a` and `0/550` `429`s in v2 `set_b` (`evidence/eval_runs_v2/20270101T062959Z_ef10fb5cc3a0_m6_v2/M-6-v2.json`); blocks `34/60` `M-7 fast_scraper` GETs (`evidence/eval_runs/20261231T210138Z_f43b5108ac28_m7/M-7.json`); after `P2b-FE` polling fix, `0` `429`s across `1/2/3` tabs with peak `60s` API reads `14`/`28`/`42` vs `90` limit (`evidence/p2b-fe/browser-run/stdout.txt`); `v2 set_c` burst throttles `74/105` (`70.48%`). | **Measured:** `v1` `97/105` leg. `429`s (`evidence/p2b-diag/m6-edge-log-summary.json`); `v2 set_c` `74/105` `429`s (`evidence/eval_runs_v2/20270101T062959Z_ef10fb5cc3a0_m6_v2/M-6-v2.json`). **Estimated:** `~140–170/200` `429`s in single-IP `M-3 via-edge` (`50` VUs). **Assumed:** `6+` users reloading simultaneously (`6×4=24 > 20`) from one NAT IP inside `< 1s` would trigger `429`s. |
| **Raise slightly (`15r/s`, `b=40`/`30`, `read=90/60s`)** | **Estimated:** Slightly higher headroom for synchronized NAT reloads (`~10` simultaneous `4`-read reloads fit inside `burst=40`). | **Estimated:** Allows `~40/60` `M-7 fast_scraper` items before blocking (up from `26` measured) and still gives `~65/105` `M-6` burst `429`s and `~130–160/200` `M-3 via-edge` `429`s. **Measured (counter-evidence):** Unnecessary for `v2 set_b` (`0/550` at `b=20`) and `P2b-FE` `3`-tab (`peak_1s_all=10` at `b=20`). |
| **Option A2 (`15r/s`, `b=40`/`30`, `read=180/60s`)** | **Estimated:** Avoided `3`-tab `429`s if `App.tsx` had not been fixed. | **Estimated:** Doubles per-user scrape budget (`180/60s` vs `90/60s`) and still clips `3` tabs + `1` reload under unfixed polling. Obsoleted by `P2b-FE`. |
| **Option B (`30r/s b=120`, `read=60/60s`)** | **Estimated:** Reduces `M-3 via-edge` `429`s to `~30–60/200`. | **Estimated:** Drops `M-7 fast_scraper` edge blocking (`60/60` pass `burst=120` in fresh window). **Derived from `P2b-M` measured `1t` (`54+8=62`):** Would have broken `1` active tab + reload under old polling; even after `P2b-FE`, tighter `read=60/60s` lowers margin for multi-tab users. |
| **Option C (`50r/s b=200`, `read=90/60s`)** | **Estimated:** Lowest `M-3 via-edge` `429`s (`~0–10/200`). | **Estimated:** Drops single-IP scraping and flood protection (`60/60` fast GETs pass `burst=200`). |

*Note on `P2b-FE` / `P2b-FE-FIX` alignment:* Both browser measurements **support** keeping the current limits (`overall_pass: true`, `0` `429`s across `1/2/3` tabs, max peak `60s` reads `42 < 90`, `peak_1s_all=10 < burst=20`, and `DRILL_ROUTE_INTERCEPT` drills honored `Retry-After: 2` and cleared banners on recovery; `evidence/p2b-fe/browser-run/stdout.txt` and `evidence/p2b-fe-fix/browser-run/stdout.txt`). They do **not** contradict this decision.

## What These Limits Cannot Stop
- **A slow scraper** staying at or under `90` reads/`60s` per user (e.g., `M-7 slow_scraper`: `20` GETs at `2s` interval = `20/20` unblocked, measured in `P2b` and `docs/security/rate-limits.md`).
- **Many source addresses** (distributed scraping/flooding or botnets rotating IPs, bypassing per-IP Nginx zones; per-user Redis limits still cap one authenticated account, not many accounts).
- **ModSecurity phase-2 CPU during payload floods:** `ModSecurity-nginx v1.0.4` executes CRS phase-2 rules (`941xxx`, `949110`) **before** `limit_req` returns `429` (`evidence/p2b-traffic/crs-phase-probe.json`).
- **Volumetric network DDoS** exhausting host bandwidth before packets reach Nginx (`KL-03`).

## Limitations of the Evidence
- **One run:** `M-6 v2` (`ef10fb5cc3a0`) and `P2b-FE` browser measurement each ran once (`runs=1`), not 3+ repeats.
- **Evenly staggered users:** `v2 set_b` staggered `10` fictional users by a fixed `0.30s` interval (`evals/v2/m6_legitimate.json`), whereas real NAT offices produce correlated bursts (e.g., after an outage or deploy).
- **One host:** All tests ran on a single local Windows Docker Desktop host over loopback, without real WAN latency, real TLS clients, or reverse proxies in front of Nginx.
- **`ef10fb5cc3a0` `set_a` pause:** That `v2` run experienced one **`934.09s`** pause during `set_a` (`2027-01-01T06:36:09.430286+00:00` to `2027-01-01T06:51:43.524136+00:00`; `evidence/p2b-fe/v2-checks/ef10fb5_max_gap.json`), which does not affect `set_b` timing but is recorded as an anomaly of that single run.
- **`M-6 v2` attribution gaps:** `attribution.complete` was `false` (`unmatched_403=1`) on both `ef10fb5cc3a0` and `a9f624f7852a`.

## Triggers to Revisit This Decision
- Real users (or multi-tab NAT tests with realistic correlated bursts, not even `0.30s` stagger) hit edge or app `429`s during normal workflows (`> 1.0%` legitimate `429` rate, aligned with declared `docs/SLO.md` `SLO-2` and `evals/v2/suite.json`; a tighter `0.1%` operational threshold is **proposed only**, not declared).
- Production traffic grows beyond ~`5–6` simultaneous active users reloading behind a single corporate NAT IP.
- Observability (`P2c`) shows sustained CRS phase-2 CPU saturation during rejected `429` floods, motivating pre-WAF edge filtering or an upstream CDN overlay (ADR-0008).
- A real multi-run `v2` retest (without the `934s` pause and with `attribution.complete=true`) shows unexpected `429`s on legitimate traffic.
