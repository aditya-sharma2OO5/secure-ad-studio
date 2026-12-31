# Rate-Limit Options Proposal (`P2b-R`, Item 3 — Awaiting Approval)

Status: **Proposal only — NO limit or WAF rule was changed in `P2b-R`.** Test clients are **not** exempted under any option. Human approval is required before editing `infra/edge/nginx.conf`, `backend/app/main.py`, or `.env`.

## 1. Stated Real-User Traffic Model (Basis for All Numbers)

| Scenario | Read Requests (`GET /api/*`) | Write Requests (`POST /api/*`) | Auth (`login`/`register`) | Notes |
|---|---|---|---|---|
| **1 active browser user** (`App.tsx` polling every `3s` while a job runs) | `3 req / 3s` = **`1.0 r/s`** (`60/min`), initial burst `~6` reqs | `~0.05 r/s` (`1–3/min`) | `~1–2/min` | Single tab; `2–3` tabs = `~3 r/s` burst `~15`. |
| **Small NAT office / campus IP (10 concurrent active users)** | **`10 r/s`** steady, burst `~30–60` | **`~0.5–1 r/s`**, burst `~10` | `~5/min` (burst `10`) | Realistic worst-case shared public IP on a small SaaS. |
| **Large NAT / VPN / corporate IP (50 concurrent users)** | **`50 r/s`** steady, burst `~100` | **`~5–20 r/s`**, burst `~50–100` | `~10–20/min` | Mirrors `M-3 via-edge` (`50` VUs from one Docker-bridge IP). |

## 2. Abuse Each Limit Must Stop
- **Edge `api_auth_zone` + Redis auth limits:** Credential stuffing and Argon2id CPU exhaustion (each Argon2id hash costs ~`64 MiB` RAM + CPU).
- **Edge `api_data_zone`:** Unauthenticated/single-IP flooding, fast scraping bursts (`M-7` `fast_scraper`: `60` GETs in `< 1s`), and DoS amplification before Python/Postgres.
- **Per-user Redis read/write/admin limits:** Authenticated scraping or runaway AI browser agent across rotating IPs (works even when attacker changes source IP).
- **Edge `spa_zone`:** High-rate static HTML/asset scraping (`30` GET `/` in `< 0.1s`) and connection exhaustion.
- **Edge `storage_zone`:** Signed-URL replay hammering and egress bandwidth drain.

## 3. Side-by-Side Options (Current vs Proposed)

*Unchanged across all options:* `api_auth_zone` `2r/s burst=10` + Redis auth `20/60s` per IP/email; `api_health_zone` `10r/s burst=20`; `storage_zone` `5r/s burst=10`; `conn_per_ip` `30` (raise to `60` only if Option C chosen); per-user Redis `read=90/60s`, `write=20/60s`, `admin=60/60s` (except Option B/C notes).

| Setting | **Current (`P2b`)** | **Option A (Recommended): Small-NAT balanced** | **Option B: Per-user tight, edge looser** | **Option C: Large-NAT / Burst-absorbing** |
|---|---|---|---|---|
| Edge `api_data_zone` | `10r/s, burst=20` | **`15r/s, burst=40`** | **`30r/s, burst=120`** | **`50r/s, burst=200`** |
| Edge `spa_zone` | `10r/s, burst=20` | **`15r/s, burst=30`** | `15r/s, burst=30` | `25r/s, burst=50` |
| Edge `conn_per_ip` | `30` | `30` | `60` | `60` |
| App per-user `read` | `90 / 60s` | `90 / 60s` | **`60 / 60s`** (tighter) | **`90 / 60s`** |
| App per-user `write` | `20 / 60s` | `20 / 60s` | `20 / 60s` | `20 / 60s` |
| **Expected `M-6` leg. FP (`105` seq GETs in `< 1s`, 1 IP)** | **`97/105` (`92.4%`)** *(measured)* | **`~65/105` (`~62%`)** (`40` burst pass, rest `429`) | **`~45/105` (`~43%`)** *(hits app `read=60/60s` after `60` GETs!)* | **`~15/105` (`~14%`)** *(edge passes `105`, app `read=90/60s` blocks `15`!)* |
| **Expected `M-7` `fast_scraper` (`60` seq GETs in `< 1s`, 1 user/1 IP)** | `26` items, **`34` `edge_429`** *(measured)* | **`~40` items, `~20` `edge_429`** | **`~60` items? No — `~1–5` `app_429`?** *(burst `120` lets edge pass all `60`; app `60/60s` only catches after `60` = `~59–60` items!)* | **`60` items, `0` blocked** *(weakens fast-scrape containment!)* |
| **Expected `M-7` `slow_scraper` (`20` GETs at `2s`)** | `20` items, `0` blocked | `20` items, `0` blocked | `20` items, `0` blocked | `20` items, `0` blocked |
| **Expected `M-7` `normal_browsing` (`10` GETs at `1s`)** | `0/11` false blocks | `0/11` false blocks | `0/11` false blocks | `0/11` false blocks |
| **Expected `M-3 via-edge` (`50 VUs × 4 = 200` writes in ~`1–3s`, 1 IP)** | `~140–170/200` `429` (`~70–85%`, fails `SLO-2`) | `~130–160/200` `429` (`~65–80%`, fails `SLO-2`) | `~30–60/200` `429` (`~15–30%`, fails `SLO-2`) | `~0–10/200` `429` (`~0–5%`; likely still `> 1%` or borderline) |
| **What each option gives up** | Blocks a 10-user NAT office reloading tabs; causes `97/105` `429`s in `M-6` and `3` `atk-49/50/55` `429`s. | Still fails `M-6` `<= 1%` FP and `M-3 via-edge` `SLO-2` (`< 1%`) under single-IP burst scripts (honest trade-off: `L-5` tests capacity via `direct-api`!). | **Gives up fast-scraper edge blocking in `M-7`** (`60` GETs pass burst `120`), and **still** trips app `read=60/60s` on `M-6` (`~45` `429`s) AND leaves `M-3` borderline! | **Gives up single-IP scraping & flood protection** (`60` fast GETs extract `100%` of `M-7` unblocked!) AND still fails `M-6` `<= 1%` unless per-user `read` is also weakened past `105/60s` (unsafe!). |

## 4. Crucial Design Insight on `M-6` (`legitimate_count = 105` from 1 user & 1 IP in `< 1s`)
No safe per-user or per-IP rate limit designed for real abuse can simultaneously:
1. Block `60` instant GETs from `1` user / `1` IP (`M-7 fast_scraper`), **and**
2. Pass `105` instant GETs from `1` user / `1` IP in `< 1s` (`M-6` legitimate loop) with `<= 1%` `429`s!

**Recommendation (choose one before `P2c`):**
- **Keep Option A (`15r/s, burst=40` edge, `90/60s` user read, `20/60s` user write, `30` conn/IP)** — protects real users behind a small NAT office AND still stops `fast_scraper` (`~20/60` blocked at edge) without weakening security.
- **Evaluate `M-6` honestly with two explicit sub-metrics in a future versioned `evals/v2/`** (do **not** alter frozen `evals/v1/`):
  - `waf_false_positive_rate` (non-`429` rejections, e.g., `403` CRS blocks on legitimate traffic — currently **`0/105 = 0.0%`!**)
  - `rate_limit_429_rate` (single-IP burst hits — tracked separately so operators see the real difference between a WAF false positive and rate limiting!).
  - And pace `evals/v2/` legitimate requests realistically (e.g., `~2–5 r/s` across multiple user sessions) OR document the single-IP trade-off explicitly in `docs/SCORECARD.md`.
- Note: **Keep `M-3 via-edge` and `M-3 direct-api` separate per `docs/BRIEF.md` L-5** — `direct-api` verifies capacity; `via-edge` honestly reports edge `429` rejections under single-IP `50`-VU burst!
