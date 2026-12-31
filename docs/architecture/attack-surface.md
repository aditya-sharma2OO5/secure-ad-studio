# Attack Surface Map (S-1, v3 — P2b Hardened Build)

Status: **v3 (P2b, 2026-12-31, stack tag `p2b-dev`)** — verified against live OpenAPI schema (`19` operations across `18` paths), hardened `infra/edge/` (OWASP CRS v4.25.2 PL1 + `headers_more` + edge `limit_req`), `infra/compose.yml`, and `backend/app/main.py` per-user Redis limits.

## 1. Domains / Origins & Exposed Ports
- **Public origin (local dev/eval):** `APP_ORIGIN` (self-signed TLS `1.2/1.3`, HTTP/2) served exclusively by `edge` (`owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts@sha256:def19e39c624e83149691624d6e915858e0b30ce390acaaa513fa9f7228972e7`, UID `101`, `read_only: true`, `cap_drop: [ALL]`, `mem_limit: 512m`, `852` CRS PL1 rules + rule `900900` audit-log redaction). Zero `localhost` URLs in `frontend/src/` (`D-7` bundle gate).
- **Published ports:** `edge` (`EDGE_BIND_ADDRESS:EDGE_HTTPS_PORT -> 8443`) only.
- **Host loopback-only admin/observability tools:** Prometheus (`127.0.0.1:9090`, unauthenticated on loopback), Grafana (`127.0.0.1:3000`, auth required, anonymous disabled). Alertmanager is **not yet deployed** (P2b/P3).
- **Internal-only (zero published ports):** `api:8000`, `redis:6379` (AOF, `noeviction`), `worker:9101`, `dispatcher:9102`, `reconciler:9103`, `postgres:5432`, `garage:3900` (S3) / `garage:3903` (admin), `frontend:8080`.
- **Docker network segmentation:** `edge_net` (edge), `app_net` (`internal: true`: edge, frontend, api, redis), `data_net` (`internal: true`: api, worker, dispatcher, reconciler, postgres, redis, garage), `edge_backend_net` (`internal: true`: edge, garage), `obs_net` (prometheus, grafana, api, worker, dispatcher, reconciler, redis).
- **Third-party integration:** Cloudflare Turnstile `siteverify` API (outbound HTTPS with timeout). Current dev stack runs `TURNSTILE_MODE=bypass_non_prod` (`DEV-003`, zero bot protection; rejected in production). Optional Cloudflare Terraform overlay deferred (`ADR-0008`).

## 2. Personas / Roles
| Persona | Authentication | Intended Capabilities | High-Value Abuse Targets |
|---|---|---|---|
| `anonymous` | None | View SPA landing/login/register, liveness/readiness probes, submit auth forms | Credential stuffing, account enumeration, WAF-less injection probes, scraping public SPA pages, dotfile/sourcemap probing, unauth API/storage/metrics access |
| `user` (e.g., User A / User B) | `HttpOnly`, `Secure`, `SameSite=Lax` cookie (`sas_session`) + `X-CSRF-Token` | Manage own products, upload PNG/JPEG/WebP, submit/list/view/cancel own jobs, download own outputs via `60s` SigV4 signed URL, view own credits/ledger | Horizontal IDOR (User B vs User A products/jobs/outputs), vertical RBAC escalation (`/api/admin/*`), credit double-spend/race, duplicate submit, prompt injection, SVG/polyglot upload XSS, fast & slow API scraping, AI browser agent bulk automation |
| `admin` | Same session cookie + `X-CSRF-Token` + `role='admin'` | Paginated view of all users/jobs/audit log, manual credit `adjustment` with mandatory reason | Privilege escalation from `user` to `admin`, unaudited balance edits, CSRF against admin session |
| `worker` / `dispatcher` / `reconciler` | Internal Docker networks + dedicated DB roles (`sas_worker`, `sas_dispatcher`, `sas_reconciler`) | Claim jobs with fencing token, store outputs, capture/release credits, dispatch outbox, reconcile expired/stuck/orphan jobs & drift | Stale-worker double-capture, secret/canary leak into artifacts or logs, cross-tenant data leakage |
| `ci` | GitHub Actions `GITHUB_TOKEN` (least privilege) | Run fallback check + history `gitleaks` scan (full pipeline & image scan pending P2b) | Secret leak via PRs, compromised third-party actions (`GHSA-69fq-xp46-6x23`) |

## 3. Implemented API Surface (`19` OpenAPI Operations on `18` Paths, all relative `/api/...`)
| Method & Path | Role | State-Changing / CSRF | Current Rate Limit | Asset / Security Notes |
|---|---|---|---|---|
| `GET /metrics` | internal only (**edge returns `404`**) | No | None | Exposed only on `obs_net`; verified `404` via edge (`M-6` `atk-14`) |
| `GET /api/health/live` | public | No | Edge `10r/s b=20` | Returns `{"status":"ok"}` only |
| `GET /api/health/ready` | public (via edge) | No | Edge `10r/s b=20` | Returns `{status, db, redis, storage}` booleans only (`503` if degraded) |
| `POST /api/auth/register` | anonymous | Yes (`Origin`) | Edge `2r/s b=10` + App `20/60s` IP/email | Argon2id, anti-enumeration generic message, Turnstile bypassed in dev (`DEV-003`) |
| `POST /api/auth/login` | anonymous | Yes (`Origin`) | Edge `2r/s b=10` + App `20/60s` IP/email | Dummy Argon2id equalize, opaque cookie, Turnstile bypassed in dev (`DEV-003`) |
| `POST /api/auth/logout` | user/admin | Yes (CSRF + `Origin`) | Edge `10r/s b=20` | Server-side session revoke + cookie clear, audit-logged |
| `GET /api/auth/me` | user/admin | No | Edge `10r/s b=20` + App `90/60s` user | Own identity + `csrf_token` + `job_credit_cost` |
| `POST /api/products` | user/admin | Yes (CSRF + `Origin`) | Edge `10r/s b=20` + App `20/60s` user | `MAX_UPLOAD_BYTES=5 MiB`, Pillow re-encode, rejects SVG, random storage key, audit-logged |
| `GET /api/products` | user/admin | No | Edge `10r/s b=20` + App `90/60s` user | Own products (`limit <= 100`, `offset >= 0`), RLS `sas_api` |
| `POST /api/generate` | user/admin | Yes (CSRF + `Origin` + `Idempotency-Key`) | Edge `10r/s b=20` + App `20/60s` user (degraded allow on Redis outage per `J-4`) | Atomic job + reserve + outbox + idempotency tx; `failure_injection` blocked in prod |
| `GET /api/jobs` | user/admin | No | Edge `10r/s b=20` + App `90/60s` user | Own jobs (`limit <= 100`, `offset >= 0`), RLS `sas_api` |
| `GET /api/jobs/{job_id}` | user/admin | No | Edge `10r/s b=20` + App `90/60s` user | UUID path param + RLS; non-owner gets `404` |
| `POST /api/jobs/{job_id}/cancel` | user/admin | Yes (CSRF + `Origin`) | Edge `10r/s b=20` + App `20/60s` user | Conditional `state='queued'` update + fencing increment + release, audit-logged |
| `GET /api/jobs/{job_id}/output-url` | user/admin | No | Edge `10r/s b=20` + App `90/60s` user | Owner check (`404` otherwise), `60s` SigV4 URL signed by read-only `sas-download-ro` key (key ID is public in SigV4) |
| `GET /api/credits` | user/admin | No | Edge `10r/s b=20` + App `90/60s` user | Own balance + ledger (`limit <= 100`, `offset >= 0`), RLS `sas_api` |
| `GET /api/admin/users` | admin | No | Edge `10r/s b=20` + App `60/60s` admin | RBAC `admin` (`403` otherwise), `limit <= 200`, audit-logged |
| `GET /api/admin/jobs` | admin | No | Edge `10r/s b=20` + App `60/60s` admin | RBAC `admin`, `limit <= 200`, audit-logged |
| `POST /api/admin/credits/adjust` | admin | Yes (CSRF + `Origin`) | Edge `10r/s b=20` + App `60/60s` admin | RBAC `admin`, non-zero delta + reason `>= 5` chars, append-only ledger + audit log |
| `GET /api/admin/audit` | admin | No | Edge `10r/s b=20` + App `60/60s` admin | RBAC `admin`, `limit <= 200`, read-only |

### Edge-Only Routes (`infra/edge/nginx.conf`)
| Method & Path | Handling | Current Notes (`P2b`) |
|---|---|---|
| `GET /edge-health` | Edge-local `200 {"status":"ok"}` | Never touches upstream; single security header set, `Server` cleared |
| `GET /metrics` | Edge returns `404` | Blocks external scrape |
| `GET\|HEAD /storage-signed/<bucket>/<key>` | Narrow proxy to `http://garage:3900/` | `storage_zone` (`5r/s b=10`), root/bucket-root `403`, non-GET/HEAD `405`, strips `Cookie`/`Authorization`, `Cache-Control: private, no-store`, `Content-Disposition: attachment`, rule `900900` (`ctl:auditEngine=Off`) + `error_log crit` |
| Dotfiles, `.map`/`.bak`/`.env`, `//`, `../` | Edge returns `404` / `400` | Fixed `F-004` (`merge_slashes off;`, dotfile & extension blocks) |
| `GET /` (and SPA routes) | Proxies to `frontend:8080` SPA | `spa_zone` (`10r/s b=20`), single security headers, `style-src 'self'`, `COOP`/`CORP: same-origin` |

*Note: OpenAPI docs (`/docs`, `/redoc`) are disabled unconditionally; `/api/openapi.json` is disabled when `APP_ENV=production`.*

## 4. Data Stores, DB Roles & Sensitive Assets
- **PostgreSQL (`FORCE ROW LEVEL SECURITY`):** `users`, `sessions`, `products`, `jobs`, `idempotency_keys`, `outbox`, `credit_accounts`, `credit_ledger` (append-only), `audit_log` (append-only), `reconciler_events`.
- **Least-privilege DB roles:** `sas_migrator` (schema owner), `sas_api` (no table ownership, cannot bypass RLS, `SECURITY DEFINER` auth functions only), `sas_worker`, `sas_dispatcher`, `sas_reconciler` (`ADR-0004`).
- **Redis:** DB `0` = Celery broker (AOF, `noeviction`), DB `1` = auth rate-limit counters.
- **Garage S3:** Single private bucket (`sas-private-media`), two keys (`sas-app` `RWO` for internal put/head/health, `sas-download-ro` `R`-only for presigned GET URLs; SigV4 key ID is public), random upload keys (`uploads/<uuid>.<ext>`), deterministic output keys (`outputs/<job_id>/simulated-ad.json`, `SIMULATED: true`, `internal_template_digest` removed per `F-009`).
- **Secrets / IP:** `.env` (gitignored), `secrets/garage.toml`, `secrets/tls/server.{crt,key}`, `PROMPT_CANARY_TOKEN`, server-side prompt templates.

## 5. Key Question for WS6 Security Work (`docs/BRIEF.md` §1)
> *If an AI browser agent or an unauthorized user interacts with this application, what can they see, access and extract, how do we know, and which controls reduce that risk?*

Answered on the unhardened baseline in `P2a` by:
- `S-7` bundle, header, traffic, log, and canary inspection (`evidence/p2a/s7-bundle-traffic/`)
- `S-9` four-persona headless Chromium exposure matrix (`docs/security/exposure-matrix.md`, `evidence/p2a/s9-exposure-run3/`)
- `S-10` controlled fast, bulk, and slow scraping (`evidence/p2a/s10-scraping/`)
- `S-12` findings register (`docs/FINDINGS.md`)
