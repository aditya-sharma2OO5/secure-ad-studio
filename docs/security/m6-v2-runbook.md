# `M-6` Evaluation Suite `v2` Runbook (Dual-Commit Comparison)

Status: **Run against `ef10fb5cc3a0` (`PASS 55/55`) and `a9f624f7852a` (`FAIL 51/55`) on 2027-01-01; section 2 updated in `P2b-FE` to match what worked on `a9f624f7852a`.** Do not edit `evals/v1/` or `security/m6_corpus.json`. Both runs use the **exact same runner** (`scripts/eval_m6_v2.py` from your main repo) and the **exact same suite files** (`evals/v2/`).

## Estimated Duration

- **Per commit:** **~`10–13 min` ESTIMATE** (assumes local loopback RTT `~2–10ms` and real `30–90s` simulator):
  - Pre-setup (`12` accounts × `2` auth calls at `3.5s`): `~84s`
  - `4` × `62s` fixed-window settle pauses: `~248s`
  - `55` attacks (paced): `~55–65s`
  - Set `a` (`content`, `112` requests + optional simulator finish wait): `~115–160s`
  - Set `b` (`shared_address`, `10` users × `55` reqs, `0.30s` stagger): `~55s`
  - Set `c` (`burst`, `105` immediate GETs): `~3–5s`
- Note: Set `a` (`2` jobs) + Set `b` (`10` jobs) enqueue **`12` real simulator jobs** per run; at worker concurrency `2`, those drain naturally in `~6 min` after the script completes.

## 1. Rebuild and Run `v2` on Current `HEAD` (Leaves Data & Volumes Untouched)

Run from the main repo root (`secure-ad-studio`) after committing `P2b-V2-FIX`:

### 1a. Build and force-recreate app/edge containers for current `HEAD`

`eval_m6_v2.py` refuses to run unless all 6 running app/edge containers match the exact image tag and ID of `--target-repo`'s `HEAD`.

```powershell
$headTag = (git rev-parse --short=12 HEAD).Trim()
.\.venv\Scripts\python.exe scripts/ops.py build --env-file .env --tag $headTag
$env:IMAGE_TAG = $headTag
docker compose -f infra/compose.yml --env-file .env up -d --no-build --force-recreate api worker dispatcher reconciler frontend edge
Remove-Item Env:IMAGE_TAG -ErrorAction SilentlyContinue
```

Wait until `https://127.0.0.1:8443/api/health/ready` returns `200` (`"status":"ready"`).

### 1b. Run `v2` against current `HEAD`

```powershell
.\.venv\Scripts\python.exe scripts/ops.py evidence --sanitize --timeout 1800 --out-dir outputs/m6-v2-head-wrapper -- `
  .\.venv\Scripts\python.exe scripts/eval_m6_v2.py `
  --env-file .env `
  --compose-project secure-ad-studio `
  --target-repo . `
  --edge-log-container secure-ad-studio-edge-1 `
  --rebuild-scorecard
```

## 2. Run `v2` on `a9f624f7852a` (Isolated Worktree, Compose Project, and Volumes)

This leaves your main working tree and existing database/Redis/Garage volumes **completely untouched**. Stopping the main stack avoids host port conflicts (`8443`, `9090`, `3000`) while `a9f624f7852a`'s own `ops.py up` runs (including single-node Garage initialization via `init_garage_single_node`, migrations, and seed data).

### 2a. Stop the main stack and create a detached worktree + isolated `.env` + TLS cert copy

```powershell
docker compose -f infra/compose.yml --env-file .env stop
git worktree add --detach ..\sas-v2-a9f624f7852a a9f624f7852a
Copy-Item .env ..\sas-v2-a9f624f7852a\.env
New-Item -ItemType Directory -Force -Path ..\sas-v2-a9f624f7852a\secrets\tls | Out-Null
Copy-Item secrets\tls\server.crt, secrets\tls\server.key ..\sas-v2-a9f624f7852a\secrets\tls\
```

*(Optional port isolation: if you prefer port `8444` instead of reusing `8443` while the main stack is stopped, replace `EDGE_HTTPS_PORT` and `APP_ORIGIN` in `..\sas-v2-a9f624f7852a\.env` and pass `--base-url https://127.0.0.1:8444 --ca-cert ..\sas-v2-a9f624f7852a\secrets\tls\server.crt` to `eval_m6_v2.py`.)*

### 2b. Set `COMPOSE_PROJECT_NAME=sas-v2-old` and `IMAGE_TAG`, then run `a9f624f7852a`'s own `ops.py up`

Running `a9f624f7852a`'s own `ops.py up` ensures Garage is initialized (`init_garage_single_node`), migrations/seed run, and the `sas-backend`/`sas-frontend`/`sas-edge` images are built and started under the isolated `sas-v2-old` project and volumes:

```powershell
$env:COMPOSE_PROJECT_NAME = "sas-v2-old"
$env:IMAGE_TAG = "a9f624f7852a"
Push-Location ..\sas-v2-a9f624f7852a
try {
  ..\secure-ad-studio\.venv\Scripts\python.exe scripts/ops.py up --env-file .env --tag a9f624f7852a
} finally {
  Pop-Location
}
```

Wait until `https://127.0.0.1:8443/api/health/ready` (or `:8444` if overridden) returns `200` (`"status":"ready"`).

### 2c. Run the exact same `eval_m6_v2.py` runner from the main repo against `sas-v2-old`

```powershell
.\.venv\Scripts\python.exe scripts/ops.py evidence --sanitize --timeout 3600 --out-dir outputs/m6-v2-old-wrapper -- `
  .\.venv\Scripts\python.exe scripts/eval_m6_v2.py `
  --env-file ..\sas-v2-a9f624f7852a\.env `
  --compose-project sas-v2-old `
  --target-repo ..\sas-v2-a9f624f7852a `
  --edge-log-container sas-v2-old-edge-1 `
  --rebuild-scorecard
```

### 2d. Stop `sas-v2-old`, clear env vars, and restore the main stack

```powershell
docker compose -p sas-v2-old -f ..\sas-v2-a9f624f7852a\infra\compose.yml --env-file ..\sas-v2-a9f624f7852a\.env stop
Remove-Item Env:COMPOSE_PROJECT_NAME -ErrorAction SilentlyContinue
Remove-Item Env:IMAGE_TAG -ErrorAction SilentlyContinue
docker compose -f infra/compose.yml --env-file .env up -d
# Only when you are finished inspecting and want to remove the temporary worktree:
# git worktree remove ..\sas-v2-a9f624f7852a
```

Wait until the main stack's `https://127.0.0.1:8443/api/health/ready` returns `200` (`"status":"ready"`).

## 3. Known Environment Differences Between `a9f624f7852a` and Current `HEAD`

| Area | `a9f624f7852a` (unhardened baseline) | Current `HEAD` (`f43b5108ac28` images until rebuilt) |
|---|---|---|
| **Edge image & WAF** | Unhardened Nginx without ModSecurity/CRS (`infra/edge/Dockerfile`, `nginx.conf`). | `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` (`nginx/1.30.8`, `ModSecurity-nginx v1.0.4`, PL1 + rule `900900`). |
| **Edge rate & conn limits** | None (`limit_req` / `limit_conn` absent). | `conn_per_ip=30`, `spa_zone=10r/s b=20`, `api_health_zone=10r/s b=20`, `api_auth_zone=2r/s b=10`, `api_data_zone=10r/s b=20`, `storage_zone=5r/s b=10`. |
| **Edge path & header rules** | No dotfile/sourcemap/traversal `return 400/404` blocks; `security-headers.conf` differs. | `//` and `../`/`%2e%2e`/`%5c` -> `400`; dotfiles & `.map/.bak/.old/.swp/.sql/.ini/.env` -> `404`; single headers, `Server` cleared, `COOP`/`CORP: same-origin`, `style-src 'self'`. |
| **Edge memory limit** | `256m` (`infra/compose.yml:430` before diff). | `512m` (`infra/compose.yml:433`). |
| **App rate limiters** | Auth only (`LOGIN_RATE_LIMIT_PER_WINDOW=20/60s` per IP/email). | Auth `20/60s` + per-user `read=90/60s`, `write=20/60s`, `admin=60/60s` (`API_RATE_WINDOW_SECONDS=60`). |
| **Garage download key** | Uses `GARAGE_S3_ACCESS_KEY_ID` (no `GARAGE_DOWNLOAD_*` keys). | Uses distinct read-only `GARAGE_DOWNLOAD_ACCESS_KEY_ID` (`sas-download-ro`). Extra keys in copied `.env` are ignored by `a9f624f7852a`'s `Settings(extra="ignore")`. |
| **Compose project / port / volumes** | `-p sas-v2-old`, `https://127.0.0.1:8443` (with main stack stopped; `:8444` optional), fresh isolated DB/Redis/Garage volumes, initialized by `a9f624f7852a`'s `ops.py up`. | `secure-ad-studio`, `https://127.0.0.1:8443`, existing persistent volumes, Prometheus & Grafana running (CPU/RAM load slightly higher). |
| **Edge access log format** | `json_safe` exists at `a9f624f7852a` (marker framing works identically). No ModSecurity audit lines exist on `a9f624f7852a`, so app `403`s match via `upstream_status: "403"` and any unattributed `403`/`429` marks `attribution.complete=false`. | `json_safe` access log + ModSecurity JSON audit log (`AHZ`), attributing `crs_block` vs `other_403` and `edge_429` vs `app_429`. |
| **DB/Redis state** | Fresh empty DB (only `seed` + the `14` `v2` users). | Existing DB history (prior eval/test users & jobs), though `v2` creates `14` fresh isolated users. |
