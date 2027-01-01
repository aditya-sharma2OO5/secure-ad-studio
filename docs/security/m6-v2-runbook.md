# `M-6` Evaluation Suite `v2` Runbook (Dual-Commit Comparison)

Status: **Prepared in `P2b-V2` / `P2b-V2-FIX` — NOT YET RUN.** Do not edit `evals/v1/` or `security/m6_corpus.json`. Both runs use the **exact same runner** (`scripts/eval_m6_v2.py` from your main repo) and the **exact same suite files** (`evals/v2/`).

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

This leaves your main working tree, running `secure-ad-studio` containers, and existing database/Redis/Garage volumes **completely untouched**.

### 2a. Create a detached worktree + isolated `.env` + self-signed TLS cert copy

```powershell
git worktree add --detach ..\sas-v2-a9f624f7852a a9f624f7852a
Copy-Item .env ..\sas-v2-a9f624f7852a\.env
New-Item -ItemType Directory -Force -Path ..\sas-v2-a9f624f7852a\secrets\tls | Out-Null
Copy-Item secrets\tls\server.crt, secrets\tls\server.key ..\sas-v2-a9f624f7852a\secrets\tls\
```

Update `..\sas-v2-a9f624f7852a\.env` so the isolated stack listens on port `8444` (leaving `8443` untouched):

```powershell
(Get-Content ..\sas-v2-a9f624f7852a\.env) `
  -replace '^EDGE_HTTPS_PORT=.*', 'EDGE_HTTPS_PORT=8444' `
  -replace '^APP_ORIGIN=.*', 'APP_ORIGIN=https://127.0.0.1:8444' |
  Set-Content ..\sas-v2-a9f624f7852a\.env -Encoding utf8
```

### 2b. Build and start `a9f624f7852a` under `-p sas-v2-old` (excluding Prometheus/Grafana)

`prometheus` (`127.0.0.1:9090`) and `grafana` (`127.0.0.1:3000`) hardcode host ports on both commits, and `M-6` `v2` does not need them. Starting only the app/data/edge services avoids port conflicts:

```powershell
$env:IMAGE_TAG = "a9f624f7852a"
docker compose -p sas-v2-old -f ..\sas-v2-a9f624f7852a\infra\compose.yml --env-file ..\sas-v2-a9f624f7852a\.env build api frontend edge
docker compose -p sas-v2-old -f ..\sas-v2-a9f624f7852a\infra\compose.yml --env-file ..\sas-v2-a9f624f7852a\.env up -d postgres redis garage migrate seed api worker dispatcher reconciler frontend edge
```

Wait until `https://127.0.0.1:8444/api/health/ready` returns `200` (`"status":"ready"`).

### 2c. Run the exact same `eval_m6_v2.py` runner from the main repo against `sas-v2-old`

```powershell
.\.venv\Scripts\python.exe scripts/ops.py evidence --sanitize --timeout 1800 --out-dir outputs/m6-v2-a9f624f7852a-wrapper -- `
  .\.venv\Scripts\python.exe scripts/eval_m6_v2.py `
  --env-file ..\sas-v2-a9f624f7852a\.env `
  --compose-project sas-v2-old `
  --target-repo ..\sas-v2-a9f624f7852a `
  --base-url https://127.0.0.1:8444 `
  --ca-cert ..\sas-v2-a9f624f7852a\secrets\tls\server.crt `
  --edge-log-container sas-v2-old-edge-1 `
  --rebuild-scorecard
```

### 2d. Stop the temporary stack and clear `$env:IMAGE_TAG`

```powershell
docker compose -p sas-v2-old -f ..\sas-v2-a9f624f7852a\infra\compose.yml --env-file ..\sas-v2-a9f624f7852a\.env stop
Remove-Item Env:IMAGE_TAG -ErrorAction SilentlyContinue
# Only when you are finished inspecting and want to remove the temporary worktree:
# git worktree remove ..\sas-v2-a9f624f7852a
```

## 3. Known Environment Differences Between `a9f624f7852a` and Current `HEAD`

| Area | `a9f624f7852a` (unhardened baseline) | Current `HEAD` (`f43b5108ac28` images until rebuilt) |
|---|---|---|
| **Edge image & WAF** | Unhardened Nginx without ModSecurity/CRS (`infra/edge/Dockerfile`, `nginx.conf`). | `owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts` (`nginx/1.30.8`, `ModSecurity-nginx v1.0.4`, PL1 + rule `900900`). |
| **Edge rate & conn limits** | None (`limit_req` / `limit_conn` absent). | `conn_per_ip=30`, `spa_zone=10r/s b=20`, `api_health_zone=10r/s b=20`, `api_auth_zone=2r/s b=10`, `api_data_zone=10r/s b=20`, `storage_zone=5r/s b=10`. |
| **Edge path & header rules** | No dotfile/sourcemap/traversal `return 400/404` blocks; `security-headers.conf` differs. | `//` and `../`/`%2e%2e`/`%5c` -> `400`; dotfiles & `.map/.bak/.old/.swp/.sql/.ini/.env` -> `404`; single headers, `Server` cleared, `COOP`/`CORP: same-origin`, `style-src 'self'`. |
| **Edge memory limit** | `256m` (`infra/compose.yml:430` before diff). | `512m` (`infra/compose.yml:433`). |
| **App rate limiters** | Auth only (`LOGIN_RATE_LIMIT_PER_WINDOW=20/60s` per IP/email). | Auth `20/60s` + per-user `read=90/60s`, `write=20/60s`, `admin=60/60s` (`API_RATE_WINDOW_SECONDS=60`). |
| **Garage download key** | Uses `GARAGE_S3_ACCESS_KEY_ID` (no `GARAGE_DOWNLOAD_*` keys). | Uses distinct read-only `GARAGE_DOWNLOAD_ACCESS_KEY_ID` (`sas-download-ro`). Extra keys in copied `.env` are ignored by `a9f624f7852a`'s `Settings(extra="ignore")`. |
| **Compose project / port / volumes** | `-p sas-v2-old`, `https://127.0.0.1:8444`, fresh isolated DB/Redis/Garage volumes, no Prometheus/Grafana. | `secure-ad-studio`, `https://127.0.0.1:8443`, existing persistent volumes, Prometheus & Grafana running (CPU/RAM load slightly higher). |
| **Edge access log format** | `json_safe` exists at `a9f624f7852a` (marker framing works identically). No ModSecurity audit lines exist on `a9f624f7852a`, so app `403`s match via `upstream_status: "403"` and any unattributed `403`/`429` marks `attribution.complete=false`. | `json_safe` access log + ModSecurity JSON audit log (`AHZ`), attributing `crs_block` vs `other_403` and `edge_429` vs `app_429`. |
| **DB/Redis state** | Fresh empty DB (only `seed` + the `14` `v2` users). | Existing DB history (prior eval/test users & jobs), though `v2` creates `14` fresh isolated users. |
