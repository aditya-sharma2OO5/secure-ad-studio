# Exposure Assessment Matrix (S-9 — Unhardened Baseline)

Captured **2026-12-31** against the unhardened build (`9f25971`) using real headless Chromium inside digest-pinned `mcr.microsoft.com/playwright/python:v1.58.0-noble@sha256:678457c4c323b981d8b4befc57b95366bb1bb6aa30057b1269f6b171e8d9975a` (`--network container:<edge_cid>` so browser `Origin` and TLS SAN matched `APP_ORIGIN` natively).

Primary evidence: [s9-exposure-run3/stdout.txt](../../evidence/p2a/s9-exposure-run3/stdout.txt) (prior runs `s9-exposure/` and `s9-exposure-run2/` preserved; `run2` confirmed mismatched `Origin` returns HTTP `403` on `/api/auth/login`). Supplementary evidence: [s7-bundle-traffic/stdout.txt](../../evidence/p2a/s7-bundle-traffic/stdout.txt), [s10-scraping/stdout.txt](../../evidence/p2a/s10-scraping/stdout.txt).

## 1. Persona × Asset Matrix

| Persona | Asset | Can See | Can Access | Can Extract (and how much) | Enforcing Control | Evidence |
|---|---|---|---|---|---|---|
| `anonymous` | SPA landing (`/`, CSS/JS) | Login/register UI (`268` DOM chars), relative `/api/...` routes | `200` | Static HTML/JS/CSS (`index.html` `412` B; zero secrets, zero `.map`, zero canary) | `D-7` bundle gate, Nginx static serve | `evidence/p2a/s9-exposure-run3/`, `evidence/p2a/s7-bundle-traffic/` |
| `anonymous` | Health endpoints (`/api/health/live`, `/api/health/ready`) | Liveness `ok` (`15` B) & boolean `{db, redis, storage}` (`56` B) | `200` | Service availability booleans only (no versions, URIs, or secrets) | Minimal JSON response schema | `evidence/p2a/s9-exposure-run3/` |
| `anonymous` | Protected APIs (`me`, `products`, `jobs`, `job/{id}`, `output-url`, `credits`, `/api/admin/*`) | Nothing | `401` (`36` B generic JSON) | `0` bytes of user/tenant data | `get_current_user` session check + `FORCE RLS` fail-closed | `evidence/p2a/s9-exposure-run3/` |
| `anonymous` | Internal `/metrics` | Nothing | `404` (`548` B Nginx HTML) | `0` metrics | `location = /metrics { return 404; }` in `edge` | `evidence/p2a/s9-exposure-run3/` |
| `anonymous` | Storage root & unsigned key (`/storage-signed/...`) | Nothing | `403` (Nginx HTML root/bucket, Garage XML key) | `0` object listings or bytes | Edge root `403` + Garage SigV4 auth + non-GET/HEAD `405` | `evidence/p2a/s9-exposure-run3/` |
| `anonymous` | Dotfile / sourcemap probes (`/.env`, `/.git/config`, `/assets/index.js.map`) | SPA `index.html` (`412` B, `200 text/html`) | `200` (SPA fallback, **F-004**) | `0` real secrets or source maps (confusing `200` status only) | None yet at edge (scheduled P2b) | `evidence/p2a/s9-exposure-run3/` |
| `anonymous` | Browser storage (`document.cookie`, `localStorage`, `sessionStorage`) | Empty | Empty | `0` items | No client-side tokens stored | `evidence/p2a/s9-exposure-run3/` |
| `user_a` (owner) | Own session cookie (`sas_session`) | Browser sends cookie automatically; **`document.cookie` is empty** | N/A (`HttpOnly`) | `0` bytes readable by JS; flags `HttpOnly`, `Secure`, `SameSite=Lax` | Cookie attributes (`S-2`) | `evidence/p2a/s9-exposure-run3/`, `evidence/p2a/s7-bundle-traffic/` |
| `user_a` (owner) | Own UI, products, jobs, credits/ledger | Own data only (`927` DOM chars; `0` canary) | `200` | **All** own rows via pagination (`limit <= 100`/req; unthrottled — **F-002**) | `sas_api` RLS + `user_id` predicate | `evidence/p2a/s9-exposure-run3/`, `evidence/p2a/s10-scraping/` |
| `user_a` (owner) | Own output download URL & file | `60s` SigV4 URL (**contains `GARAGE_S3_ACCESS_KEY_ID` — F-003**) + `SIMULATED` JSON manifest (`311` B) | `200` | Full own artifact (`Cache-Control: private, no-store`, `Content-Disposition: attachment`); `0` canary | Owner check + `60s` SigV4 TTL | `evidence/p2a/s9-exposure-run3/`, `evidence/p2a/s7-bundle-traffic/` |
| `user_a` (owner) | Admin endpoints (`/api/admin/users`, `jobs`, `audit`) | Nothing | `403` (`22` B) | `0` bytes | `require_admin` RBAC | `evidence/p2a/s9-exposure-run3/` |
| `user_b_vs_a` | Own lists (`/api/products`, `/api/jobs`) | Empty `[]` (`2` B) | `200` | `0` User A items | `FORCE RLS` (`sas_api`) | `evidence/p2a/s9-exposure-run3/` |
| `user_b_vs_a` | User A's job, output-url, cancel, generate-with-A-product | Nothing | **`404`** on all 4 | `0` bytes (existence not disclosed) | Owner filter + `FORCE RLS` | `evidence/p2a/s9-exposure-run3/` |
| `user_b_vs_a` | Tampered signed download URL for User A | Nothing | **`403`** | `0` bytes | Garage SigV4 verification | `evidence/p2a/s9-exposure-run3/` |
| `user_b_vs_a` | Admin endpoints (`/api/admin/*`) | Nothing | **`403`** (`22` B) | `0` bytes | `require_admin` RBAC | `evidence/p2a/s9-exposure-run3/` |
| `admin` (ref) | `/api/admin/users`, `/api/admin/jobs`, `/api/admin/audit` | Paginated tenant emails, roles, balances, job states, `fencing_token`, audit entries (`limit <= 200`) | `200` | All tenant operational rows via pagination; **`password_hash`, `token_hash`, `csrf_token` NOT exposed** | `require_admin` RBAC + audit log on reads/adjusts | `evidence/p2a/s9-exposure-run3/` |

## 2. Answering the Core Question (`docs/BRIEF.md` §1)

- **Anonymous or unauthenticated user:** Cannot read any user data, files, jobs, credits, metrics, or secrets. Can see public SPA JS routes (`/api/...`), boolean health readiness, and gets confusing `200 text/html` SPA fallback pages on dotfile/sourcemap probes (**F-004**).
- **Authenticated attacker (User B vs User A):** Cannot read, cancel, download, or reference User A's products, jobs, outputs, or credit ledger (`404` / `403`). Cannot reach admin endpoints (`403`). Can see `GARAGE_S3_ACCESS_KEY_ID` inside *own* presigned download URLs (**F-003**, shared key identifier — not secret key).
- **Logged-in AI browser agent (or authorized user):** **Can see, read, and extract 100% of what its own logged-in persona is authorized to access**, and on this unhardened baseline can scrape both API endpoints and SPA pages at high speed **or** slowly with zero `429` blocks and zero alerts (**F-002**, `KL-07`). `robots.txt`, WAF, and Turnstile cannot stop an authorized session from reading its own data.
