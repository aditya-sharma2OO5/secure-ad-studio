# Attack Surface Map Draft (S-1, P0)

Status: **Draft v1 (P0, 2026-12-29)**. Planned routes, roles, stores, and exposure paths before P1 implementation. Updated in P2 to reflect exact implemented OpenAPI routes and verified against live traffic (S-9).

## 1. Domains / Origins & Exposed Ports
- **Public origin (local dev/eval):** `https://<host-loopback-or-local-alias>` served exclusively by the Edge reverse proxy (`owasp/modsecurity-crs` Nginx). Exact hostname comes from `APP_ORIGIN` (no `localhost` hardcoded in `frontend/src/`).
- **Published ports:** Edge HTTPS (and optional HTTP->HTTPS redirect) only.
- **Host loopback-only admin tools:** Grafana (auth required), Prometheus, Alertmanager (bound to `127.0.0.1`).
- **Internal-only (zero published ports):** FastAPI API, Redis, Celery worker, Outbox dispatcher, Reconciler, PostgreSQL, Garage S3.
- **Third-party integration (optional / test-key in local mode):** Cloudflare Turnstile `siteverify` API (outbound HTTPS with explicit timeout; test keys in local/CI provide no protection). Optional Cloudflare Terraform overlay deferred (ADR-0008).

## 2. Personas / Roles
| Persona | Authentication | Intended Capabilities | High-Value Abuse Targets |
|---|---|---|---|
| `anonymous` | None | View public landing/login/register, health probe (edge-safe), submit auth forms with bot challenge + rate limit | Credential stuffing, account enumeration, WAF bypass, scraping public demo content, uploading/generating without auth |
| `user` (e.g., User A / User B) | Opaque `HttpOnly` session cookie + `X-CSRF-Token` | Manage own profile, upload product image, submit/list/view/cancel own jobs, download own outputs via short-lived signed URL, view own credit balance/ledger | IDOR against other users (jobs, products, uploads, outputs), race/double-spend credit attacks, duplicate-submit glitches, prompt injection into generator, SVG/polyglot upload XSS, slow scraping, AI browser agent bulk automation |
| `admin` | Session cookie + `X-CSRF-Token` + `role='admin'` | View all users/jobs (paginated), inspect audit log, apply manual credit `adjustment` with mandatory reason | Privilege escalation from `user` to `admin`, unauthorized/unaudited balance tampering, CSRF against admin session |
| `worker` / `reconciler` | Internal Docker network + dedicated DB role (`sas_worker` / `sas_reconciler`) | Claim jobs, write outputs, capture/release credits, dispatch outbox, reconcile orphans | Stale-worker double-capture, secret leakage into generated artifact or logs, cross-tenant leakage via generator |
| `ci` | GitHub Actions `GITHUB_TOKEN` (least privilege) | Run lint, tests, scans, build, bundle gate | Secret exfiltration via untrusted PRs, compromised third-party action tags (e.g., GHSA-69fq-xp46-6x23) |

## 3. Planned API Surface (all relative `/api/...`)
| Method & Path | Role | State-Changing / CSRF | Credit / Sensitive Asset Impact | Key Controls |
|---|---|---|---|---|
| `GET /api/health/live` | public (edge/internal) | No | None (liveness only) | No DB/secret details returned |
| `GET /api/health/ready` | internal / edge probe | No | Dependency status only (minimal) | Generic status, no stack traces/URIs |
| `POST /api/auth/register` | anonymous | Yes (Origin check) | Account creation, FICTIONAL initial grant if enabled | Turnstile, rate limit, Argon2id, anti-enumeration |
| `POST /api/auth/login` | anonymous | Yes (Origin check) | Issues session cookie | Turnstile, IP + email throttling, constant-time generic error |
| `POST /api/auth/logout` | user/admin | Yes (CSRF) | Revokes session | Server-side revoke, clear cookie |
| `GET /api/auth/me` | user/admin | No | Returns own identity + CSRF token | Session lookup, no internal fields |
| `POST /api/products` | user/admin | Yes (CSRF) | Upload product image to private Garage | Size limit, magic-byte check, reject SVG, Pillow re-encode, random key |
| `GET /api/products` | user/admin | No | List own products (paginated) | RLS `sas_api`, owner filter |
| `POST /api/generate` | user/admin | Yes (CSRF + `Idempotency-Key`) | Atomic job + reserve + outbox tx | Idempotency body hash, balance lock, prompt template isolation |
| `GET /api/jobs` | user/admin | No | List own jobs (paginated) | RLS `sas_api` |
| `GET /api/jobs/{id}` | user/admin | No | Read single job status | Random UUID + RLS; non-owner gets `404` |
| `POST /api/jobs/{id}/cancel` | user/admin | Yes (CSRF) | Cancel queued job + release reservation | Conditional state update + fencing guard |
| `GET /api/jobs/{id}/output-url` | user/admin | No | Short-lived presigned Garage GET URL | Owner check (`404` otherwise), short TTL, not logged |
| `GET /api/credits` | user/admin | No | Own balance + paginated ledger history | RLS `sas_api`, read-only |
| `GET /api/admin/users` | admin | No | Paginated user listing | RBAC `admin` (`403` for non-admin), audited |
| `GET /api/admin/jobs` | admin | No | Paginated global job listing | RBAC `admin`, audited |
| `POST /api/admin/credits/adjust` | admin | Yes (CSRF) | Append `adjustment` ledger row | RBAC `admin`, mandatory reason, audit log, O-5 alert |
| `GET /api/admin/audit` | admin | No | Paginated audit log | RBAC `admin`, read-only |
| `GET /metrics` | internal only (blocked at edge!) | No | Operational/security counters | Never routed publicly through edge proxy |

## 4. Data Stores & Sensitive Files
- **PostgreSQL:** `users`, `sessions`, `products`, `jobs`, `idempotency_keys`, `outbox`, `credit_accounts`, `credit_ledger` (append-only), `audit_log` (append-only).
- **Redis:** Celery task broker + auth/API rate-limit counters (no long-term source of truth for jobs/credits).
- **Garage S3:** Private bucket with random upload keys (`uploads/<uuid>.<ext>`) and deterministic output keys (`outputs/<job_id>/video.mp4` or `.bin` labelled `SIMULATED`).
- **Secrets / IP:** `.env` (gitignored, never baked into images), `PROMPT_CANARY_TOKEN`, server-side prompt templates.

## 5. Key Question for WS6 Security Work (`docs/BRIEF.md` §1)
> *If an AI browser agent or an unauthorized user interacts with this application, what can they see, access and extract, how do we know, and which controls reduce that risk?*

P2/P3 answers this quantitatively via:
- `S-7` bundle/traffic/canary inspection
- `S-9` scripted browser exposure matrix (anonymous, User A, User B attacking A, admin)
- `S-10` fast and slow scraper tests on fictional demo content
- `S-11` prompt-injection tests
- `S-12` findings register with real before/after remediations
