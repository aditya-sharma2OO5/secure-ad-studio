# System Architecture Draft (P0)

Status: **Draft v1 (P0, 2026-12-29)**. Editable Mermaid source; PNG export scheduled for P4 (`docs/BRIEF.md` §10).

## 1. Architecture and Trust-Boundary Diagram

```mermaid
flowchart TB
    subgraph TB0["TB-0: Untrusted External / Browser Zone"]
        USER["Browser User / AI Browser Agent (FICTIONAL)"]
        SYNTH["Synthetic Browser Journey (Playwright, outside-in)"]
        ADMIN_BR["Admin Browser (Host Loopback Access Only)"]
    end

    subgraph TB1["TB-1: Edge Security Zone (edge_net; only published ports)"]
        EDGE["Edge Reverse Proxy + TLS + OWASP CRS Nginx WAF\n(Security headers, rate limits, body limit, static SPA)"]
    end

    subgraph TB2["TB-2: Application Zone (app_net, internal)"]
        API["FastAPI API\n(Auth, Argon2id, Sessions, CSRF, RBAC,\nValidation, Signed URLs, Audit Log)"]
        ADMIN_UI["Admin API Routes\n(Role-gated, audited adjustments)"]
    end

    subgraph TB3["TB-3: Private Services Zone (internal, no published ports)"]
        BIZ["Domain Logic & Prompt Templates\n(Server-side only; PROMPT_CANARY_TOKEN)"]
        DISP["Outbox Dispatcher\n(FOR UPDATE SKIP LOCKED)"]
        REDIS["Redis Queue Broker\n(AOF persistence, noeviction, auth)"]
        WORKER["Celery Worker\n(acks_late, prefetch=1, reject_on_worker_loss,\nSimulator behind generator interface)"]
        RECON["Scheduled Reconciler\n(Expired leases, stuck outbox,\norphan reservations, ledger drift)"]
    end

    subgraph TB4["TB-4: Data Layer (data_net, internal, no published ports)"]
        PG[("PostgreSQL\n(Forced RLS; roles: sas_migrator,\nsas_api, sas_worker, sas_reconciler;\nappend-only credit_ledger & audit_log)")]
        GARAGE[("Garage S3 Storage\n(Private bucket, single node,\nno anonymous read or listing)")]
    end

    subgraph TB5["TB-5: Observability & Audit Zone (obs_net, loopback-only UIs)"]
        PROM["Prometheus\n(Metrics scrape & rule eval)"]
        AM["Alertmanager\n(Ops & security alert routing)"]
        GRAF["Grafana\n(Auth required, host loopback bind only)"]
        LOGS["Structured JSON Logs\n(request_id + job_id, PII/secret redacted)"]
    end

    subgraph TB6["TB-6: CI/CD Supply-Chain Zone (GitHub Actions)"]
        CI["GitHub Actions\n(SHA-pinned, least-privilege,\nno secrets on untrusted PRs)"]
        SCANS["Scans & Gates\n(gitleaks, check_no_fallbacks, lint/types/tests,\npip-audit, npm audit, OSV-Scanner, Grype,\nbundle gate, RLS isolation, approval)"]
        REG["Image Build Once\n(Tag by commit SHA, promote)"]
    end

    USER -->|"HTTPS same-origin (/ and /api/...)"| EDGE
    SYNTH -->|"HTTPS outside-in journey"| EDGE
    ADMIN_BR -->|"HTTPS + admin session + CSRF"| EDGE
    ADMIN_BR -.->|"127.0.0.1 loopback only + auth"| GRAF

    EDGE -->|"HTTP internal /api/..."| API
    EDGE -->|"HTTP internal /api/admin/..."| ADMIN_UI

    API --> BIZ
    ADMIN_UI --> BIZ
    API -->|"sas_api (FORCE RLS, tx-local uid)"| PG
    ADMIN_UI -->|"sas_api (admin role policy + audit)"| PG
    API -->|"Put re-encoded upload / HEAD / presign"| GARAGE
    API -->|"Login/rate-limit counters"| REDIS

    DISP -->|"sas_reconciler"| PG
    DISP -->|"Publish task ID"| REDIS
    REDIS -->|"Deliver task"| WORKER
    WORKER -->|"sas_worker (lease + fencing token)"| PG
    WORKER -->|"Write deterministic output + HEAD verify"| GARAGE
    RECON -->|"sas_reconciler"| PG
    RECON -->|"Re-publish missed tasks"| REDIS

    API --> LOGS
    WORKER --> LOGS
    DISP --> LOGS
    RECON --> LOGS
    EDGE --> LOGS

    API -.->|"metrics"| PROM
    WORKER -.->|"metrics"| PROM
    RECON -.->|"metrics"| PROM
    SYNTH -.->|"journey result metric"| PROM
    PROM --> AM
    PROM --> GRAF

    CI --> SCANS --> REG
    REG -.->|"ops.py deploy (preflight, migrate, readiness, journey, auto-rollback)"| EDGE
```

## 2. Network Segmentation (`docs/BRIEF.md` §5)

| Network | Internal Only | Attached Services | Host Port Binding |
|---|---|---|---|
| `edge_net` | No (ingress) | Edge proxy, API | Edge publishes HTTPS port (and optional HTTP redirect to HTTPS) on host |
| `app_net` | Yes | Edge, API, Redis, Observability scrapers (read-only metrics) | None |
| `data_net` | Yes | API, Worker, Dispatcher, Reconciler, PostgreSQL, Garage | None |
| `obs_net` | Yes | Prometheus, Alertmanager, Grafana, synthetic runner | Grafana / Alertmanager / Prometheus bound to `127.0.0.1` only (auth required on Grafana) |

## 3. Core Data Flows

### 3.1 Job Submission & Credit Capture (Single Transactional Path)
1. Client sends `POST /api/generate` with session cookie, `X-CSRF-Token`, `Origin`, and required `Idempotency-Key`.
2. API validates input, enforces RBAC and rate limits, and enters a single PostgreSQL transaction as `sas_api` with `set_config('app.current_user_id', ..., true)`.
3. Transaction checks idempotency key (same key + canonical body hash -> return existing job; different hash -> `409`), atomically reserves credits (`credit_accounts` row lock + `CHECK (available_balance >= 0)` + `credit_ledger` `reserve` row), inserts `jobs` row (`queued`), and inserts `outbox` row. Returns `202 Accepted`.
4. Dispatcher polls `outbox` with `FOR UPDATE SKIP LOCKED`, publishes task ID to Celery/Redis, records `published_at`.
5. Worker claims job via conditional update (`queued -> running`, increments `fencing_token`, sets `lease_expires_at`). Runs deterministic simulator (30–90 s, zero secrets, untrusted prompt isolated from system template).
6. Worker uploads output to deterministic Garage key, performs `HEAD` check verifying persistence, then commits `state = 'succeeded'` + `credit_ledger` `capture` row guarded by `WHERE id = :id AND state = 'running' AND fencing_token = :tok`.
7. On non-retryable or exhausted failure, worker commits `state = 'failed'` + `credit_ledger` `release` row guarded by the same fencing predicate.

### 3.2 Output Download
- Client requests `GET /api/jobs/{id}/output-url`. API verifies session + ownership under RLS (non-owners receive `404`), then returns a short-lived presigned Garage URL (TTL from required env `SIGNED_URL_TTL_SECONDS`).

*Note: Single-host deployment has no high availability; see `docs/KNOWN_LIMITATIONS.md` KL-01.*
