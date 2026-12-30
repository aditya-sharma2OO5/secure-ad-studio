# secure-ad-studio

Reliable and security-hardened AI ad-video studio (single-host reference architecture, **Phase 1a: core application, jobs, credits, RLS & Compose stack**).

> **Status:** P1a runnable stack is implemented and smoke-verified (FastAPI API, PostgreSQL with FORCE RLS & 5 roles, Redis AOF + Celery worker/dispatcher/reconciler, Garage private S3 with edge-proxied signed URLs, React/Vite SPA using relative `/api/...` paths only). OWASP CRS WAF, Prometheus/Alertmanager/Grafana, k6 load testing, and eval runner follow in **P1b–P4**.

## Quick Start (One Command From Clean Clone, D-1)
```powershell
# Windows PowerShell (requires Docker Desktop + Python 3.12 .venv)
.\.venv\Scripts\python.exe scripts/ops.py up --bootstrap-local
```
Open `https://127.0.0.1:8443` (local self-signed TLS cert generated under gitignored `secrets/tls/`). Seeded FICTIONAL accounts are written into gitignored `.env` (`SEED_ADMIN_EMAIL` / `SYNTHETIC_USER_EMAIL`).

Stop without deleting volumes:
```powershell
.\.venv\Scripts\python.exe scripts/ops.py down
```

## Key Documents
- Standing instructions: [AGENTS.md](AGENTS.md)
- Build specification: [docs/BRIEF.md](docs/BRIEF.md)
- Phase plan & requirement mapping: [docs/PHASE_PLAN.md](docs/PHASE_PLAN.md)
- Assumptions: [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md)
- Deviations: [docs/DEVIATIONS.md](docs/DEVIATIONS.md)
- SLOs & pre-run load profiles: [docs/SLO.md](docs/SLO.md)
- Architecture & trust boundaries: [docs/architecture/system-architecture.md](docs/architecture/system-architecture.md), [docs/architecture/trust-boundaries.md](docs/architecture/trust-boundaries.md)
- Attack surface draft: [docs/architecture/attack-surface.md](docs/architecture/attack-surface.md)
- CI blocking/warning policy: [docs/CI_POLICY.md](docs/CI_POLICY.md)
- Known limitations: [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)
- AI assistance disclosure: [docs/AI_USAGE.md](docs/AI_USAGE.md)
- Pre-run eval suite (`v1`): [evals/README.md](evals/README.md), [evals/v1/suite.json](evals/v1/suite.json)
- Evidence index: [evidence/INDEX.md](evidence/INDEX.md)

## Currently Implemented CLI Commands (P0 + P1a)
```text
python scripts/ops.py check-tools
python scripts/ops.py check-no-fallbacks
python scripts/ops.py check-frozen   # verifies LF-normalized SHA-256 against scripts/frozen_baseline.json
python scripts/ops.py init-local     # generates gitignored .env, secrets/garage.toml, and local TLS cert
python scripts/ops.py build          # builds backend, frontend, edge images + runs D-7 bundle gate
python scripts/ops.py up --bootstrap-local
python scripts/ops.py deploy --tag <tag> --previous-tag <prev>
python scripts/ops.py rollback --to-tag <prev>
python scripts/ops.py down           # stops containers without removing volumes
python scripts/ops.py evidence --out-dir outputs/example --timeout 60 -- python scripts/check_no_fallbacks.py .
```

## Notes
- All users, data, and incidents in this repository are **FICTIONAL**.
- The video generator will be a deterministic **SIMULATED** adapter (outputs explicitly labelled `SIMULATED`).
- Human-owned files (`AGENTS.md`, `CLAUDE.md`, `docs/BRIEF.md`, `FROZEN_FILES.txt`, `scripts/check_no_fallbacks.py`, `tests/fallback_allowlist.txt`) are edited only by the human.
