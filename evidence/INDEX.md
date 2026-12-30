# Evidence Index

Every invariant and requirement ID from `docs/BRIEF.md` is marked `PASS`, `FAIL`, `PARTIAL`, or `NOT DONE` here. **Every evidence path below cites committed repository files only** (no gitignored `outputs/` paths). Raw working logs stay under gitignored `outputs/`.

Status at **P1b gate (2026-12-30)**: aged dev dependencies re-locked (`>= 14` days old), Prometheus + Grafana dashboard + O-1 metrics live, `ops.py eval` runner and k6 scripts built and smoke-tested (`SMOKE`, excluded from results), images tagged by `HEAD` SHA `82e16a97e5e2`. **No measured eval or load runs yet.**

| ID | Category | Status | Evidence Path | Notes |
|---|---|---|---|---|
| INV-1..INV-6 | System invariants (P1a SQL + J-11) | PASS (dev stack; re-run at baseline) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/lease-renewal/` | Re-run against final P1b commit during baseline |
| INV-7, INV-8 | Secret/IP & failing-release gates | NOT DONE | `evidence/p1a-fix/build/`, `evidence/p1a-fix/d5-drill-auto-rollback/` | Bundle gate and D-5 DRILL auto-rollback passed; full S-7 traffic/DOM inspection pending P2 |
| J-1..J-11 | WS1 Jobs & credits | PASS (dev stack) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/lease-renewal/`, `docs/runbooks/reconciliation.md` | All 7 J-11 fault scenarios + live lease renewal passed |
| D-1 | Clean-clone startup | PASS | `evidence/p1a-fix/fresh-copy/`, `evidence/p1a-fix/up/` | Fresh copy (`sas-fresh-p1a-fix_*` new volumes, port `8444`) passed readiness + smoke journey |
| D-2 | Env validation & `.env.example` | PASS | `evidence/p1b/pytest-unit/`, `evidence/p1a-fix/prod-rejects-bypass-non-prod/`, `.env.example` | Rejects placeholders, prod failure injection, prod Turnstile test keys, and prod `TURNSTILE_MODE=bypass_non_prod` |
| D-3 | Hardened images | PARTIAL | `evidence/p1a-fix/d3-container-hardening/`, `backend/Dockerfile`, `frontend/Dockerfile`, `infra/edge/Dockerfile`, `infra/compose.yml` | Verified live UIDs `10001` (`api`/`worker`/`dispatcher`/`reconciler`), `101` (`frontend`/`edge`), `999` (`redis`), `readonly_rootfs: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, zero `.map` files, zero `.env`/secret `COPY`. Partial because `postgres` PID 1 is root with minimal init caps and `readonly_rootfs: false`; `garage` is distroless (`live_uid: unknown`); config-only `infra/edge/Dockerfile` is 1 stage |
| D-4 | Build once, tag, promote | PARTIAL | `evidence/p1b/d4-sha-tags/`, `evidence/p1b/d4-sha-tags-after-recreate/`, `evidence/p1a-fix/d4-image-promotion/` | Tagged by commit SHA `82e16a97e5e2` locally; partial because (a) images are built locally rather than pulled from an immutable CI registry, (b) working tree holds uncommitted P1b changes on top of `82e16a97e5e2`, and (c) rebuilding the same mutable tag produced new image IDs on `frontend`/`edge` requiring `--force-recreate` (preserved in `d4-sha-tags/`) |
| D-5 | Deploy auto-rollback (`DRILL`) | PASS (`DRILL`, local stack) | `evidence/p1a-fix/d5-drill-auto-rollback/` | Deliberate broken SPA failed `smoke_journey.py` and auto-rolled back in `13.09s` |
| D-6 | `ops.py rollback` 3-run timing | NOT DONE | `scripts/ops.py` | Subcommand exists; 3-run standalone timing drill scheduled later |
| D-7 | Frontend bundle gate | PASS | `scripts/check_bundle.py`, `evidence/p1a-fix/build/`, `evidence/p1b/pytest-unit/` | Ran automatically during `ops.py build` and `ops.py deploy` |
| D-8, D-9 | Backup/restore & full runbooks | NOT DONE | `docs/runbooks/reconciliation.md` | Scheduled for P1c/P3/P4 |
| O-1, O-2 | Metrics, Prometheus & provisioned Grafana dashboard | PASS (baseline; `synthetic_journey_result` pending) | `evidence/p1b/obs-verify/`, `infra/prometheus/prometheus.yml`, `infra/grafana/dashboards/sas-overview.json` | All 5 targets (`api`, `worker`, `dispatcher`, `reconciler`, `prometheus`) `up`; real series incl. multiprocess Celery `sas_job_completed_total`; edge `/metrics=404`; Grafana unauth `401`, auth `200`, `11` panels, datasource `OK` |
| O-3 | JSON logs + request_id/job_id + redaction | PASS (core) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/lease-renewal/` | Same `request_id` verified across `edge`/`api`/`dispatcher`/`worker`; zero `X-Amz-Signature=` or canary leaks |
| O-4..O-7 | Alerts & incident drill | NOT DONE | — | Scheduled for P2–P3 |
| L-1 | Pre-run SLO declaration | NOT DONE | `docs/SLO.md` | Locked at P0; baseline load run pending |
| L-2, L-3 | k6 scripts & runner | PARTIAL (scripts ready, no measured runs) | `load/k6_generate.js`, `load/k6_scraping.js`, `scripts/eval_runner.py` | Smoke-tested only (`SMOKE`, excluded from results); measured baseline runs pending |
| L-4, L-5 | Load baseline / stress / comparison | NOT DONE | — | No measured runs yet |
| I-1..I-4 | WS5 Incident response | NOT DONE | — | Scheduled for P3/P4 |
| S-1 | Attack surface map | NOT DONE | `docs/architecture/attack-surface.md` | Draft created; finalize against OpenAPI routes in P2 |
| S-2..S-5 | Core auth, RBAC, FORCE RLS, Garage/uploads | PASS (core; Turnstile `DEV-003`) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/prod-rejects-bypass-non-prod/`, `docs/DEVIATIONS.md` | Non-prod `bypass_non_prod` documented in `DEV-003` (zero bot protection; rejected in prod) |
| S-6..S-12 | WS6 Hardening & exposure/scraping | NOT DONE | `security/m6_corpus.json` | Corpus declared (`55` attack, `105` legitimate); full hardening/assessment pending P2–P3 |
| C-1 | Secret scanning from first commit | PASS (CI + local) | `.github/workflows/ci.yml` | Digest-pinned `gitleaks:v8.30.1` green on GitHub Actions |
| C-2 | Dependency scanning & static analysis | WARN (approved exception to `2027-01-09`) | `evidence/p1b/mypy-linux/`, `evidence/p1b/pytest-unit/`, `evidence/p1a-fix/ruff-check/`, `evidence/p1a-fix/pip-audit-runtime/`, `evidence/p1a-fix/npm-audit/` | Re-locked dev deps (`>= 14` d old); Linux `mypy` passed (`28` files). `pip-audit` `pillow==13.0.0` `CVE-2026-137940` warn-only exception approved until `2027-01-09` (owner: human, still reported). `S603`/`S608` `# noqa` lines approved until `2027-01-09` |
| C-3..C-5, C-7 | Image scan, full CI pipeline, DRILL | NOT DONE | `docs/CI_POLICY.md`, `docs/adr/0006-ci-scanners-and-supply-chain.md` | Scheduled for P2 |
| C-6 | Least-priv CI, SHA pin, cooldown | NOT DONE | `.github/workflows/ci.yml`, `.github/dependabot.yml` | Confirm Dependabot re-run after push |
| E-1 | `ops.py eval` runner | PARTIAL (implemented & smoke-tested; no measured runs) | `scripts/eval_runner.py`, `scripts/ops.py` | Supports `M-1`, `M-2`, `M-3`, `M-5`, `M-6`, `M-7`, `all`; `SMOKE` excluded from `scorecard.json` / `SCORECARD.md` |
| E-2 | Pre-run eval cases & thresholds | NOT DONE | `evals/v1/suite.json` | Locked at P0; baseline eval run pending |
| E-3..E-6, M-1..M-10 | WS8 Measured evaluations | NOT DONE | — | No measured runs executed yet |
