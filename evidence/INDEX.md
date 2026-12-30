# Evidence Index

Every invariant and requirement ID from `docs/BRIEF.md` is marked `PASS`, `FAIL`, `PARTIAL`, or `NOT DONE` here. **Every evidence path below cites committed repository files only** (no gitignored `outputs/` paths). Raw working logs stay under gitignored `outputs/`.

Status at **P1a-FIX gate (2026-12-30)**: rebuilt as `p1a-fix` strictly after the last code edit; unit, integration, lease renewal, fresh-copy, D-3/D-4 checks, D-5 `DRILL` auto-rollback, `ruff`, Linux `mypy`, `pip-audit`, and `npm audit` captured via `python scripts/ops.py evidence --sanitize` under `evidence/p1a-fix/`.

| ID | Category | Status | Evidence Path | Notes |
|---|---|---|---|---|
| INV-1..INV-6 | System invariants (P1a SQL + J-11) | PASS (dev stack; re-run at P1b/P3) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/lease-renewal/` | Re-run after last code edit (`5 passed` in `123.72s`, direct SQL verified) |
| INV-7, INV-8 | Secret/IP & failing-release gates | NOT DONE | `evidence/p1a-fix/build/`, `evidence/p1a-fix/d5-drill-auto-rollback/` | Bundle gate and D-5 DRILL auto-rollback passed; full S-7 traffic/DOM inspection pending P2 |
| J-1..J-11 | WS1 Jobs & credits | PASS (dev stack) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/lease-renewal/`, `docs/runbooks/reconciliation.md` | All 7 J-11 fault scenarios + live lease renewal (14s job > 6s `JOB_LEASE_SECONDS`, 7 distinct expiries, 6 renewal logs) passed |
| D-1 | Clean-clone startup | PASS | `evidence/p1a-fix/fresh-copy/`, `evidence/p1a-fix/up/` | Fresh copy (`sas-fresh-p1a-fix_*` new volumes, port `8444`) passed readiness + smoke journey and stopped cleanly |
| D-2 | Env validation & `.env.example` | PASS | `evidence/p1a-fix/pytest-unit/`, `evidence/p1a-fix/prod-rejects-bypass-non-prod/`, `.env.example` | Rejects placeholders, prod failure injection, prod Turnstile test keys, and prod `TURNSTILE_MODE=bypass_non_prod` (unit + container startup) |
| D-3 | Hardened images | PASS (partial — documented exceptions) | `evidence/p1a-fix/d3-container-hardening/`, `backend/Dockerfile`, `frontend/Dockerfile`, `infra/edge/Dockerfile`, `infra/compose.yml` | Verified live UIDs `10001` (`api`/`worker`/`dispatcher`/`reconciler`), `101` (`frontend`/`edge`), `999` (`redis`), `readonly_rootfs: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, zero `.map` files, zero `.env`/secret `COPY`. Exceptions: `postgres` PID 1 is root with minimal init caps (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_SETGID`, `CAP_SETUID`) and `readonly_rootfs: false`; `garage` is distroless (`live_uid: unknown`, image-default); config-only `infra/edge/Dockerfile` is 1 stage |
| D-4 | Build once, tag, promote | PASS (tag `p1a-fix`; git-SHA tag at release) | `evidence/p1a-fix/d4-image-promotion/`, `evidence/p1a-fix/build/`, `evidence/p1a-fix/up/` | All 6 app/edge services run exact promoted image IDs via `--no-build` with zero rebuilds; commit-SHA tag used once committed |
| D-5 | Deploy auto-rollback (`DRILL`) | PASS (`DRILL`, local stack) | `evidence/p1a-fix/d5-drill-auto-rollback/` | Deliberate broken SPA (`p1a-fix-drill-bad`, no `localhost` so it passed D-7 gate) failed `smoke_journey.py` and auto-rolled back to `p1a-fix` in `13.09s` with matching image IDs |
| D-6 | `ops.py rollback` 3-run timing | NOT DONE | `scripts/ops.py` | Subcommand exists; 3-run standalone timing drill scheduled for P1b/P3 |
| D-7 | Frontend bundle gate | PASS | `scripts/check_bundle.py`, `evidence/p1a-fix/build/`, `evidence/p1a-fix/pytest-unit/` | Ran automatically during `ops.py build` and `ops.py deploy` |
| D-8, D-9 | Backup/restore & full runbooks | NOT DONE | `docs/runbooks/reconciliation.md` | Scheduled for P1b/P3/P4 |
| O-3 | JSON logs + request_id/job_id + redaction | PASS (core) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/lease-renewal/` | Same `request_id` verified across `edge`/`api`/`dispatcher`/`worker`; zero `X-Amz-Signature=` or canary leaks |
| O-1, O-2, O-4..O-7 | Metrics, dashboard, alerts, drill | NOT DONE | — | Scheduled for P1b–P3 |
| L-1 | Pre-run SLO declaration | NOT DONE | `docs/SLO.md` | Locked at P0; baseline load run pending P1b |
| L-2..L-5 | WS4 Load testing | NOT DONE | — | Scheduled for P1b/P3 |
| I-1..I-4 | WS5 Incident response | NOT DONE | — | Scheduled for P3/P4 |
| S-1 | Attack surface map | NOT DONE | `docs/architecture/attack-surface.md` | Draft created; finalize against OpenAPI routes in P2 |
| S-2..S-5 | Core auth, RBAC, FORCE RLS, Garage/uploads | PASS (core; Turnstile `DEV-003`) | `evidence/p1a-fix/pytest-integration/`, `evidence/p1a-fix/prod-rejects-bypass-non-prod/`, `docs/DEVIATIONS.md` | Non-prod `bypass_non_prod` documented in `DEV-003` (zero bot protection; rejected in prod). Live `siteverify`, OWASP CRS WAF, full route matrix, and CSP tuning pending P2 |
| S-6..S-12 | WS6 Hardening & exposure/scraping | NOT DONE | — | Scheduled for P2–P3 |
| C-1 | Secret scanning from first commit | PASS (CI + local) | `.github/workflows/ci.yml` | Digest-pinned `gitleaks:v8.30.1` green on GitHub Actions (`CI #10`, commit `f30f26d`) |
| C-2 | Dependency scanning & static analysis | FAIL (1 upstream CVE, no PyPI fix yet) | `evidence/p1a-fix/ruff-check/`, `evidence/p1a-fix/ruff-format/`, `evidence/p1a-fix/mypy-linux/`, `evidence/p1a-fix/pip-audit-runtime/`, `evidence/p1a-fix/pip-audit-dev/`, `evidence/p1a-fix/npm-audit/` | `ruff check`, `ruff format --check`, Linux `mypy` (`24` files), and `npm audit` (`0` vulns) all passed (`exit_code=0`). `pip-audit` returned `exit_code=1` on `pillow==13.0.0` `CVE-2026-137940` (fix `13.1.0` scheduled 2027-01-02; unsuppressed; see `docs/KNOWN_LIMITATIONS.md`) |
| C-3..C-5, C-7 | Image scan, full CI pipeline, DRILL | NOT DONE | `docs/CI_POLICY.md`, `docs/adr/0006-ci-scanners-and-supply-chain.md` | Scheduled for P2 |
| C-6 | Least-priv CI, SHA pin, cooldown | NOT DONE | `.github/workflows/ci.yml`, `.github/dependabot.yml` | Confirm Dependabot re-run after P1a push |
| E-2 | Pre-run eval cases & thresholds | NOT DONE | `evals/v1/suite.json` | Locked at P0; baseline eval run pending P1b |
| E-1, E-3..E-6, M-1..M-10 | WS8 Evaluations | NOT DONE | — | Scheduled for P1b/P3 |
