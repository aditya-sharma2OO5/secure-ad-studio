# Evidence Index

Every invariant and requirement ID from `docs/BRIEF.md` will be marked `PASS`, `FAIL`, or `NOT DONE` here with a link to sanitized, committed evidence generated via `python scripts/ops.py evidence`.

Status at **P1a gate (2026-12-30)**: core app, queue/ledger/RLS stack, Docker Compose, edge proxy, and unit/integration tests executed. Raw working logs stay under gitignored `outputs/P1a/` (sanitized committed evidence & `evals/` scorecard follow in P1b–P4).

| ID | Category | Status | Evidence Path | Notes |
|---|---|---|---|---|
| INV-1..INV-6 | System invariants (P1a SQL + J-11) | PASS (dev stack; re-run on final P1b/P3) | `outputs/P1a/pytest_integration_4.txt`, `outputs/P1a/lease_renewal_evidence_2.txt` | Confirmed by direct SQL; see P1a report NOT VERIFIED for 4-line post-test `ContextVar` tweak |
| INV-7, INV-8 | Secret/IP & failing-release gates | NOT DONE | `outputs/P1a/ops_up_5.log` | Bundle gate + canary log check passed in P1a; full S-7 traffic inspection & D-5 auto-rollback drill pending P1b/P2/P3 |
| J-1..J-11 | WS1 Jobs & credits | PASS (dev stack) | `outputs/P1a/pytest_integration_4.txt`, `outputs/P1a/lease_renewal_evidence_2.txt`, `docs/runbooks/reconciliation.md` | All 7 J-11 fault scenarios + lease renewal (14s job > 6s lease) passed |
| D-1 | Clean-clone startup | PASS | `outputs/P1a/fresh_copy_evidence.log` | Fresh copy with new volumes (`sas-fresh-p1a_*`) passed readiness + smoke journey |
| D-2 | Env validation & `.env.example` | PASS | `outputs/P1a/pytest_unit_1.txt`, `.env.example` | Unit test rejects placeholders, prod failure injection, prod Turnstile test keys |
| D-3 | Hardened images | PASS (partial: postgres retains minimal init caps) | `backend/Dockerfile`, `frontend/Dockerfile`, `infra/edge/Dockerfile`, `infra/compose.yml` | Multi-stage, non-root (`redis` `999:1000`, `api/worker/dispatcher/reconciler` `10001`, `frontend/edge` `101`), `read_only`, `cap_drop: ALL`, `no-new-privileges`; `postgres` keeps minimal init caps |
| D-4 | Build once, tag, promote | PASS (code ready) | `scripts/ops.py` | `build` tags images; `deploy`/`rollback` use `--no-build` |
| D-5, D-6 | Deploy auto-rollback & rollback timing | NOT DONE | `scripts/ops.py` | Subcommands implemented; deliberate failure/auto-rollback & 3-run timing drill not yet executed |
| D-7 | Frontend bundle gate | PASS | `scripts/check_bundle.py`, `outputs/P1a/ops_up_5.log`, `outputs/P1a/pytest_unit_1.txt` | Ran automatically during `ops.py build`/`up` |
| D-8, D-9 | Backup/restore & full runbooks | NOT DONE | `docs/runbooks/reconciliation.md` | Scheduled for P1b/P3/P4 |
| O-3 | JSON logs + request_id/job_id + redaction | PASS (core) | `outputs/P1a/pytest_integration_4.txt`, `outputs/P1a/lease_renewal_evidence_2.txt` | Same `request_id` verified across `edge`/`api`/`dispatcher`/`worker`; zero `X-Amz-Signature=` or canary leaks |
| O-1, O-2, O-4..O-7 | Metrics, dashboard, alerts, drill | NOT DONE | — | Scheduled for P1b–P3 |
| L-1 | Pre-run SLO declaration | NOT DONE | `docs/SLO.md` | Draft committed at P0 |
| L-2..L-5 | WS4 Load testing | NOT DONE | — | Scheduled for P1b/P3 |
| I-1..I-4 | WS5 Incident response | NOT DONE | — | Scheduled for P3/P4 |
| S-1 | Attack surface map | NOT DONE | `docs/architecture/attack-surface.md` | Draft created; finalize against OpenAPI routes in P2 |
| S-2..S-5 | Core auth, RBAC, FORCE RLS, Garage/uploads | PASS (core) | `outputs/P1a/pytest_integration_4.txt` | Live Turnstile `siteverify`, OWASP CRS WAF, full route matrix, and CSP tuning pending P2 |
| S-6..S-12 | WS6 Hardening & exposure/scraping | NOT DONE | — | Scheduled for P2–P3 |
| C-1 | Secret scanning from first commit | PASS (CI + local) | `.github/workflows/ci.yml` | Digest-pinned `gitleaks:v8.30.1` green on GitHub Actions (`7 commits scanned`, `no leaks found`) |
| C-2..C-5, C-7 | Dep/image/SAST/full CI/DRILL | NOT DONE | `docs/CI_POLICY.md`, `docs/adr/0006-ci-scanners-and-supply-chain.md` | Frontend `npm audit` reported `0 vulnerabilities` after Vite `6.4.6` bump; full CI gates in P2 |
| C-6 | Least-priv CI, SHA pin, cooldown | NOT DONE | `.github/workflows/ci.yml`, `.github/dependabot.yml` | Action SHAs verified; Dependabot `pip`/`npm`/`docker` manifests now exist — confirm next Dependabot run |
| E-2 | Pre-run eval cases & thresholds | NOT DONE | `evals/v1/suite.json` | Draft committed at P0 |
| E-1, E-3..E-6, M-1..M-10 | WS8 Evaluations | NOT DONE | — | Scheduled for P1b/P3 |
