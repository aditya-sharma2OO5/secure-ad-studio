# Phase Plan and Requirement-ID Mapping (72-Hour Window)

Window: **72 hours from kickoff** (`docs/BRIEF.md` §1, §9). Stop and report at every gate.

Priority weights from `docs/BRIEF.md` §9:
- Deployment & queue reliability: 20%
- Application & API security: 20%
- Database security: 15%
- Bot & scraping protection: 15%
- Monitoring & incident response: 10%
- CI/CD security: 10%
- Diagrams & documentation: 10%

## 1. Phase Schedule

| Phase | Hours | Focus | Gate Criteria |
|---|---|---|---|
| **P0** | 0–8 | Tool check, assumptions, ADRs, architecture/trust-boundary/attack-surface drafts, SLOs, eval specs `evals/v1/` (E-2), skeleton, `.gitignore`, `.env.example`, `ops.py`, CI (secret scan + no-fallback check), Dependabot | Design approved; human creates `FROZEN_FILES.txt` and approves host tool installs |
| **P1** | 8–24 | Core WS1 (auth, upload, jobs, outbox, ledger, state machine, fencing, Celery, simulator, reconciler, admin), WS2 core (Compose, Dockerfiles, Garage, Postgres roles + RLS, relative-path frontend, migrations, `ops.py up/deploy/rollback`), baseline monitoring & JSON logs, `ops.py eval` runner, **baseline** eval/load/security runs | Clean-clone start passes; INV-1..INV-7 automated tests pass; **baseline** runs saved before hardening |
| **P2** | 24–48 | Edge (OWASP CRS nginx, TLS, rate limits, security headers, Turnstile test keys), full WS6 hardening (CSRF, throttling, image re-encode, canary checks, exposure & scraping scripts), full WS7 CI (lint, types, tests, SAST, pip-audit, npm audit, osv-scanner, grype, bundle gate, release approval), full WS3 metrics/dashboard/alerts + fire scripts | Findings register populated (real "before" findings); controls and CI gates in place |
| **P3** | 48–64 | Load testing (L-2..L-5, baseline vs tuned), security tests (S-9, S-10, S-11), incident drill (O-7: localhost reject + DRILL override + <5 min alert + rollback), remediation & retest (S-12, >=2 real findings), CI negative gate drills (C-7, M-8), rollback (D-6) & restore (D-8) 3-run timings, **final** eval run including human `evals/held_out/` | Before/after evidence saved; `evidence/scorecard.json` + generated `docs/SCORECARD.md` |
| **P4** | 64–72 | Postmortem (I-1), refund/reconcile script verification (I-2), prevention mapping (I-3), incident runbook (I-4), architecture/trust-boundary PNGs, dashboard & alert screenshots, findings heatmap, `docs/KNOWN_LIMITATIONS.md`, `evidence/INDEX.md`, clean-clone `ops.py verify` | Definition of done (§10) complete; independent verification handoff |

## 2. Complete Requirement-ID Mapping

### Invariants (`docs/BRIEF.md` §3)
| ID | Summary | Design | Implementation | Verification / Eval |
|---|---|---|---|---|
| INV-1 | Charged at most once across retries/dupes/crashes | P0 (ADR-0003) | P1 (ledger unique constraints + idempotency + fencing) | P1 test + P1/P3 M-1 |
| INV-2 | Capture only when succeeded + output stored | P0 (ADR-0003) | P1 (worker tx ordering + storage check) | P1 test + P1/P3 M-1 |
| INV-3 | Every reservation -> exactly one capture or release | P0 (ADR-0003) | P1 (constraints + reconciler) | P1 test + P1/P3 M-1 |
| INV-4 | Balance == sum(ledger); never negative | P0 (ADR-0003) | P1 (CHECK constraint + atomic update + SQL check) | P1/P3 independent SQL + M-1 |
| INV-5 | Accepted job never silently lost | P0 (ADR-0003) | P1 (transactional outbox + dispatcher + reconciler) | P1 Redis restart test + M-2 |
| INV-6 | No cross-user data/file/job access | P0 (ADR-0004) | P1 (authz + RLS) + P2 (edge/storage verification) | P1/P3 SQL + M-5 |
| INV-7 | Prompts, workflow rules, secrets never leak | P0 (ADR-0007) | P1 (redacted JSON logs, server-side template) + P2 (bundle/traffic canary check) | P2/P3 S-7 + M-6 |
| INV-8 | Failing release never left serving traffic | P0 (CI_POLICY, ADR-0007) | P1 (`ops.py deploy` rollback) + P2 (synthetic gate + CI gates) | P3 O-7 + D-6 + M-8 |

### WS1: Jobs and Credits
| ID | Phase | Notes |
|---|---|---|
| J-1 | P1 | `POST /api/generate` -> `202` with job ID |
| J-2 | P1 | `GET /api/jobs/{id}` owner-only, others `404`, random UUIDv4/CSPRNG |
| J-3 | P1 | Required `Idempotency-Key` scoped per user; body hash check |
| J-4 | P1 | Job + reservation + outbox row in single DB transaction + dispatcher |
| J-5 | P1 | Append-only `credit_ledger` + DB unique partial indexes |
| J-6 | P1 | Explicit state machine + conditional updates + lease + fencing token |
| J-7 | P1 | Celery `acks_late`, `reject_on_worker_loss`, prefetch 1, visibility timeout > hard limit |
| J-8 | P1 | Bounded retries, exp backoff + jitter, retryable errors only, deterministic output keys |
| J-9 | P1 | Scheduled reconciler + metrics/logs + reconciliation doc |
| J-10 | P1 | Deterministic 30–90 s simulator; failure injection blocked in prod profile |
| J-11 | P1 | Full failure-path test suite (7 required scenarios) |
| App surface | P1 | Register, login, logout, upload, generate, list/status, signed URL download, balance/history, admin area, audit log |

### WS2: Infrastructure and Deployment
| ID | Phase | Notes |
|---|---|---|
| D-1 | P1 | Single documented command from clean clone; healthchecks, restarts, limits |
| D-2 | P0 (`.env.example`) / P1 (startup validation) | Refuse placeholders and missing env vars |
| D-3 | P1 | Multi-stage, non-root, read-only FS, dropped caps, no source maps/build secrets |
| D-4 | P1 | Build once, tag by commit SHA, promote |
| D-5 | P1 (core) / P2 (synthetic gate) | Preflight -> expand-contract migrate -> start -> readiness -> synthetic -> auto-rollback |
| D-6 | P1 (script) / P3 (3 timed runs) | `ops.py rollback` measured |
| D-7 | P1 (script) / P2 (CI gate) | Reject `localhost`, `127.0.0.1`, `.map`, secret patterns, canary |
| D-8 | P1 (backup/restore script) / P3 (3 timed drills) | Restore to empty instance + SQL invariant diff |
| D-9 | P1 (setup/env) / P4 (complete TLS/rotation runbooks) | Docs verified against clean clone |

### WS3: Observability
| ID | Phase | Notes |
|---|---|---|
| O-1 | P1 (core) / P2 (security + journey metrics) | All 15 named metrics |
| O-2 | P1 (base) / P2 (provisioned dashboard) | Real data screenshot captured in P3/P4 |
| O-3 | P1 | JSON logs w/ propagated request ID + job ID, PII/secret redaction |
| O-4 | P2 | All 6 operational alerts (incl. absent-metric worker health & active sessions w/ 0 jobs) |
| O-5 | P2 | Security alerts (auth/authz bursts, volume anomaly, admin activity, critical dep vuln) |
| O-6 | P2 (rules + scripts) / P3 (fired evidence) | Severity, owner, runbook link, real trigger script |
| O-7 | P3 | Reject localhost build, DRILL override deploy, <5 min alert, rollback |

### WS4: Load Testing
| ID | Phase | Notes |
|---|---|---|
| L-1 | P0 (`docs/SLO.md`) | Declared before first run |
| L-2 | P1 (baseline) / P3 (final) | k6 50 concurrent VUs, 30–90 s simulator |
| L-3 | P1 / P3 | Throughput, latency, failures, queue depth, wait, drain, exact env |
| L-4 | P3 | Identify bottleneck, change, re-run same profile; step up if 50 doesn't break |
| L-5 | P1 / P3 | State direct vs edge path explicitly; never silently disable rate limit |

### WS5: Incident Response
| ID | Phase | Notes |
|---|---|---|
| I-1 | P4 | Blameless postmortem (2–4 pages, >=5 corrective actions, scenario vs measured) |
| I-2 | P1/P3 (script + test) / P4 (plan doc) | Dry-run default, idempotent, audited refund/reconcile on FICTIONAL replay |
| I-3 | P4 | Controls/tests/alerts mapped to drill evidence |
| I-4 | P4 | Incident runbook + customer message drafts |

### WS6: Application Security & IP Protection
| ID | Phase | Notes |
|---|---|---|
| S-1 | P0 (`docs/architecture/attack-surface.md`) / P2 (update to real routes) | Full attack surface map |
| S-2 | P1 | Argon2id, HttpOnly/Secure/SameSite cookies, CSRF, expiry/revoke, throttling, no enum |
| S-3 | P1 (core) / P2 (full route matrix test) | User B vs User A + admin routes |
| S-4 | P1 | Separate DB roles, FORCE RLS, fail-closed context, SQL proof as `sas_api` |
| S-5 | P1 | Garage private bucket, short signed URLs, magic-byte + re-encode uploads, reject SVG, random keys |
| S-6 | P1/P2 | Validation, size limits, CSP/headers, strict CORS, generic errors |
| S-7 | P1 (canary placement) / P2 (bundle + traffic inspection) | Classify public vs secret; prove canary never leaks |
| S-8 | P2 | OWASP CRS nginx WAF, per-IP/per-user rate limits, Turnstile test keys + limits doc |
| S-9 | P2 (before) / P3 (after) | Scripted browser exposure matrix (anon, A, B vs A, admin) |
| S-10 | P3 | Fast + slow scraper test against fictional demo content |
| S-11 | P1 (design) / P3 (test) | Prompt-injection boundary; generator has zero secrets/cross-user access |
| S-12 | P2 (before findings) / P3 (fixes + retests) | Findings register w/ rubric, >=2 genuine remediated findings w/ before/after |

### WS7: DevSecOps
| ID | Phase | Notes |
|---|---|---|
| C-1 | P0 (workflow) / P1–P4 (history checks) | `gitleaks` history + working tree |
| C-2 | P2 | `pip-audit`, `npm audit`, `osv-scanner`, SAST |
| C-3 | P0 (ADR-0006 advisory check) / P2 (Grype scan) | Safe version pinned; GHSA-69fq-xp46-6x23 documented |
| C-4 | P0 (skeleton CI) / P2 (full pipeline) | Lint, types, tests, no-fallback, scans, build, bundle, integration, approval, release |
| C-5 | P0 (`docs/CI_POLICY.md`) / P2 (enforced) | Block vs warn policy + time-boxed exceptions |
| C-6 | P0 (`ci.yml`, `dependabot.yml`) / P2 (audit) | Least privilege, SHA pinning, no untrusted PR secrets, 14-day cooldown |
| C-7 | P3 | DRILL bad change blocked (not merged) |

### WS8: Evaluations & Metrics
| ID | Phase | Notes |
|---|---|---|
| E-1 | P1 (runner) / P3 (`scorecard.json` + generated `SCORECARD.md`) | `ops.py eval <suite\|all>` |
| E-2 | P0 (`evals/v1/*.json`) | Cases, formulas, thresholds committed before first run |
| E-3 | P1 (baseline) / P3 (final) | Same version; no false improvement claim |
| E-4 | P1 / P3 | >=3 runs median+range; `0 in N` (upper bound `3/N`) |
| E-5 | P0 (dir created) / P3 (final run only) | Agent does NOT read or edit `evals/held_out/` until final run |
| E-6 | P0 (`SLO.md`) / P3 (`SCORECARD.md`) | Explicit metric limits |
| M-1 | P1 / P3 | 30 trials x 5 fault classes (duplicate submit, redelivery, kill, Redis restart, DB error) |
| M-2 | P1 / P3 | All jobs from M-1 and M-3 |
| M-3 | P1 / P3 | L-2 profile |
| M-4 | P3 | 5 faults (incident drill, worker down, failure spike, ledger drift, login burst) |
| M-5 | P1 / P3 | Every route x every persona |
| M-6 | P3 | >=50 attack + >=100 legitimate requests |
| M-7 | P3 | Fast + slow scraper + normal browsing (**secondary if time-short**) |
| M-8 | P3 | >=10 DRILL bad changes + >=5 clean changes |
| M-9 | P3 | Rollback + DB restore, 3 runs each (**secondary if time-short**) |
| M-10 | P3 | Findings register summary by severity (**secondary if time-short**) |

### Production Readiness Bar & Definition of Done
- Graceful shutdown, timeouts, pool limits, liveness != readiness, pagination/indexes, log rotation, retention note, UI job states -> **P1/P2**.
- `docs/KNOWN_LIMITATIONS.md` -> **P0 (initial), P4 (final)**.
- Editable diagrams + PNGs, dashboard/alert screenshots, heatmap, `ops.py verify` clean-clone run, complete `evidence/INDEX.md` -> **P4**.

## 3. Schedule Risks Within the 72-Hour Window (ESTIMATE — depends on host readiness)

1. **HIGH RISK — Missing local runtime tools:** In P0 sandbox checks, `docker`, `node`/`npm`, `k6`, `gitleaks`, `grype`, `osv-scanner`, `openssl`, `playwright`, `ruff`, `mypy`, and `pytest` were not found on PATH (and WSL status is pending confirmation). P1 cannot begin until Docker/WSL2 and Node/Python `.venv` are available on the host.
2. **HIGH RISK — M-1 + M-3 wall-clock duration:** M-1 requires 30 trials × 5 fault classes (150 jobs) with fault injection/restarts, and M-3 runs 3 repetitions of 50 VUs with a 30–90 s simulator plus drain. On a laptop with modest CPU/RAM, full runs may take significant wall-clock time; keep baseline and final runs scheduled early in P1 and P3 respectively.
3. **MEDIUM RISK — OWASP CRS false positives with JSON/multipart uploads:** Default CRS paranoia level rules can block valid multipart image uploads or JSON prompt text containing SQL/HTML-like words. Tuning exclusions without weakening protection takes careful iteration in P2/P3.
4. **MEDIUM RISK — First-time Garage single-node bootstrap:** Automating Garage layout initialization and bucket/key scoping cleanly from a clean clone (D-1) requires an idempotent init script and careful testing in P1.
5. **MEDIUM RISK — Windows vs Linux container path/CRLF quirks:** Git line endings (`autocrlf`) on shell scripts or mounted config files inside Linux containers can break startup. Add `.gitattributes` in P1 (or enforce LF for scripts/configs) and execute ops via `python scripts/ops.py` (HR-E4).
6. **LOW–MEDIUM RISK — GitHub Actions SHA verification & CI runtime:** Actions need live network access or `gh` to confirm latest SHA/digest updates; local CI dry-checks complement remote Actions once pushed.

## 4. Explicit Drop Order if Time Runs Short (`docs/BRIEF.md` §9)

Drop in this exact order only, and mark dropped items `NOT DONE` in `evidence/INDEX.md`:
1. Cloudflare Terraform overlay (already deferred unless domain provided)
2. Log aggregation UI (keep structured JSON logs + stdout inspection)
3. UI polish (keep functional accessible states for queued/running/failed/succeeded + credit message)
4. Extra alerts above the required minimums (keep >=3 operational, >=2 security)
5. Optional metrics if time-short: keep **M-1 to M-5 and M-8**, mark M-6, M-7, M-9, M-10 `NOT DONE` if forced.

**Never drop:** INV-1..INV-8, RLS/isolation tests, secret scanning, incident drill (O-7), or honest reporting.
