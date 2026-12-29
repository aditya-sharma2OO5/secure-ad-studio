# Build specification: reliable and secure AI ad-video studio

Read `AGENTS.md` first. Every requirement below has an ID. Reports cite these IDs with evidence.

## 1. Mission
Users upload a product and generate a video advertisement. Generation takes 1 to 5 minutes and costs paid credits. Today it is a synchronous request: it times out, users can lose credits, monitoring is thin, and valuable workflows, data and business logic are not adequately protected.

Deliver a small, working, production-grade system that is built, tested, monitored, secured and explained. Delivery window: **72 hours from kickoff**. Prefer a narrow system that is correct and proven over a broad one that is claimed.

The question the security work must answer: **if an AI browser agent or an unauthorized user interacts with this application, what can they see, access and extract, how do we know, and which controls reduce that risk?**

## 2. Reference incident (fictional scenario, used for design, game-day drills and the postmortem)
| Time (IST) | Event |
|---|---|
| 10:05 | A new frontend version is deployed manually on a Friday morning |
| 10:20 | Sign-ups continue, but every Generate Video click fails; credits are still deducted |
| 12:40 | First customer complaint arrives by WhatsApp |
| 13:30 | A developer finds the production frontend calling `http://localhost:8000/api` |
| 14:10 | The old version is restored manually; 312 generations failed; credits not yet refunded |

Design implications you must address:
- A frontend calling localhost sends the API no traffic, so server-side error rates can stay green. Detection needs an outside-in browser journey and a traffic-absence signal.
- Credits were deducted although generation requests did not arrive. That implies deduction happens on a path independent of job creation. The timeline does not say how: record this as an assumption and a second root cause to confirm, and remove that path in the new design.
- The frontend must have no configurable API host and no ability to change credits.

## 3. System invariants (each needs an automated test)
- **INV-1** A job is charged at most once, whatever the retries, duplicate requests, redeliveries or crashes.
- **INV-2** Credits are captured only when the job succeeds and its output is stored.
- **INV-3** Every reservation ends in exactly one capture or one release.
- **INV-4** Balance always equals the sum of the ledger; available credit never goes negative.
- **INV-5** An accepted job is never silently lost.
- **INV-6** A user can never read or change another user's data, files or jobs.
- **INV-7** Proprietary prompts, workflow rules and secrets never reach a browser, API response, error message or log.
- **INV-8** A release that fails its checks is never left serving traffic.

## 4. Constraints
- Free tiers and open-source tools only. No payment method.
- Fictional users and data only, clearly marked.
- Test only this stack, on infrastructure the human owns.
- The repository will be public.
- Disclose AI assistance in `docs/AI_USAGE.md`: tool, task, what was generated. The "independently verified" column is filled in by the human only.

## 5. Architecture and stack
Default stack. Change an item only with an ADR giving the reason.

| Layer | Default |
|---|---|
| Frontend | React, TypeScript, Vite; static build; calls only relative `/api/...` paths (same origin) |
| Edge | Self-hosted reverse proxy with TLS, WAF using OWASP CRS, rate limits, security headers (for example the official OWASP CRS nginx image, or Caddy with Coraza) |
| Edge (optional overlay) | Cloudflare via Terraform, only if the human supplies a domain. The free plan has tight rule limits (checked December 2026: 5 custom rules, 1 rate-limiting rule, no OWASP ruleset): verify current limits |
| API | Python, FastAPI, SQLAlchemy, Alembic, Pydantic settings |
| Queue | Redis (AOF persistence, `noeviction`) with Celery |
| Worker | Separate container; generator behind an interface |
| Database | PostgreSQL with Row Level Security (Supabase-compatible; Supabase not required) |
| Files | Self-hosted S3-compatible private storage that is actively maintained (evaluate SeaweedFS or Garage). Do not use MinIO community edition: it is archived |
| Observability | Prometheus, Alertmanager, Grafana, synthetic browser journey (Playwright), structured JSON logs |
| Load | k6 |
| IaC and ops | Docker Compose plus `scripts/ops.py` |
| CI | GitHub Actions |

Networks: only the edge publishes ports. Database, Redis, storage, worker and metrics sit on internal networks. Admin tools (Grafana and similar) require authentication and bind to the host loopback only.

The architecture diagram must show: user/client, edge security, application (API, auth, validation, RBAC), private services (business logic, queue, worker), data layer, observability (metrics, logs, alerts, audit trail) and CI/CD security (scans, approval), with trust boundaries marked.

## 6. Workstreams and acceptance criteria

### WS1: Jobs and credits [REQUIRED]
- **J-1** `POST /api/generate` validates input, reserves credits and returns `202` with a job ID immediately.
- **J-2** `GET /api/jobs/{id}` returns status to the owner. Others get `404`. IDs are random, and are never treated as authorization.
- **J-3** `Idempotency-Key` required on generate, unique per user. Same key and body returns the same job; same key with a different body is rejected.
- **J-4** Job, reservation and outbox row are written in one transaction. A dispatcher publishes to the queue, so a Redis outage cannot strand or lose a job.
- **J-5** Append-only credit ledger (grant, reserve, capture, release, refund, adjustment) with database constraints allowing at most one capture or release per job.
- **J-6** Explicit state machine (queued, running, succeeded, failed, cancelled). Transitions are conditional updates with a lease and fencing token, so a stale worker cannot complete or charge a job.
- **J-7** Celery: late acknowledgement, reject on worker loss, prefetch 1, visibility timeout longer than the hard time limit; limits sized for 5-minute jobs.
- **J-8** Bounded retries with exponential backoff and jitter for retryable errors only; terminal failure releases the reservation. Outputs use deterministic storage keys.
- **J-9** A scheduled reconciler handles expired leases, undispatched or stuck jobs, orphaned reservations and ledger drift, and logs and counts every action. Document how failed and abandoned jobs are reconciled.
- **J-10** The simulator sleeps 30 to 90 seconds, derived deterministically from the job ID. Failure injection exists for tests and drills and cannot be enabled in the production profile.
- **J-11** Tests: duplicate submit, duplicate delivery, worker killed mid-job, Redis restart, database error during capture, insufficient credit, concurrent requests against a low balance.

Application surface needed to make this real: registration, login, logout, product upload, generate, job list and status, output download through short-lived signed URLs after an ownership check, credit balance and history, and an admin area (jobs, users, credit adjustment with reason), all audit-logged.

### WS2: Infrastructure and deployment [REQUIRED]
- **D-1** One documented command brings up the whole stack from a clean clone. Networking, secret references, health checks, restart policies and resource limits are declared.
- **D-2** Secrets come from environment or secret files; `.env.example` has names and obvious placeholders only; startup validates all settings and refuses placeholders.
- **D-3** Multi-stage images, non-root, read-only filesystem where possible, dropped capabilities, no source maps or build secrets.
- **D-4** Images are built once, tagged by commit and promoted. No manual file copying.
- **D-5** Deploy: preflight, migration (backward compatible, expand then contract), start, readiness, synthetic journey; automatic rollback on failure.
- **D-6** `ops.py rollback` is tested and its duration measured.
- **D-7** The build fails if the frontend bundle contains `localhost`, `127.0.0.1`, source maps or secret patterns.
- **D-8** Database backup and a restore drill into an empty instance, with row counts and ledger invariants compared.
- **D-9** Documented setup, deployment, rollback, environment configuration, TLS and secret rotation.

### WS3: Observability [REQUIRED]
- **O-1** Metrics: request rate, error rate, latency, queue length, oldest queued job age, job failure rate, worker health, outstanding reservations, ledger drift, reconciler actions, auth failures, authorization denials, admin actions, rate-limit hits, synthetic journey result.
- **O-2** One provisioned-as-code dashboard that shows real data.
- **O-3** JSON logs with request ID and job ID propagated frontend to API to queue to worker, so one failed journey can be traced end to end. Secrets and personal data redacted.
- **O-4** Operational alerts (at least three; target these): journey failing; job failure ratio; queue age; no healthy worker (including absent metrics); credit invariant violated; sessions active but no jobs created.
- **O-5** Security alerts (at least two): repeated authentication or authorization failures; abnormal API volume; unexpected admin activity; new critical dependency vulnerability (scheduled scan).
- **O-6** Each alert has a severity, owner, runbook link and a script that makes it fire for real.
- **O-7** Incident drill: show the deploy gate rejects a frontend build pointing at localhost; then, with an explicit DRILL override, deploy it locally and show the journey alert firing **within 5 minutes**, with deploy and alert timestamps saved. Then roll back.

### WS4: Load testing [REQUIRED]
- **L-1** Declare targets in `docs/SLO.md` before the first run. Proposed: generate p95 under 500 ms, request error rate under 1 percent, zero lost jobs, zero double charges, zero ledger drift.
- **L-2** k6 with 50 concurrent users creating jobs, using the real 30 to 90 second simulator.
- **L-3** Report throughput, latency, failures, queue depth, queue wait and time to drain, with the script and the exact environment (CPU, RAM, container limits, worker concurrency).
- **L-4** Baseline first, then identify what broke first, change it, and repeat with the same profile. If nothing breaks at 50, say so, then raise load until something does or the host limits the test.
- **L-5** Rate limits and load tests interact. State the path each run used (direct to API inside the network, or through the edge). Test capacity and protection separately; never disable a control silently.

### WS5: Incident response [REQUIRED]
- **I-1** Blameless postmortem, 2 to 4 pages: summary, impact, root causes, detection gap, timeline, at least five corrective actions with owner and priority. Keep scenario facts separate from measurements from this system.
- **I-2** Plan and script to identify affected users and reconcile or refund failed-generation credits: dry run by default, idempotent, audited, tested on FICTIONAL seeded data that reproduces the scenario.
- **I-3** State which deployment controls, tests and alerts would have prevented or shortened the incident, linked to the drill evidence.
- **I-4** Incident runbook: triage, contain, preserve evidence, remediate, recover, communicate (with customer message drafts).

### WS6: Application security and IP protection [REQUIRED]
- **S-1** Attack surface map: domains, routes, APIs, user roles, data stores, file storage, third-party integrations, trust boundaries.
- **S-2** Authentication: Argon2id; HttpOnly, Secure, SameSite session cookies; CSRF protection; session expiry and revocation; login throttling; no user enumeration.
- **S-3** Authorization enforced server-side on every object and admin function. Test user B against user A's records, files, jobs and privileged routes.
- **S-4** Database: separate migration, API and worker roles with least privilege. The API role owns no tables and cannot bypass RLS. Enable and force RLS; set user context per transaction; fail closed when it is unset. Prove isolation with SQL run as the API role.
- **S-5** Private storage: no public listing or anonymous read; signed URLs are short-lived. Uploads: size limit, content-type detection, re-encode images, reject SVG, random keys.
- **S-6** Input validation, request size limits, CSP and other security headers, no permissive CORS, generic error responses.
- **S-7** Inspect built bundles and network traffic for secrets, sensitive config, internal endpoints, prompts and business rules. Classify each item as public configuration or true secret. Place a canary string in the server-side prompt template and test that it never appears in bundles, responses or logs.
- **S-8** Edge: WAF rules, per-IP and per-user rate limits, and a bot challenge on sign-up and login (Turnstile or equivalent; vendor test keys are labelled as providing no protection). Document what each control stops and what it does not. A logged-in AI agent can do anything its user can; `robots.txt` is not a control.
- **S-9** Exposure assessment: a scripted browser run as anonymous, user A, user B attacking A, and admin for reference, recording DOM, requests, responses, storage and files. Produce a matrix: persona by asset, with can see, can access, can extract (and how much), control, evidence.
- **S-10** Controlled scraping test against fictional demo content: high-rate page and API access and bulk extraction, showing detection or mitigation, including a slow scraper that stays under limits.
- **S-11** Treat user-supplied text and images as untrusted input to the generator (prompt injection): keep instructions separate and never give the generator secrets or cross-user access.
- **S-12** Findings register: ID, severity (with a written rubric), asset, evidence, reproduction, business impact, fix, owner, status, retest result. At least two genuine remediated findings with before and after evidence. Run the assessment on the working build **before** hardening so the "before" is real.

### WS7: DevSecOps [REQUIRED]
- **C-1** Secret scanning (for example gitleaks) from the first commit, over history as well as the working tree.
- **C-2** Dependency scanning (for example pip-audit, npm audit or OSV-Scanner) and static analysis.
- **C-3** Image scanning with Trivy or Grype. Trivy releases and actions were compromised in March 2026: read advisory GHSA-69fq-xp46-6x23, use a safe version and pin by SHA or digest.
- **C-4** Pipeline: lint, types, tests, no-fallback check, scans, build, bundle check, integration and isolation tests, approval, release.
- **C-5** Written policy of what blocks a release and what warns. Block at least: any secret, failed test, fallback finding, fixable high or critical vulnerability. Exceptions are time-boxed and human-approved.
- **C-6** Least-privilege workflow permissions, actions pinned by SHA, no secrets exposed to untrusted pull requests, automated dependency updates with a release-age delay.
- **C-7** Show the gate blocking a deliberately bad change (labelled DRILL, not merged).

### WS8: Evaluations and measured results [REQUIRED]
The generator is simulated, so video or model quality is not evaluated. These evaluations measure reliability, security and operations.

- **E-1** `ops.py eval <suite|all>` runs versioned cases from `evals/` and writes raw results plus `evidence/scorecard.json`. `docs/SCORECARD.md` is generated from that file, never typed.
- **E-2** Commit cases, formulas and pass thresholds before the first run. Each result records numerator, denominator, number of runs, environment, commit and evidence path. Changes to a suite are versioned, and before/after values use the same version.
- **E-3** Run a baseline before hardening and a final run after. If a metric cannot be measured on the baseline, report the final value only, with no "improvement".
- **E-4** For timings and load, run at least 3 times and report median and range. For zero-failure results, report "0 in N" (the approximate 95% upper bound on the rate is 3/N if trials are independent), never "never" or "100% safe".
- **E-5** `evals/held_out/` is for cases written by the human. The agent does not read or edit them until the final run, and they are reported separately.
- **E-6** State the limits of each metric. Results come from a local test environment with self-designed cases, not from real users or attackers.

| ID | Metric | Cases and minimum size |
|---|---|---|
| M-1 | Duplicate or wrong charges | 30 trials each: duplicate submit, redelivery, worker kill, Redis restart, database error |
| M-2 | Accepted jobs lost (not finished after drain) | All jobs from M-1 and M-3 |
| M-3 | Generate p95 latency, error rate, completed jobs per minute, queue wait p95 | L-2 profile |
| M-4 | Time to detect, per fault | Incident drill, worker down, failure spike, ledger drift, login-failure burst |
| M-5 | Unauthorized access attempts blocked; routes covered out of all routes | Every route by every persona |
| M-6 | Attack requests blocked; legitimate requests wrongly blocked | At least 50 attack and 100 legitimate requests |
| M-7 | Items scraped before block; legitimate users wrongly blocked | Fast and slow scraper, plus normal browsing |
| M-8 | Bad changes stopped by CI; clean changes wrongly stopped | At least 10 bad (labelled DRILL, not merged) and 5 clean |
| M-9 | Rollback time and database restore time | 3 runs each |
| M-10 | Findings opened, fixed and retested, by severity | Findings register |

If time is short, keep M-1 to M-5 and M-8, and mark the rest NOT DONE.

## 7. Production readiness bar
Graceful shutdown; timeouts on every network call; connection pool limits; liveness separate from readiness; pagination and query indexes; log rotation; data retention note; UI states for queued, running, failed and succeeded with a clear credit message. Be honest about scope: a single-host deployment has no high availability. List that and every other gap in `docs/KNOWN_LIMITATIONS.md` with what closing it would take.

## 8. Repository layout
```
backend/  frontend/  infra/  load/  security/
scripts/        ops.py, check_no_fallbacks.py, evidence and drill scripts
evals/          versioned eval cases, held_out/
tests/          end-to-end tests, fallback_allowlist.txt
.github/workflows/
docs/           BRIEF.md, ASSUMPTIONS.md, DEVIATIONS.md, adr/, SLO.md, architecture/,
                runbooks/, FINDINGS.md, POSTMORTEM.md, AI_USAGE.md, KNOWN_LIMITATIONS.md
evidence/       committed, sanitized, generated evidence with an INDEX.md
outputs/        raw working logs (git-ignored)
```
Evidence is captured with `ops.py evidence`, which records command, commit, UTC time, environment and exit code next to the output. Screenshots come from the running system, never drawn or generated.

## 9. Phases and gates
Stop at each gate and report.

| Phase | Hours | Work | Gate |
|---|---|---|---|
| P0 | 0-8 | Eval cases and thresholds (E-2), check tools, assumptions, ADRs, architecture and attack-surface draft, skeleton, CI with secret scan and no-fallback check | Design approved |
| P1 | 8-24 | WS1, WS2 core, baseline monitoring and logs, eval runner | Clean-clone start and invariant tests pass; **baseline** eval, load and security runs saved |
| P2 | 24-48 | WS6, WS7, edge, alerts | Findings register and controls in place |
| P3 | 48-64 | Load and security tests, final eval run, alert tuning, incident drill, remediation, retest | Before/after evidence |
| P4 | 64-72 | Postmortem, diagrams, runbooks, limitations, clean-clone verification | Definition of done |

If time runs short, drop in this order: Cloudflare overlay, log aggregation UI, UI polish, extra alerts above the minimum. Never drop invariants, isolation tests, secret scanning, the incident drill or honest reporting.

Priority when trading off effort: deployment and queue reliability 20%, application and API security 20%, database security 15%, bot and scraping protection 15%, monitoring and incident response 10%, CI/CD security 10%, diagrams and documentation 10%.

## 10. Definition of done
- [ ] Public-safe repository: application, worker, queue config, infrastructure, CI workflow, security and load scripts
- [ ] System architecture diagram and security trust-boundary diagram (editable source plus PNG)
- [ ] Dashboard screenshot and at least one real alert firing (screenshot or recording)
- [ ] Visual security assessment linking asset, threat, control and evidence (heatmap generated from the findings register)
- [ ] Scorecard generated from saved eval results, with sample sizes and limits
- [ ] Findings register with at least two remediations and retests
- [ ] Load report with before/after; security test methodology and results
- [ ] Postmortem; setup, deployment, rollback and incident runbooks; known limitations
- [ ] `ops.py verify` passes from a clean clone, with saved output
- [ ] Every INV and requirement ID marked PASS, FAIL or NOT DONE in `evidence/INDEX.md`
