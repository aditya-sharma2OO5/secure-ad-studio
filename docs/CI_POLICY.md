# CI/CD Blocking and Warning Policy (C-5)

Status: **Draft v1 (P0, 2026-12-29)**. Enforced progressively as jobs are added in P0–P2; exceptions require written human approval.

## 1. Release-Blocking Gates (FAIL stops merge/release)

No gate may use `|| true`, `continue-on-error: true`, or silent suppression (`AGENTS.md` HR-A2, HR-D3).

| Gate | Tool / Check | Blocking Condition | Phase Activated |
|---|---|---|---|
| Secret scanning | `gitleaks` (full history + working tree) | Any detected secret or high-entropy credential pattern | P0 (workflow added; verified once pushed/installed) |
| No-fallback check | `python scripts/check_no_fallbacks.py .` | Any unallowlisted fallback, default env var, `localhost` in `frontend/src/`, unpinned GitHub Action, or weakened CI gate | P0 |
| Lint & formatting | `ruff check` / `ruff format --check` (backend), `eslint` (frontend) | Any lint or format error | P1 |
| Static type checking | `mypy` (backend), `tsc --noEmit` (frontend) | Any type error | P1 |
| Unit, invariant & failure-path tests | `pytest` (including duplicate submit/delivery, kill, Redis restart, DB capture error, concurrency) | Any test failure or unexpected skip | P1 |
| Frontend bundle gate (D-7, S-7) | Post-build scanner script | Bundle contains `localhost`, `127.0.0.1`, `.map` source maps, secret patterns, or `PROMPT_CANARY_TOKEN` | P1/P2 |
| Dependency vulnerabilities | `pip-audit`, `npm audit`, `osv-scanner` | Any **fixable High or Critical** vulnerability | P2 |
| Container image vulnerabilities | `grype` (v6 DB; Trivy avoided per GHSA-69fq-xp46-6x23 / ADR-0006) | Any **fixable High or Critical** vulnerability | P2 |
| Static analysis (SAST) | `bandit` / `semgrep` (exact pinned version selected in P2) | Any High severity finding in first-party code | P2 |
| RLS isolation & integration tests | Direct SQL as `sas_api` + API matrix (S-3, S-4) | Any cross-user row read/write, unset-context row leak, or non-owner access != `404`/`403` | P1/P2 |
| Preflight & post-deploy synthetic journey (D-5, O-7) | `ops.py deploy` + Playwright journey | Any failed readiness check, config placeholder accepted, or failed journey -> triggers automatic rollback | P1/P2 |
| Frozen-file integrity | `python scripts/ops.py check-frozen` | Any LF-normalized SHA-256 mismatch against `scripts/frozen_baseline.json`, missing expected-present file, unexpected presence of `tests/fallback_allowlist.txt`, or missing baseline file (exits non-zero) | P0 |

## 2. Warning-Only Findings (logged, tracked, non-blocking initially)

| Finding | Condition | Follow-up SLA |
|---|---|---|
| Unfixable High/Critical CVE | No upstream patched version exists yet | Document compensating control + owner + expiry review date (max 14 days) in `docs/FINDINGS.md` |
| Medium / Low dependency CVEs | Severity < High | Triage in weekly dependency review |
| Informational SAST hints | Low confidence / style recommendations | Review during PR |

## 3. Exception / Suppression Process

Per `AGENTS.md` HR-D3, every skip, allowlist entry (e.g., `tests/fallback_allowlist.txt`), `.gitleaks.toml` allow rule, or CVE ignore MUST contain:
1. **ID / exact location or CVE ID**
2. **Reason** (why it is a false positive or why no fix exists, plus compensating control)
3. **Owner** (named human)
4. **Expiry date** (maximum 30 days; expired exceptions fail CI)
5. **Human approval** (recorded PR review or signed note)

## 4. Supply-Chain Hygiene (C-6, HR-E3)

- Workflow top-level `permissions: {}` or `permissions: contents: read`; elevate per job only when strictly required.
- All third-party GitHub Actions pinned to full 40-character commit SHAs with version comment.
- No secrets passed to `pull_request` workflows from forks (never use `pull_request_target` with untrusted checkout).
- Dependabot configured with `cooldown.default-days: 14` for version updates (security updates remain immediate per GitHub Docs).
- Container images pinned by semantic tag **and** SHA-256 digest in P1/P2.
- Dependency lock files committed for Python and Node.
