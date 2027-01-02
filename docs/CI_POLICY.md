# CI/CD Blocking and Warning Policy (C-5)

Status: **Enforced in `.github/workflows/ci.yml` (`P2d`, 2027-01-02)**. Exceptions require written human approval per §3.

## 1. Release-Blocking Gates (FAIL stops merge/release)

No gate may use `|| true`, `continue-on-error: true`, or silent suppression (`AGENTS.md` HR-A2, HR-D3).

| Gate | Tool / Check | Blocking Condition | Status |
|---|---|---|---|
| Secret scanning | `gitleaks:v8.30.1` (digest-pinned, full history `fetch-depth: 0`) | Any detected secret or high-entropy credential pattern | Active in `ci.yml` (`governance-and-secrets`) |
| No-fallback check | `python scripts/check_no_fallbacks.py .` | Any unallowlisted fallback, default env var, `localhost` in `frontend/src/`, unpinned GitHub Action, or weakened CI gate | Active in `ci.yml` (`governance-and-secrets`) |
| Frozen-file integrity | `python scripts/ops.py check-frozen` | Any LF-normalized SHA-256 mismatch against `scripts/frozen_baseline.json`, missing expected file, unexpected `tests/fallback_allowlist.txt`, or missing baseline | Active in `ci.yml` (`governance-and-secrets`) |
| Backend lint & formatting | `ruff check` / `ruff format --check` (includes flake8-bandit `S*` rules) | Any lint or format error | Active in `ci.yml` (`backend-static`) |
| Backend static type checking | `mypy --config-file backend/pyproject.toml` | Any type error | Active in `ci.yml` (`backend-static`) |
| Static analysis (SAST) | `bandit==1.9.4 -lll` (uploaded `2026-02-25`, `>= 14d`) | Any **High** severity finding in first-party code (`13` known Medium findings remain non-blocking, logged separately) | Active in `ci.yml` (`backend-static`) |
| Frontend typecheck & build | `tsc --noEmit` + `vite build` (`eslint` **not yet configured**) | Any type or build error | Active in `ci.yml` (`frontend-checks`) |
| Frontend bundle gate (D-7, S-7) | `scripts/check_bundle.py` (invoked by `ops.py build`) | Bundle contains `localhost`, `127.0.0.1`, `.map` source maps, secret patterns, or `PROMPT_CANARY_TOKEN` | Active in `ci.yml` (`build-images`) |
| Unit & alert-rule tests | `pytest` (5 unit test suites) + digest-pinned `promtool test rules` | Any test failure or unexpected skip | Active in `ci.yml` (`unit-tests`) |
| Python dependency audit | `pip-audit==2.10.1` + `scripts/check_dep_waivers.py` (`dep_waivers.json`) | Any **unwaived** advisory OR any **expired** waiver | Active in `ci.yml` (`backend-deps`) & `dep-scan.yml` |
| npm dependency audit | `npm audit --omit=dev --audit-level=high` | Any High or Critical production npm vulnerability | Active in `ci.yml` (`frontend-checks`) & `dep-scan.yml` |
| Container image vulnerabilities | `anchore/grype:v0.124.0-nonroot` (digest-pinned; Trivy avoided per `GHSA-69fq-xp46-6x23` / `ADR-0006`) via `scripts/scan_images.py` across all `12` stack images | Any **unwaived fixable High or Critical** vulnerability OR any **expired** waiver | Active in `ci.yml` (`image-scan`) |
| RLS isolation & integration tests | `pytest tests/test_p1a_integration.py` (loads exact built image tarball; no rebuild) | Any `J-11` fault failure, cross-user read/write, unset-context leak, or non-owner access != `404`/`403` | Active in `ci.yml` (`integration-and-isolation`) |
| Build once & promote (D-4) | `build-images` saves tar + `images.sha256`; downstream jobs verify checksum and load; `release` pushes to `ghcr.io` only on `main` after `production-release` approval | Checksum mismatch or missing upstream gate | Active in `ci.yml` (`release`) |
| Preflight & post-deploy synthetic journey (D-5, O-7) | `ops.py deploy` + Playwright Generate-Cancel journey | Any failed readiness check, config placeholder accepted, or failed journey -> automatic rollback | Local deploy gate (`O-7` 3/3 `<= 300s`) |

## 2. Warning-Only Findings (logged, tracked, non-blocking)

| Finding | Condition | Follow-up SLA |
|---|---|---|
| Active unexpired waiver (`infra/dep-scanner/dep_waivers.json`) | Emits `::warning` in `check_dep_waivers.py` and `scan_images.py`; `DependencyVulnerabilityWaived` warning alert in Prometheus | Re-audit before expiry (`CVE-2026-137940` expires `2027-01-09`; note `pillow==13.1.0` published `2027-01-02T09:47:19Z` clears 14-day cooldown on `2027-01-16`) |
| Unfixable High/Critical image CVE | `fix.state != "fixed"` or empty `fix.versions` | Emits `::warning`; document compensating control + owner + expiry review date (max 14 days) in `docs/FINDINGS.md` |
| Medium / Low / Negligible CVEs | Severity < High | Counted in `grype-report.json`; triage weekly |
| Medium Bandit SAST findings | `B104` (internal container binds), `B608` (validated UUID/constant SQL), `B310` (`ops.py:522` `urlopen`) | Reviewed during PR; High (`-lll`) blocks |

## 3. Exception / Suppression Process

Per `AGENTS.md` HR-D3, every skip, allowlist entry (e.g., `tests/fallback_allowlist.txt`), `.gitleaks.toml` allow rule, `# noqa`, or CVE waiver MUST contain:
1. **ID / exact location or CVE ID**
2. **Reason** (why it is a false positive or why no fix exists, plus compensating control)
3. **Owner** (named human)
4. **Expiry date** (maximum 30 days; expired exceptions fail CI)
5. **Human approval** (recorded PR review or task-header approval)

## 4. Supply-Chain Hygiene (C-6, HR-E3)

- Workflow top-level `permissions: contents: read`; only `release` (gated to `push` on `refs/heads/main` behind `environment: production-release`) elevates to `packages: write`.
- All third-party GitHub Actions pinned to full 40-character commit SHAs with version comment (`check_no_fallbacks.py` enforces).
- No secrets passed to `pull_request` workflows from forks; `pull_request_target` is forbidden. Ephemeral `.env` files in `build-images` and `integration-and-isolation` are generated randomly inside the runner and deleted after the job.
- Dependabot configured in `.github/dependabot.yml` with `cooldown.default-days: 14` across `github-actions`, `pip`, `npm`, and `docker` (security updates bypass cooldown per GitHub Docs).
- Container images pinned by semantic tag **and** SHA-256 index digest.
- Dependency lock files committed for Python and Node.

## 5. Manual GitHub Repository Settings Required (verified against GitHub Docs, 2027-01-02)

These settings live outside the repository and must be configured manually in GitHub (`Settings`). On **public** repositories with **GitHub Free**, Environments with required reviewers, branch protection rules, and rulesets are all available at zero cost (private repositories on GitHub Free do not include required reviewers, which require Enterprise).

1. **Environment `production-release`** (`Settings → Environments → New environment → production-release`):
   - Enable **Required reviewers** and add up to 6 reviewers (repository owner / maintainer).
   - Enable **Prevent self-review** when a second collaborator exists (note: single-maintainer repos must leave self-review enabled or add a second reviewer account to approve `release`).
   - Restrict **Deployment branches and tags** to `Selected branches` → `main` only.
2. **Branch Protection Rule or Ruleset for `main`** (`Settings → Rules → Rulesets` or `Settings → Branches`):
   - Require a pull request before merging (require at least 1 approving review when collaborators exist; dismiss stale approvals).
   - Require status checks to pass before merging (strict: up to date): `Secrets, frozen files, and no-fallbacks`, `Backend lint, format, types, and SAST (Bandit)`, `Backend dependency audit with waiver policy`, `Frontend typecheck, build, and npm audit`, `Unit tests and promtool alert rule tests`, `Build stack images once and run bundle gate (D-4, D-7)`, `Container image scan with Grype (C-3, C-5)`, `Integration tests and direct-SQL RLS isolation (J-11, S-4)`.
   - Block force pushes and branch deletions on `main`.
   - Enable **Require conversation resolution before merging** and **Require linear history** (optional).
3. **Actions Permissions** (`Settings → Actions → General`):
   - Workflow permissions: **Read repository contents and packages permissions** (least privilege default).
   - Keep **Allow GitHub Actions to create and approve pull requests** unchecked.
   - Fork pull request workflows: **Require approval for all outside collaborators**.
4. **Security & Dependabot** (`Settings → Code security` / `Advanced Security`):
   - Enable **Dependabot alerts** and **Dependabot security updates** (note: security updates bypass the 14-day cooldown per GitHub Docs).
   - Enable **Secret scanning** and **Push protection** (available free on public repositories).
5. **GHCR Package Visibility** (after first `main` `release` run):
   - Confirm pushed `ghcr.io/<owner>/sas-*` packages have the intended visibility and repository link (`Actions access` limited to this repo).
