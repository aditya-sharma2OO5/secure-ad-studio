# AI Assistance Disclosure

Per `docs/BRIEF.md` §4, this table discloses all AI assistance used in this repository. The **"Independently verified"** column is filled in by the **human only**.

| Date | Phase / Task | Tool / Model | Task & Scope | What Was Generated | Independently verified (human only) |
|---|---|---|---|---|---|
| 2026-12-29 | P0 | Antigravity (Gemini Helium XHigh) | Read `AGENTS.md`, `docs/BRIEF.md`, `KICKOFF.md`; inspected repo and sandboxed tools; researched public advisories/docs; drafted design docs, eval specs, skeleton, `ops.py`, CI workflow, and Dependabot config | `docs/ASSUMPTIONS.md`, `docs/DEVIATIONS.md`, `docs/SLO.md`, `docs/AI_USAGE.md`, `docs/KNOWN_LIMITATIONS.md`, `docs/CI_POLICY.md`, `docs/PHASE_PLAN.md`, `docs/adr/0001..0008`, `docs/architecture/*.md`, `evals/README.md`, `evals/v1/*.json`, `scripts/ops.py`, `.gitignore`, `.env.example`, `.github/workflows/ci.yml`, `.github/dependabot.yml`, `evidence/INDEX.md`, `README.md`, directory skeleton READMEs | |
| 2026-12-29 | P0-FIX | Antigravity (Gemini Helium XHigh) | Fixed P0 review items 1–10; verified `gitleaks` digest | `.gitignore`, `.gitattributes`, `README.md`, `scripts/ops.py`, `scripts/frozen_baseline.json`, `.github/workflows/ci.yml`, `docs/CI_POLICY.md`, `docs/DEVIATIONS.md`, `docs/ASSUMPTIONS.md`, `docs/KNOWN_LIMITATIONS.md`, `docs/SLO.md`, `evals/v1/suite.json`, `docs/adr/0001,0002,0004,0006`, `evidence/INDEX.md` | |
| 2026-12-30 | P1a | Antigravity (Gemini Helium XHigh) | Built WS1 backend, Alembic RLS migration, Celery worker/dispatcher/reconciler, React SPA, Docker Compose stack, edge proxy, bundle gate, `ops.py` lifecycle commands, unit/integration tests, and updated architecture diagrams | `backend/*`, `frontend/*`, `infra/*`, `scripts/ops.py`, `scripts/check_bundle.py`, `scripts/smoke_journey.py`, `tests/test_p1a_unit.py`, `tests/test_p1a_integration.py`, `docs/runbooks/reconciliation.md`, `docs/architecture/system-architecture.md`, `docs/architecture/trust-boundaries.md`, `.env.example`, `README.md`, `evidence/INDEX.md`, `docs/KNOWN_LIMITATIONS.md` | |

## AI error found in review (2027-01-01)

- Tool and task: Antigravity, writing ADR-0009 (task P2b-FE).
- Error: the ADR cited an M-7 run stamped 20261231T210229Z. No such run exists; the real one is stamped 20261231T210138Z. The agent reported that it had rebuilt the timestamp from memory, against its rules HR-A1 and HR-B1.
- Found by: Claude (claude.ai), used as an AI reviewer, before the ADR was committed.
- Fix: citation corrected; test_docs_evidence_citations_exist added.
- Verified by me: Test-Path shows the corrected run exists and the originally cited one does not.

## AI reviewer

- Tool: Claude (claude.ai).
- Used for: reviewing the coding agent's reports, code diffs and my terminal output; writing its task prompts; giving me PowerShell commands; advising on design choices such as evaluation suite v2 and the rate limits.
- Also generated: wording for some documentation notes that I added myself, including these AI_USAGE notes.
- The coding agent implemented the code; I ran the commits and pushes.
