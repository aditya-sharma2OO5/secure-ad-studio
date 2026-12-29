# Evidence Index

Every invariant and requirement ID from `docs/BRIEF.md` will be marked `PASS`, `FAIL`, or `NOT DONE` here with a link to sanitized, committed evidence generated via `python scripts/ops.py evidence`.

Status at **P0 gate (2026-12-29)**: design and skeleton phase only. Zero runtime tests have been executed yet.

| ID | Category | Status | Evidence Path | Notes |
|---|---|---|---|---|
| INV-1..INV-8 | System invariants | NOT DONE | — | Scheduled for P1–P3 |
| J-1..J-11 | WS1 Jobs & credits | NOT DONE | — | Scheduled for P1 |
| D-1, D-3..D-6, D-8, D-9 | WS2 Infra & deploy | NOT DONE | — | Scheduled for P1–P4 |
| D-2 | Env config & `.env.example` | NOT DONE | `.env.example` | Example template drafted; startup validator pending P1 |
| D-7 | Frontend bundle gate | NOT DONE | — | Design ADR-0007; script pending P1/P2 |
| O-1..O-7 | WS3 Observability | NOT DONE | — | Scheduled for P1–P3 |
| L-1 | Pre-run SLO declaration | NOT DONE | `docs/SLO.md` | Draft declared before first run; awaiting P0 acceptance and commit |
| L-2..L-5 | WS4 Load testing | NOT DONE | — | Scheduled for P1/P3 |
| I-1..I-4 | WS5 Incident response | NOT DONE | — | Scheduled for P1/P3/P4 |
| S-1 | Attack surface map | NOT DONE | `docs/architecture/attack-surface.md` | P0 draft created; finalized against real routes in P2 |
| S-2..S-12 | WS6 Security & IP | NOT DONE | — | Scheduled for P1–P3 |
| C-1 | Secret scanning from first commit | NOT DONE | `.github/workflows/ci.yml` | Workflow created; `gitleaks` not yet run (no commits yet; binary missing locally) |
| C-2 | Dep & static scanning | NOT DONE | — | Scheduled for P2 |
| C-3 | Image scanner & GHSA-69fq-xp46-6x23 | NOT DONE | `docs/adr/0006-ci-scanners-and-supply-chain.md` | Advisory checked; Grype chosen; scan pending P2 |
| C-4 | Full CI pipeline | NOT DONE | `.github/workflows/ci.yml` | P0 skeleton gates only; full pipeline in P2 |
| C-5 | Block vs warn policy | NOT DONE | `docs/CI_POLICY.md` | Draft written; full enforcement in P2 |
| C-6 | Least-priv CI, SHA pin, cooldown | NOT DONE | `.github/workflows/ci.yml`, `.github/dependabot.yml` | 3 Action SHAs matched human `git ls-remote`; workflow not yet run on GitHub |
| C-7 | DRILL bad change blocked | NOT DONE | — | Scheduled for P3 |
| E-2 | Pre-run eval cases & thresholds | NOT DONE | `evals/v1/suite.json` | Draft declared before first run; awaiting P0 acceptance and commit |
| E-1, E-3..E-6, M-1..M-10 | WS8 Evaluations | NOT DONE | — | Scheduled for P1/P3 |
