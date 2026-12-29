# Evaluations (`evals/`)

Per `docs/BRIEF.md` WS8 (E-1 to E-6):

- **`evals/v1/suite.json`**: Versioned case definitions, formulas, sample sizes, and pass thresholds committed **before** the first evaluation run (P0, E-2). Do not alter `v1` after seeing results; create `v2/` if a suite changes, and always compare before/after using the same version.
- **`evals/held_out/`**: Reserved strictly for **human-written** evaluation cases (E-5). The agent does **not** read or edit files placed in `evals/held_out/` until the final run in P3, and held-out results are reported separately.
- **Runner (`scripts/ops.py eval <suite|all>`)**: Planned for P1. Writes raw results to a new directory under `outputs/` plus `evidence/scorecard.json`; `docs/SCORECARD.md` is generated programmatically from `evidence/scorecard.json` (never hand-typed).
- **Reporting discipline (E-4, E-6):**
  - Timing/load metrics run at least 3 times; report median and min–max range.
  - Zero-failure counts report `"0 in N"` (approximate 95% upper bound `3/N` if trials are independent), never `"never"` or `"100% safe"`.
  - Every result records numerator, denominator, number of runs, environment, commit SHA, and evidence path.
