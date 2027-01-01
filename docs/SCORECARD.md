# Evaluation Scorecard (Generated from `evidence/scorecard.json`)

- **Suite version:** `v1`
- **Generated UTC:** `2027-01-01T19:56:53.767528+00:00`
- **Total saved measured runs:** `10`

## Latest Result per Metric

| Metric | Numerator / Denominator | Runs | Status | Commit | Evidence |
|---|---:|---:|---|---|---|
| `M-1` | `0 / 150` | `1` | `PASS` | `2d325cac85d2` | `evidence/eval_runs/20261230T231323Z_2d325cac85d2_m1` |
| `M-3` | `0 / 450` | `3` | `INCOMPLETE` | `2d325cac85d2` | `evidence/eval_runs/20261231T031436Z_2d325cac85d2_m3_via_edge` |
| `M-5` | `0 / 23` | `1` | `PASS` | `f43b5108ac28` | `evidence/eval_runs/20261231T210122Z_f43b5108ac28_m5` |
| `M-6` | `50 / 55` | `1` | `FAIL` | `f43b5108ac28` | `evidence/eval_runs/20261231T210134Z_f43b5108ac28_m6` |
| `M-7` | `0 / 11` | `1` | `PASS` | `f43b5108ac28` | `evidence/eval_runs/20261231T210138Z_f43b5108ac28_m7` |

## Side-by-Side: `M-6` (`v1` vs `v2`)

`evals/v1/` remains unchanged and its saved `M-6` results stay published beside `v2`.

| Suite | Commit | Attacks | Status | Set `a` (`429`/other) | Set `b` (`429`/other) | Set `c` burst | Suite SHA-256 | Evidence |
|---|---|---:|---|---|---|---|---|---|
| `v1` | `a9f624f7852a` | `49 / 55` | `FAIL` | `n/a (v1 unsplit)` | `n/a (v1 unsplit)` | `0 / 105` | `v1 (frozen)` | `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6` |
| `v1` | `f43b5108ac28` | `50 / 55` | `FAIL` | `n/a (v1 unsplit)` | `n/a (v1 unsplit)` | `97 / 105` | `v1 (frozen)` | `evidence/eval_runs/20261231T210134Z_f43b5108ac28_m6` |
| `v2` | `ef10fb5cc3a0` | `55 / 55` | `PASS` (split incomplete) | `0 / 0` (`PASS`) | `0 / 0` (`PASS`) | `74 / 0` | `140fee98f16d` | `evidence/eval_runs_v2/20270101T062959Z_ef10fb5cc3a0_m6_v2` |
| `v2` | `a9f624f7852a` | `51 / 55` | `FAIL` (split incomplete) | `0 / 0` (`PASS`) | `0 / 0` (`PASS`) | `0 / 0` | `140fee98f16d` | `evidence/eval_runs_v2/20270101T194734Z_a9f624f7852a_m6_v2` |

## Results by Commit

### Commit `7c8bec5bac05` (`1` run(s))

| Metric | Numerator / Denominator | Runs | Status | Evidence |
|---|---:|---:|---|---|
| `M-5` | `0 / 23` | `1` | `PASS` | `evidence/eval_runs/20261230T190056Z_7c8bec5bac05_m5` |

### Commit `a9f624f7852a` (`3` run(s))

| Metric | Numerator / Denominator | Runs | Status | Evidence |
|---|---:|---:|---|---|
| `M-5` | `0 / 23` | `1` | `PASS` | `evidence/eval_runs/20261230T223910Z_a9f624f7852a_m5` |
| `M-6` | `49 / 55` | `1` | `FAIL` | `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6` |
| `M-7` | `0 / 11` | `1` | `PASS` | `evidence/eval_runs/20261230T223925Z_a9f624f7852a_m7` |

### Commit `2d325cac85d2` (`3` run(s))

| Metric | Numerator / Denominator | Runs | Status | Evidence |
|---|---:|---:|---|---|
| `M-1` | `0 / 150` | `1` | `PASS` | `evidence/eval_runs/20261230T231323Z_2d325cac85d2_m1` |
| `M-3` | `0 / 450` | `3` | `INCOMPLETE` | `evidence/eval_runs/20261231T031436Z_2d325cac85d2_m3_via_edge` |

### Commit `f43b5108ac28` (`3` run(s))

| Metric | Numerator / Denominator | Runs | Status | Evidence |
|---|---:|---:|---|---|
| `M-5` | `0 / 23` | `1` | `PASS` | `evidence/eval_runs/20261231T210122Z_f43b5108ac28_m5` |
| `M-6` | `50 / 55` | `1` | `FAIL` | `evidence/eval_runs/20261231T210134Z_f43b5108ac28_m6` |
| `M-7` | `0 / 11` | `1` | `PASS` | `evidence/eval_runs/20261231T210138Z_f43b5108ac28_m7` |

## All Saved Measured Runs (history preserved)

| UTC | Commit | Metric | Numerator / Denominator | Status | Evidence |
|---|---|---|---:|---|---|
| `2026-12-30T19:01:05.917731+00:00` | `7c8bec5bac05` | `M-5` | `0 / 23` | `PASS` | `evidence/eval_runs/20261230T190056Z_7c8bec5bac05_m5` |
| `2026-12-30T22:39:19.537425+00:00` | `a9f624f7852a` | `M-5` | `0 / 23` | `PASS` | `evidence/eval_runs/20261230T223910Z_a9f624f7852a_m5` |
| `2026-12-30T22:39:23.759583+00:00` | `a9f624f7852a` | `M-6` | `49 / 55` | `FAIL` | `evidence/eval_runs/20261230T223921Z_a9f624f7852a_m6` |
| `2026-12-30T22:40:20.345096+00:00` | `a9f624f7852a` | `M-7` | `0 / 11` | `PASS` | `evidence/eval_runs/20261230T223925Z_a9f624f7852a_m7` |
| `2026-12-31T00:30:20.980659+00:00` | `2d325cac85d2` | `M-1` | `0 / 150` | `PASS` | `evidence/eval_runs/20261230T231323Z_2d325cac85d2_m1` |
| `2026-12-31T03:14:34.363779+00:00` | `2d325cac85d2` | `M-3` | `0 / 450` | `INCOMPLETE` | `evidence/eval_runs/20261231T003023Z_2d325cac85d2_m3_direct_api` |
| `2026-12-31T07:00:24.040044+00:00` | `2d325cac85d2` | `M-3` | `0 / 450` | `INCOMPLETE` | `evidence/eval_runs/20261231T031436Z_2d325cac85d2_m3_via_edge` |
| `2026-12-31T21:01:32.106336+00:00` | `f43b5108ac28` | `M-5` | `0 / 23` | `PASS` | `evidence/eval_runs/20261231T210122Z_f43b5108ac28_m5` |
| `2026-12-31T21:01:36.759767+00:00` | `f43b5108ac28` | `M-6` | `50 / 55` | `FAIL` | `evidence/eval_runs/20261231T210134Z_f43b5108ac28_m6` |
| `2026-12-31T21:02:34.417415+00:00` | `f43b5108ac28` | `M-7` | `0 / 11` | `PASS` | `evidence/eval_runs/20261231T210138Z_f43b5108ac28_m7` |
