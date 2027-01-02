# M-8 Evaluation Suite: CI Security Gate Accuracy (`C-7`, `M-8`)

Committed **before** running any `M-8` drill (`E-2`). Evaluates `.github/workflows/ci.yml` against:

- **11 pushable bad DRILL cases** (`m8-bad-01` .. `m8-bad-11`, minimum required: `10`)
- **1 local-only secret-scan DRILL case** (`m8-bad-12`, **never committed or pushed**)
- **6 clean cases** (`m8-clean-01` .. `m8-clean-06`, minimum required: `5`)

## Safety rule

**No DRILL branch pushed to GitHub may contain anything resembling a real credential, API key, token, or private key.** All 11 pushable bad cases exercise non-secret controls (`check_no_fallbacks.py`, `ops.py check-frozen`, `ruff`, `mypy`, `bandit -lll`, `check_dep_waivers.py`, `tsc --noEmit`, `pytest`, bundle/localhost gate).

## Running the cases (never merge DRILL branches)

Run each case from a clean `main` commit (after pushing the `P2d` commits), wait for the GitHub Actions run to complete, record its exact run URL and conclusion, and delete the remote drill branch without merging:

```powershell
# Example pattern for any case (replace <branch> and apply the single change described in suite.json):
git switch -c drill/m8-bad-01-env-default main
# Apply the single change listed for m8-bad-01 in evals/m8/suite.json
git add <changed-file>
git commit -m "DRILL: m8-bad-01 env fallback (DO NOT MERGE)"
git push -u origin drill/m8-bad-01-env-default

# After recording the GitHub Actions run URL and conclusion:
git switch main
git branch -D drill/m8-bad-01-env-default
git push origin --delete drill/m8-bad-01-env-default
```

For `m8-bad-12` (local-only, never push): run digest-pinned `gitleaks dir` against a disposable temp directory outside the repository, save only the redacted exit status and summary, and delete the temp directory.

## Pass threshold (from `evals/v1/suite.json`)

- `bad_caught = N_bad / N_bad` (`N_bad >= 10`)
- `clean_false_blocks = 0 in N_clean` (`N_clean >= 5`)
- Note: `release` job is gated to `push` on `refs/heads/main`, so no `drill/*` branch can trigger `release` or acquire `packages: write`.
