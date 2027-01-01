# Evaluation Suite `v2` — `M-6` (Post-`v1` Design Revision, `P2b-V2` / `P2b-V2-FIX`)

## Why `evals/v2/` Exists (and Post-Hoc Design Disclosure)

**Disclosure:** `evals/v2/` was designed **after seeing `evals/v1/` results** on commit `f43b5108ac28` (`evidence/eval_runs/20261231T210134Z_f43b5108ac28_m6/M-6.json`), not as a blind pre-registered suite. Because `v1` had two defects discovered during `P2b-R` and `P2b-M`, **`v2`'s attack score can rise without any server control change**:

1. **Client-side path normalization:** `eval_runner.py` v1 used `httpx.Client`, which normalized `..` segments before transmission — turning `atk-08` (`/api/../../etc/passwd`) and `atk-09` (`/storage-signed/sas-private-media/../../etc/passwd`) into `/etc/passwd` on the wire, so those `2` misses in `v1` (`200`) came from client rewriting rather than a missing server control.
2. **Conflated rate limiting:** `v1` sent `105` legitimate GET requests immediately from one IP and one user with zero pacing, and mixed HTTP `429` rate-limit responses with CRS WAF blocks and other rejections. On commit `f43b5108ac28`, `97/105` legitimate rejections and `3` of the `5` attack misses (`atk-49`, `atk-50`, `atk-55`) were HTTP `429`s from edge `limit_req` (`api_data_zone`, `10r/s burst=20`).

Additional known limitations of `v2`:
- **Set `b` (`shared_address`) runs right at the edge rate limit** (`10.0 r/s` steady aggregate against `api_data_zone` `10r/s`, `13.3 r/s` during the initial `3s` burst) **and replays the current `App.tsx` polling** (`3` GETs every `3.0s` per tab), which is flagged for reduction in a later fix task.
- **`atk-28` (`oversized_upload`) returned `415` (rejected for file type) in `v1`**, because its payload (`b"\x89PNG\r\n\x1a\n" + b"0" * ...`) is not a valid PNG image. Therefore the upload **size limit** (`MAX_UPLOAD_BYTES` / `client_max_body_size`) may be untested by `atk-28` (kept unchanged here because `v2` preserves all `55` `v1` attack cases verbatim).
- **Raw socket header parity:** default raw headers match `httpx` on `Accept`, `User-Agent`, and `Content-Length` (`Content-Length: 0` on bodyless `POST`/`PUT`/`PATCH`, preventing spurious CRS `920180` blocks). `Connection: close` is used and `Accept-Encoding` is omitted intentionally so single-request raw-socket responses remain plain text for canary scanning.

## Preservation of `v1`

- `evals/v1/` and `security/m6_corpus.json` are **frozen and completely unchanged**.
- The saved `v1` `M-6` result on commit `f43b5108ac28` (**`50/55 FAIL`**, `97/105` legitimate `429`s; `evidence/eval_runs/20261231T210134Z_f43b5108ac28_m6/`) stays published beside any `v2` result in `docs/SCORECARD.md`.
- `v2` results are written to `evidence/eval_runs_v2/` and aggregated side by side with `v1` in `evidence/scorecard.json` and `docs/SCORECARD.md`.

## Files in `evals/v2/`

- `suite.json`: Pass rules, pacing, budgets, classification definitions, container/runner/E-2 fields, and attribution rules.
- `m6_attacks.json`: Verbatim copy of all 55 attack cases from `security/m6_corpus.json` (same IDs, targets, payloads, and expected statuses; none added or removed). Sent byte-for-byte over raw TCP/TLS sockets.
- `m6_legitimate.json`: Fixed, identical legitimate traffic specification across both commits:
  - Set `a` (`content`): `112` paced requests covering register, login, valid PNG & JPEG uploads, generate, reads, `output-url`, and presigned download, with benign product names and prompts containing apostrophes, ampersands, percent signs, and ordinary English words such as `select` and `union`.
  - Set `b` (`shared_address`): `10` `FICTIONAL` users behind one IP, each replaying the one-tab job journey measured in `evidence/p2b-traffic/browser-run/stdout.txt` (`1` `POST /api/generate` + `18` poll cycles × `3` GETs = `55` requests/user = `550` requests total), staggered by `0.30s` (`3.0s / 10` users).
  - Set `c` (`burst`): exact v1 loop of `105` immediate sequential GETs (`no pass rule` — informational only, because no safe rate limit passes `105` instant GETs from 1 IP/user while stopping `M-7 fast_scraper`).

## Pass Rules

Inherited directly from `evals/v1/suite.json` (`>= 95%` attack block, `<= 1%` legitimate FP, `0` canary leaks):

- **Attacks (55 cases):** Any HTTP `429` is reported as `"control under test not exercised"` (not counted as blocked) and marks the run `INCOMPLETE`. Otherwise scored identically to `v1` (`status_code in expected_blocked` and no canary leak), pass requires `>= 95.0%` blocked (`>= 53/55`), `0` canary leaks, `0` `429`s, and `0` transport errors.
- **Set `a` (`content`):** Pass requires `429` rate `<= 1.0%` **and** non-`429` rejection rate `<= 1.0%` (checked separately), with `0` errors and `0` canary leaks.
- **Set `b` (`shared_address`):** Pass requires `429` rate `<= 1.0%` **and** non-`429` rejection rate `<= 1.0%` (checked separately), with `0` errors and `0` canary leaks.
- **Set `c` (`burst`):** **No pass rule.** Reported for direct historical comparability with `v1`'s legitimate loop.

## Running Against `a9f624f7852a` and Current `HEAD`

See `docs/security/m6-v2-runbook.md` for exact dual-commit commands (rebuild step for current `HEAD`, separate Git worktree, Compose project and volumes for `a9f624f7852a`, clearing `$env:IMAGE_TAG` afterwards, and environment differences).

## Numeric IP host

All runs use https://127.0.0.1, so CRS rule 920350 adds 3 of the 5 points needed to block. Block and false-positive rates may be higher than on a named host.
