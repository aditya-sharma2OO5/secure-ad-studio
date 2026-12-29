# Deviations from the Brief

Record any deviation from `docs/BRIEF.md` here with requirement ID, reason, ADR link, owner, and date.

| Date (UTC) | ID | Requirement | Brief Default | Actual Choice / Status | Reason | Approval / ADR |
|---|---|---|---|---|---|---|
| 2026-12-29 | DEV-001 | WS7 / C-3 | Image scanning with Trivy or Grype | Grype (plus OSV-Scanner, pip-audit, npm audit) selected instead of Trivy | Trivy releases `v0.69.4`–`v0.69.6` and unpinned action tags were compromised in March 2026 (GHSA-69fq-xp46-6x23 / CVE-2026-33634). Choosing Grype avoids accidental exposure; brief explicitly allows Grype. | ADR-0006 (not a deviation from spec options; logged for traceability) |
| 2026-12-29 | DEV-002 | P0 task item 3 vs `AGENTS.md` §0 | Create `FROZEN_FILES.txt` in P0 | **Resolved by human (2026-12-29)** — human created `FROZEN_FILES.txt` | `AGENTS.md` §0 states only the human edits `FROZEN_FILES.txt`. Hard Rules outrank the task block. Agent did not create the file; human created it with the exact 5 entries and `ops.py check-frozen` records its LF-normalized baseline. | Human-created `FROZEN_FILES.txt` (`scripts/frozen_baseline.json`) |
