# secure-ad-studio

Reliable and security-hardened AI ad-video studio (single-host reference architecture, **Phase 0: design & skeleton**).

> **Status:** Only Phase 0 (design, architecture drafts, eval specification `evals/v1/`, `.env.example`, `scripts/ops.py` skeleton, and initial CI workflow) exists right now. The runnable application, Docker Compose stack, edge WAF, and observability stack start in **Phase 1**.

## Key Documents
- Standing instructions: [AGENTS.md](AGENTS.md)
- Build specification: [docs/BRIEF.md](docs/BRIEF.md)
- Phase plan & requirement mapping: [docs/PHASE_PLAN.md](docs/PHASE_PLAN.md)
- Assumptions: [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md)
- Deviations: [docs/DEVIATIONS.md](docs/DEVIATIONS.md)
- SLOs & pre-run load profiles: [docs/SLO.md](docs/SLO.md)
- Architecture & trust boundaries: [docs/architecture/system-architecture.md](docs/architecture/system-architecture.md), [docs/architecture/trust-boundaries.md](docs/architecture/trust-boundaries.md)
- Attack surface draft: [docs/architecture/attack-surface.md](docs/architecture/attack-surface.md)
- CI blocking/warning policy: [docs/CI_POLICY.md](docs/CI_POLICY.md)
- Known limitations: [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)
- AI assistance disclosure: [docs/AI_USAGE.md](docs/AI_USAGE.md)
- Pre-run eval suite (`v1`): [evals/README.md](evals/README.md), [evals/v1/suite.json](evals/v1/suite.json)
- Evidence index: [evidence/INDEX.md](evidence/INDEX.md)

## Currently Implemented CLI Commands (P0)
```text
python scripts/ops.py check-tools
python scripts/ops.py check-no-fallbacks
python scripts/ops.py check-frozen   # verifies LF-normalized SHA-256 against scripts/frozen_baseline.json
python scripts/ops.py evidence --out-dir outputs/example --timeout 60 -- python scripts/check_no_fallbacks.py .
```

## Notes
- All users, data, and incidents in this repository are **FICTIONAL**.
- The video generator will be a deterministic **SIMULATED** adapter (outputs explicitly labelled `SIMULATED`).
- Human-owned files (`AGENTS.md`, `CLAUDE.md`, `docs/BRIEF.md`, `FROZEN_FILES.txt`, `scripts/check_no_fallbacks.py`, `tests/fallback_allowlist.txt`) are edited only by the human.
