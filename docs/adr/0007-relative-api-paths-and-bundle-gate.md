# ADR-0007: Same-Origin Relative API Paths and Frontend Bundle Gate

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** INV-7, INV-8, D-7, S-7, reference incident (§2)

## Context
The reference incident occurred when a manually deployed frontend called `http://localhost:8000/api`, leaving server-side error rates green because zero requests reached the API. Any configurable frontend API host creates a repeat failure mode and broadens CORS exposure. Source maps, leaked env vars, or prompt templates in built JS leak proprietary logic and secrets.

## Decision
1. **Relative `/api/...` paths only:** The React/TypeScript/Vite frontend calls only same-origin relative paths (e.g., `/api/jobs`, `/api/generate`). Zero `VITE_API_URL` or runtime-configurable host variables exist. Dev proxying (if needed in local Vite dev server) lives strictly inside `vite.config.ts`, never in `frontend/src/`.
2. **Production build hardening:** `build.sourcemap = false`; zero build secrets passed as Docker `ARG` or `VITE_*` variables.
3. **Hard build gate (D-7, S-7):** A Python post-build scanner fails the build and deploy pipeline if `frontend/dist/` contains:
   - `localhost` or `127.0.0.1`
   - Any `.map` file or `sourceMappingURL` reference
   - Common secret/private-key patterns (PEM headers, AWS/GCP/GitHub tokens, etc.)
   - The server-side `PROMPT_CANARY_TOKEN` value (passed to the scanner via env at check time, never baked into the image).
4. **Outside-in detection pairing (O-7):** Even if a DRILL override bypasses the build gate, the post-deploy Playwright synthetic journey runs against the live edge URL and fails deployment (`ops.py deploy` auto-rollback), while Prometheus alerts on both journey failure and "active sessions with zero jobs created."

## Consequences & Trade-offs
- **Benefits:** Eliminates cross-origin host misconfiguration, tightens CORS to same-origin (or disabled entirely when served behind one origin), catches leaked source maps and canary strings before serving traffic.
- **Limitations:** Cannot prevent an attacker who owns the edge DNS/reverse proxy from rewriting JS in transit. Cannot hide public UI strings or API route paths called by the browser (classified explicitly as public configuration in S-7).
