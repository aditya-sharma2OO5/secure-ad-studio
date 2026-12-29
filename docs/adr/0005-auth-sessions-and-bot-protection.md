# ADR-0005: Authentication, Server-Side Sessions, CSRF, and Bot Challenge

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** S-2, S-8, INV-6, INV-7

## Context
The app handles user accounts, paid credits, and admin operations. It needs strong password storage, revocable sessions without tokens readable by JavaScript (XSS resistance), CSRF protection, login throttling, no user enumeration, and bot challenge integration on sign-up/login.

## Decision
1. **Password hashing:** Argon2id (`argon2-cffi`, explicit tuned memory/time/parallelism parameters from config/ADR constant, non-empty startup check).
2. **Opaque server-side sessions:** CSPRNG 256-bit token stored in cookie; only SHA-256 hash stored in PostgreSQL `sessions` table with `user_id`, `created_at`, `expires_at`, `revoked_at`, `last_seen_at`. Cookie flags: `HttpOnly; Secure; SameSite=Lax; Path=/`. Server-side expiry and immediate revocation on logout or password/security events.
3. **CSRF protection:** Synchronizer token bound to session (returned via authenticated endpoint/header and required via `X-CSRF-Token` on every state-changing method `POST`/`PUT`/`PATCH`/`DELETE`), verified constant-time, plus `Origin` header check against `APP_ORIGIN`.
4. **Throttling & anti-enumeration:** Login and registration apply per-IP (edge + API) and per-normalized-email rate limits (backed by Redis, failing closed or returning `503` if Redis limiter unavailable — no silent allow-all fallback). Registration/login errors return generic messages and run constant-work password verification even for unknown emails.
5. **Bot challenge (Turnstile):** Server-side `siteverify` integration on sign-up and login with explicit network timeout. Local/CI uses official Cloudflare test keys (`1x00000000000000000000AA` / `1x0000000000000000000000000000000AA`). **Startup rejects vendor test keys when `APP_ENV=production`.**

## Consequences & Trade-offs
- **Benefits:** Instant session revocation, zero JWT key-confusion surface, XSS cannot steal session cookies directly.
- **Limitations:** Every authenticated request incurs a fast indexed session lookup (acceptable for single-host scale; measured in P1/P3). Turnstile test keys provide **zero** real bot protection (KL-04).
- **Cannot stop:** Credential reuse on compromised user machines, XSS performing authenticated fetch requests while the page is open (mitigated by strict CSP in S-6), or an AI browser agent acting inside a legitimate user's authenticated session (KL-07).
