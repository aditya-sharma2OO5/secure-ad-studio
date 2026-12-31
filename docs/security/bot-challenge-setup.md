# Real Bot Challenge Setup Guide (`F-006`, `S-8`)

Status: **Proposal only — NOT enabled yet.** The repository continues to run `TURNSTILE_MODE=bypass_non_prod` in local development (`DEV-003`, rejected whenever `APP_ENV=production`). Nothing is faked and vendor test keys provide **zero** bot protection.

## 1. Recommended Option: Cloudflare Turnstile (Free Plan, Managed Mode)

Turnstile verification is already implemented server-side in `backend/app/security.py` (`verify_turnstile`) and strictly enforced in `backend/app/config.py` (production rejects `bypass_non_prod` and all official vendor test keys).

Official Cloudflare Turnstile Free plan limits (checked `2026-12-31` against Cloudflare Turnstile docs):
- Price: `$0 / month` (no payment method required for Free tier).
- Challenges: **unlimited** verification requests.
- Widgets: up to **20** per account, up to **10** hostnames per widget.
- Modes supported: Managed (recommended), Non-interactive, Invisible.
- Analytics lookback: 7 days; Cloudflare branding is shown on Free plan.

*Alternative (if you have no public domain):* self-hosted proof-of-work challenge (e.g., ALTCHA) requires no third-party account, but adds client CPU verification logic and replaces the existing `verify_turnstile` integration (not recommended unless avoiding Cloudflare entirely).

## 2. Exact Items You (the Human) Must Create

1. **A public domain/hostname you control** (e.g., `studio.yourdomain.tld`) for real browser verification (Turnstile will reject unconfigured hostnames in production).
2. **A Cloudflare Free account** (https://dash.cloudflare.com) — no credit card required for Turnstile Free.
3. **One Turnstile Widget** in Cloudflare Dashboard -> **Turnstile** -> **Add Widget**:
   - **Widget name:** `secure-ad-studio-prod`
   - **Hostnames:** your exact hostname without scheme or port (e.g., `studio.yourdomain.tld`). Do **not** add `localhost` or `127.0.0.1` to the production widget.
   - **Widget Mode:** **Managed**
   - **Pre-clearance:** No
4. **Two keys returned after creating the widget:**
   - **Site Key** (public) -> put in `.env` as `TURNSTILE_SITE_KEY=<real_site_key>`
   - **Secret Key** (secret — **never commit to git**) -> put in `.env` as `TURNSTILE_SECRET_KEY=<real_secret_key>`
5. **Production environment values in your gitignored `.env`:**
   - `APP_ENV=production`
   - `APP_ORIGIN=https://studio.yourdomain.tld`
   - `ALLOW_FAILURE_INJECTION=false`
   - `SESSION_COOKIE_SECURE=true`
   - `TURNSTILE_MODE=siteverify`
   - `TURNSTILE_SITE_KEY=<real_site_key>`
   - `TURNSTILE_SECRET_KEY=<real_secret_key>`
   - `TURNSTILE_VERIFY_URL=https://challenges.cloudflare.com/turnstile/v0/siteverify`

## 3. Code Wiring Still Needed Once Keys Exist (Not Done Yet in `P2b`)

- **`frontend/src/api.ts` & `frontend/src/App.tsx`:** currently send `turnstile_token: null`. Once you supply a real sitekey (injected at build or fetched from a public non-secret config endpoint), render the official Turnstile widget script (`https://challenges.cloudflare.com/turnstile/v0/api.js`) on the register and login forms, require the generated token before submit, and reset the widget after errors.
- **`infra/edge/security-headers.conf`:** add `https://challenges.cloudflare.com` to `script-src`, `frame-src`, and `connect-src` in the CSP **only** when Turnstile is enabled (kept strictly `'self'` while inactive).
- **Retest:** verify `POST /api/auth/register` and `POST /api/auth/login` with missing/forged tokens return HTTP `403`, and a real browser challenge completes cleanly.

## 4. What Turnstile Stops — and What It Cannot Stop
- **Helps reduce:** automated headless HTTP/scripted account registration and credential-stuffing bots hitting `/api/auth/register` and `/api/auth/login`.
- **Cannot stop:** a logged-in human, a paid CAPTCHA-solving service, or an AI browser agent already holding a valid `sas_session` cookie (`KL-07`). Rate limits, credit quotas, RLS, and anomaly alerts remain necessary.
