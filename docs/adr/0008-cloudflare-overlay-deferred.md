# ADR-0008: Optional Cloudflare Edge Overlay Deferred

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** `docs/BRIEF.md` §5, §9 drop order

## Context
`docs/BRIEF.md` §5 lists Cloudflare via Terraform as an optional overlay only if the human supplies a domain, and notes free-plan limits should be verified. §9 lists the Cloudflare overlay first in the drop order if time is short.

## Verified Free Plan Limits (official Cloudflare docs via web search, 2026-12-29)
- **WAF Custom Rules:** 5 rules per zone; regex not supported; `Log` action unavailable.
- **Rate Limiting Rules:** 1 rule per zone; counting key restricted to Client IP only (no JA4, headers, cookies, or ASN); fixed 10-second counting period and 10-second mitigation timeout; no custom counting expression.
- **OWASP Managed Ruleset:** Not included on the Free plan (self-hosted OWASP CRS at origin edge remains mandatory).

## Decision
Defer the Cloudflare Terraform overlay in P0–P4 unless the human supplies a domain and asks to activate it. Rely on the self-hosted `owasp/modsecurity-crs` Nginx edge (ADR-0002) for WAF, rate limiting, and TLS.

## Consequences & Trade-offs
- **Benefits:** Keeps 72-hour effort focused on invariants, RLS, reliability, self-hosted edge WAF, and verified drills. Zero dependency on external accounts or DNS.
- **Limitations:** No anycast CDN, upstream volumetric DDoS absorption, or Cloudflare edge bot score telemetry (KL-03).
