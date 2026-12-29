# ADR-0002: Edge Reverse Proxy and WAF — Official OWASP CRS Nginx Image

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** `docs/BRIEF.md` §5, S-6, S-8, D-1, D-3

## Context
Only the edge publishes host ports. It must terminate TLS, serve static frontend assets, proxy relative `/api/...` requests to the internal API, apply OWASP Core Rule Set (CRS) WAF inspection, enforce per-IP rate limits and request size limits, and attach security headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).

## Options Considered
1. **Official OWASP CRS Nginx image (`owasp/modsecurity-crs`, Docker Hub):** Maintained directly alongside OWASP CRS releases (e.g., `4.25-nginx-lts` line), prebuilt official image pinnable by tag and SHA-256 digest, native Nginx `limit_req_zone` / `limit_conn` / static file serving. Trade-off: `libmodsecurity` v3 is C++ (higher memory overhead than Go and slower upstream engine evolution).
2. **Caddy + Coraza (`coraza-caddy`):** Written in Go (memory-safe, active development, CRS v4 compatible, automatic ACME TLS). Trade-off: requires compiling a custom `xcaddy` image (pinning Go toolchain + module graph) or relying on third-party images, increasing build and supply-chain verification time inside the 72-hour window.

## Decision
Use the **official `owasp/modsecurity-crs` Nginx image** (exact LTS tag and SHA-256 digest verified and pinned in P2) with local TLS termination, ModSecurity CRS anomaly scoring enabled, Nginx rate/connection limits, strict `client_max_body_size`, and static asset serving for the React bundle.

For private object downloads while Garage stays internal-only (ADR-0001), expose one narrow same-origin location `/storage-signed/`:
- Methods restricted to `GET` and `HEAD` only (reject `PUT`, `POST`, `DELETE`, and bucket-root listing paths with `403`/`405`).
- Proxy to `http://garage:3900/` with `proxy_set_header Host garage:3900;` (matching the internal host signed into the SigV4 query string), preserving the query string unchanged so Garage enforces signature validity and expiration.
- Strip `Cookie` and `Authorization` headers before forwarding upstream; force `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`, and `Content-Disposition: attachment`; disable `proxy_buffering`.
- Use a dedicated Nginx `log_format` that logs `$uri` without `$args` / `$request_uri` on `/storage-signed/` so presigned query tokens are never written to logs (HR-C5, O-3).
- Rate-limit `/storage-signed/` per IP; note that Garage itself never publishes a host port.

## Consequences & Trade-offs
- **Benefits:** Official upstream provenance, fast reproducible P1/P2 build, mature `limit_req` and header controls, internal-only object storage without tying up FastAPI workers for media streaming.
- **Limitations:** C++ WAF engine requires keeping base image patched via Grype scans (C-3) and tuning CRS false positives on multipart image uploads/JSON prompts explicitly via rule exclusions (never disabling the WAF wholesale). TLS locally uses self-signed CA (KL-05). Note that any URL rewriting bug in `Host` or trailing slash breaks SigV4 validation; P1/P2 integration tests must verify valid signed URL returns `200`, expired/tampered/unsigned URL returns `403`, and bucket-list/PUT/DELETE return `403`/`405`.
- **Cannot stop:** Authenticated logic abuse, low-and-slow scrapers under rate thresholds, requests where the attacker holds valid session cookies (addressed in S-8, S-10, O-5), or redistribution of a live signed URL before its short TTL expires.
