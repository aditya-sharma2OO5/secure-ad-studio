# syntax=docker/dockerfile:1
# Hardened non-root read-only edge reverse proxy with OWASP CRS v4.25.2 PL1 (D-3, F-001, F-005).
# Pinned release from 2026-11-30 (>= 14 days old per HR-E3).
FROM owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts@sha256:def19e39c624e83149691624d6e915858e0b30ce390acaaa513fa9f7228972e7

COPY nginx.conf /etc/nginx/nginx.conf
COPY security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY modsecurity.conf /etc/modsecurity.d/modsecurity.conf
COPY modsecurity-setup.conf /etc/modsecurity.d/setup.conf

USER 101:101
EXPOSE 8443
# Bypass template-rewriting entrypoint so rootfs remains strictly read-only at runtime.
ENTRYPOINT ["nginx", "-g", "daemon off;"]
CMD []
