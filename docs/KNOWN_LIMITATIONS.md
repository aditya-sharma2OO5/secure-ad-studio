# Known Limitations

Honest inventory of current gaps, architectural limits, and unimplemented work (per `AGENTS.md` HR-A4, HR-A7, and `docs/BRIEF.md` §7). Nothing listed here is hidden as a stub or fake success response.

## 1. Architectural & Operational Limits (by design in 72h scope)

| ID | Limitation | Impact | What Closing It Would Take |
|---|---|---|---|
| KL-01 | Single-host Docker Compose deployment | No high availability; host failure takes down API, DB, Redis, storage, worker, and monitoring simultaneously. | Multi-node orchestrator (e.g., Kubernetes / Nomad), managed or replicated PostgreSQL (Patroni/standby), Redis Sentinel/Cluster, multi-node Garage/SeaweedFS cluster (`replication_factor >= 3`). |
| KL-02 | Simulated video generator | Real FFmpeg/GPU inference cost, memory spikes, codec parsing vulnerabilities, and external provider rate limits are not exercised. | Replace simulator adapter behind the generator interface with a sandboxed worker calling a real model/encoder with egress allowlisting and media-parser isolation. |
| KL-03 | Optional Cloudflare overlay deferred | No anycast DDoS protection, global CDN caching, or edge bot telemetry in the default local stack. | Human supplies a domain; implement Terraform overlay within verified Cloudflare Free limits (5 custom rules, no regex, 1 IP-only 10 s rate-limit rule, no OWASP managed ruleset) or paid plan. |
| KL-04 | Cloudflare Turnstile vendor test keys in local/CI mode | Test keys (`1x00000000000000000000AA`) always pass and provide **zero** bot protection. | Register a real Turnstile sitekey/secret bound to a real public hostname and verify `APP_ENV=production` rejects test keys. |
| KL-05 | Local self-signed TLS at edge | Browsers do not trust the certificate by default without installing the local test CA. | Provision a real domain and ACME/Let's Encrypt certificates with automated renewal and monitoring. |
| KL-06 | Single-instance Garage S3 without object versioning or lifecycle rules | Accidental deletion or overwrite via privileged admin key cannot be recovered from object versions inside Garage; relies on application write-once deterministic keys + DB backup/volume backup. | Enable automated encrypted off-host object backups or migrate to a storage engine with object lock/versioning (e.g., SeaweedFS or managed S3). |
| KL-07 | Authenticated AI browser agent capability | `robots.txt`, WAF, and Turnstile cannot stop a logged-in user (or AI browser agent acting with that user's cookies/session) from reading or triggering actions that user is authorized to perform. | Strict per-account credit quotas, anomaly detection (O-5), short-lived download URLs, watermarking/fingerprinting if business requires, and UX friction on bulk export. |
| KL-08 | Static fallback pattern checker limits | `scripts/check_no_fallbacks.py` is a regex/AST pattern check and cannot prove absence of semantic fallbacks (e.g., multi-line conditional defaults or indirect helpers). | Code review, negative startup-config tests, and dynamic fault-injection tests. |
| KL-09 | Local eval suite & host-bound benchmarks | Metrics in `evals/v1/` reflect self-designed cases on one workstation, not real internet users or adaptive attackers. | External red-team/penetration test, production canary metrics, and human-written `evals/held_out/` cases. |

## 2. P1a-Specific Gaps & Remaining Work (planned P1b–P4)

- **Edge WAF (`S-8`):** P1a deploys `nginx:1.30-alpine` (TLS, headers, `/storage-signed/` proxy, redacted access logs). Official `owasp/modsecurity-crs` WAF, per-IP/per-user rate limits, and real Turnstile enforcement land in **P2** (intentionally staged before hardening per `S-12`).
- **Nginx `error_log` level inside `/storage-signed/`:** Lowered to `crit` in that location because Nginx's `error_log` format writes raw `$request_uri` (including presigned query tokens) on `[error]`. Trade-off: non-critical upstream errors inside `/storage-signed/` are not logged there (status codes remain in JSON `access_log` without query strings).
- **Simulated output format:** `DeterministicSimulator` writes a `SIMULATED` JSON manifest (`outputs/<job_id>/simulated-ad.json`) rather than an MP4 video stream.
- **Local TLS key permissions (`0644`):** `ops.py init-local` creates self-signed dev keys readable by container UID `101` on the Windows bind mount. Production deployments must mount private keys via secret manager / `0400` owned by the edge UID.
- **Local `mypy` blocked by Windows Application Control:** `.venv\Scripts\mypy.exe` failed with DLL load blocked by policy on this host; run `mypy` inside Linux CI/container in P2.
- **Turnstile local mode (`bypass_non_prod`):** Rejected when `APP_ENV=production`; live Cloudflare `siteverify` is not tested without a real domain/key.
- **Observability metrics/dashboards/alerts (`O-1`, `O-2`, `O-4`..`O-7`), load testing (`L-2`..`L-5`), backup/restore (`D-8`), `ops.py deploy` failure/auto-rollback drill (`D-5`/`D-6`), `evals/` runner (`E-1`), WS5 postmortem/refund CLI (`I-1`..`I-4`), full WS6 (`S-7`, `S-9`..`S-12`), and WS7 scanners (`C-2`, `C-3`, `C-7`):** scheduled for **P1b–P4**.
- `tests/fallback_allowlist.txt` — intentionally `ABSENT` (human-owned per `AGENTS.md` §0; absent means zero fallback suppressions allowed). `FROZEN_FILES.txt` was created by the human in P0.
