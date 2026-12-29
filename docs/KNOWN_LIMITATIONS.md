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

## 2. Unbuilt Items at Phase 0 Gate (planned P1–P4)

- Application backend (`backend/`), migrations, RLS SQL policies, Celery worker, dispatcher, reconciler, and generator simulator — scheduled for **P1**.
- Frontend SPA (`frontend/`), product upload, job tracking, admin UI, and post-build bundle gate — scheduled for **P1/P2**.
- Docker Compose stack, multi-stage Dockerfiles, Garage & OWASP CRS edge configs, Prometheus/Alertmanager/Grafana configs, Playwright synthetic journey — scheduled for **P1/P2**.
- Full `ops.py` subcommands (`up`, `deploy`, `rollback`, `backup`, `restore`, `eval`, `drill`, `verify`) — implemented as their backing components land in **P1–P4** (no stub subcommands in P0).
- `load/` k6 scripts and `security/` exposure/scraping scripts — scheduled for **P2/P3**.
- Postmortem, incident runbooks, findings register with real before/after remediations, architecture/trust-boundary PNG exports, and generated scorecard — scheduled for **P2–P4**.
- `tests/fallback_allowlist.txt` — intentionally `ABSENT` (human-owned per `AGENTS.md` §0; absent means zero fallback suppressions allowed). `FROZEN_FILES.txt` was created by the human in P0.
