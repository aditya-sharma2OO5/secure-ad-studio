# ADR-0001: Self-Hosted S3 Object Storage — Garage

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** `docs/BRIEF.md` §5, S-5, D-1, D-3

## Context
The system needs self-hosted, private, S3-compatible object storage for product image uploads and simulated video outputs. `docs/BRIEF.md` prohibits MinIO Community Edition because it is archived (verified via web search: `minio/minio` entered maintenance mode Dec 2025, marked unmaintained Feb 2026, archived read-only Apr 25, 2026).

## Options Considered
1. **MinIO Community Edition:** Rejected — archived and read-only; no security patches or official Docker images.
2. **SeaweedFS (Apache-2.0, Go):** Broad S3 surface (versioning, SSE, IAM, lifecycle rules), O(1) volume packing for millions of small files, optional POSIX/WebDAV mounts. Higher operational surface when decoupling master, volume, filer, and S3 gateway (though `weed server` can bundle them).
3. **Garage (`dxflrs/garage`, AGPLv3, Rust):** Single static binary, CRDT metadata with SQLite engine on single node, minimal RAM/CPU footprint, explicit per-key bucket grants (`garage bucket allow`), strictly S3-compatible API. Lacks S3 object versioning, object lock, and lifecycle rules.

## Decision
Select **Garage** (single node, `replication_factor = 1`, internal network only, pinned version and SHA-256 digest in P1) for single-host operational simplicity and least-privilege per-key private bucket isolation.

## Consequences & Trade-offs
- **Benefits:** Very small footprint, no external metadata SQL DB, no public bucket listings, short-lived SigV4 presigned URLs issued by the API after an RLS-enforced owner check (`404` for non-owners).
- **Signed-URL downloads with internal-only storage (no published Garage port):**
  - The browser can never reach `http://garage:3900` directly because Garage sits on `data_net` (`internal: true`).
  - When a user calls `GET /api/jobs/{id}/output-url`, the API verifies ownership under RLS and generates a short-lived SigV4 presigned `GET` URL targeting the internal host `garage:3900` (TTL from required `SIGNED_URL_TTL_SECONDS`, e.g. 60 s).
  - The API rewrites only the URL origin/prefix to the same-origin Edge route (e.g., `/storage-signed/<bucket>/<key>?X-Amz-...`), preserving the exact SigV4 query parameters.
  - The Edge reverse proxy (ADR-0002) forwards `/storage-signed/` strictly for `GET`/`HEAD` to `http://garage:3900`, resetting `Host` to the exact signed internal host `garage:3900` so Garage validates the SigV4 signature itself, rejecting `PUT`/`DELETE`/bucket listing, stripping cookies/authorization headers, setting `Cache-Control: private, no-store` and `X-Content-Type-Options: nosniff`, disabling proxy buffering, and redacting query strings from access logs (so signed URLs never appear in logs — HR-C5, O-3).
  - *Alternative considered:* Streaming output bytes through FastAPI workers. Rejected because 1–5 minute video downloads tie up API worker slots; edge proxying keeps Garage internal while offloading streaming to Nginx.
- **Limitations:** No object versioning or lifecycle expiry rules (recorded in `docs/KNOWN_LIMITATIONS.md` KL-06). Application writes deterministic write-once output keys (J-8) and random upload keys (S-5); backup relies on volume/off-host backups. AGPLv3 applies if modified and offered as a network service; unmodified self-hosting in a public repo is compatible.
- **Cannot stop:** Compromised API/worker credentials holding bucket read/write scope can read or delete objects in that bucket; mitigated by separating scoped keys where feasible and never exposing Garage directly to clients. A user who shares an active signed URL can grant temporary read access until `SIGNED_URL_TTL_SECONDS` expires (mitigated by short TTL and `no-store`).
