# ADR-0006: CI Security Scanners and Supply-Chain Hardening

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** C-1..C-7, HR-E3, `docs/BRIEF.md` §6 C-3

## Context
`docs/BRIEF.md` C-3 requires checking advisory **GHSA-69fq-xp46-6x23** (March 2026 Trivy supply-chain compromise) before selecting an image scanner, and C-1..C-6 require secret scanning from the first commit, dependency/SAST scanning, pinned actions, least-privilege permissions, and release-age delays.

## Advisory Findings (verified via web search 2026-12-29; HR-G1)
- **GHSA-69fq-xp46-6x23 / CVE-2026-33634** (March 19, 2026): Attackers pushed credential-stealing payloads to Trivy binary release `v0.69.4`, Docker Hub images `v0.69.5`/`v0.69.6`/`latest`, `aquasecurity/trivy-action` tags `0.0.1`–`0.34.2`, and `aquasecurity/setup-trivy` tags `v0.2.0`–`v0.2.6`. Specifically, **the original `aquasecurity/setup-trivy` `v0.2.6` tag was compromised**, and the **re-created `v0.2.6` tag (commit `3fb12ec`) is the patched, clean release**. Known safe historical Trivy binary is `v0.69.3` or earlier; remediated `trivy-action` is `v0.35.0` (always pin by full commit SHA rather than floating tags).

## Decision
1. **Image scanning:** Use **Anchore Grype** (v6 vulnerability DB) instead of Trivy in P2 to eliminate risk of pulling affected Trivy tags/releases (brief permits "Trivy or Grype"). Pin exact release version (older than 14 days) and verify checksum/SHA/digest before execution.
2. **Dependency & SBOM scanning:** Combine `pip-audit` (Python), `npm audit` (frontend), and Google **OSV-Scanner** (lockfiles + container images) in P2.
3. **Secret scanning:** Run **`gitleaks`** from the first commit across full git history (`fetch-depth: 0`) and working tree. In CI, use `gitleaks/gitleaks-action` pinned by full 40-char commit SHA (free for personal GitHub user repositories per official docs; re-evaluate CLI binary fallback if moved to an Organization). Locally (before first commit and in Dockerized workflows), use `zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` (index digest verified via `docker buildx imagetools inspect` on 2026-12-29, `outputs/P0-FIX/gitleaks_digest.txt`; released 2026-03-20).
4. **Action pinning & permissions:** All GitHub Actions pinned to full 40-char commit SHAs (enforced by `scripts/check_no_fallbacks.py`). Top-level `permissions: contents: read`. No secrets exposed to untrusted PRs.
5. **Release-age delay:** `.github/dependabot.yml` sets `cooldown.default-days: 14` across `github-actions`, `pip`, `npm`, and `docker` ecosystems (matching HR-E3). Security advisories bypass cooldown per GitHub Docs.

## P2d Implementation Pins (verified 2027-01-02; HR-E3, HR-G1)
- **Grype image scanner:** `anchore/grype:v0.124.0-nonroot@sha256:1f1dad752e12491125b49047ad830c58b511b9a1346111d9136e91b52ff71da2` (released `2026-12-16`, `17` days old as of `2027-01-02`; OCI index digest verified via `docker buildx imagetools inspect` in `outputs/P2d/grype_nonroot_digest.txt`; standard variant digest `sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77` matches identically on Docker Hub and GHCR). Runs against read-only `docker save` tarballs with no Docker socket mount via `scripts/scan_images.py`.
- **SAST:** `bandit==1.9.4` (PyPI upload `2026-02-25T06:44:13.694900Z`), blocking on High severity (`-lll`), alongside `ruff` `S*` rules.
- **GitHub Actions (all dereferenced commit SHAs verified via `git ls-remote`, release dates via GitHub API, all `>= 14` days old):**
  - `actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd` (`v6.0.2`)
  - `actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1` (`v6.3.0`)
  - `actions/setup-node@395ad3262231945c25e8478fd5baf05154b1d79f` (`v6.1.0`, `2025-12-03`)
  - `actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f` (`v6.0.0`, `2025-12-12`)
  - `actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131` (`v7.0.0`, `2025-12-12`)

## Consequences & Trade-offs
- **Benefits:** Avoids March 2026 Trivy blast radius; catches committed secrets, known CVEs, and mutable-tag hijacking early.
- **Limitations:** Full `ci.yml` pipeline (including `image-scan`, `integration-and-isolation`, and `release` promotion to GHCR) requires human push + GitHub Environment/Branch Protection setup to execute remotely. Grype DB updates require network access at scan time.
- **Cannot stop:** Zero-day compromises in upstream packages older than 14 days, or compromised maintainer accounts in trusted registries before advisories publish.
