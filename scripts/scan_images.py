#!/usr/bin/env python3
"""Waiver-aware container image scanner using digest-pinned Anchore Grype (C-3, C-5, ADR-0006).

Avoids Trivy due to GHSA-69fq-xp46-6x23 (CVE-2026-33634).
Exports each image to a read-only tarball (no Docker socket mount) and scans it inside
non-root anchore/grype:v0.124.0-nonroot pinned by index SHA-256 digest (released 2026-12-16).

Policy (matching docs/CI_POLICY.md and scripts/check_dep_waivers.py):
- BLOCK (exit 1): any unwaived fixable High or Critical vulnerability, OR any expired waiver.
- WARN (::warning, exit 0): active unexpired waivers, unfixable High/Critical CVEs.
- INFO: Medium / Low / Negligible / Unknown counts.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "infra" / "dep-scanner"))
import scanner as dep_scanner  # noqa: E402

GRYPE_IMAGE = (
    "anchore/grype:v0.124.0-nonroot"
    "@sha256:1f1dad752e12491125b49047ad830c58b511b9a1346111d9136e91b52ff71da2"
)
COMPOSE_PATH = REPO_ROOT / "infra" / "compose.yml"
DEFAULT_WAIVERS = REPO_ROOT / "infra" / "dep-scanner" / "dep_waivers.json"
IMAGE_TAG_PLACEHOLDER = "${IMAGE_TAG:?IMAGE_TAG is required}"


def list_compose_images(compose_path: pathlib.Path, tag: str) -> list[str]:
    if not compose_path.is_file():
        raise FileNotFoundError(f"Missing compose file: {compose_path}")
    text = compose_path.read_text(encoding="utf-8")
    seen: list[str] = []
    for raw in re.findall(r"^\s*image:\s*(.+?)\s*$", text, flags=re.MULTILINE):
        ref = raw.strip().strip('"').strip("'").replace(IMAGE_TAG_PLACEHOLDER, tag)
        if "${" in ref:
            raise ValueError(f"Unresolved image variable in {compose_path}: {ref}")
        if ref not in seen:
            seen.append(ref)
    if not seen:
        raise ValueError(f"No container images found in {compose_path}")
    return seen


def evaluate_grype_report(
    image_ref: str,
    grype_json: str,
    waivers: list[dict[str, str]],
    now_utc: dt.datetime,
) -> dict[str, object]:
    data = json.loads(grype_json)
    matches = data.get("matches")
    if not isinstance(matches, list):
        raise ValueError(f"Unexpected Grype JSON for {image_ref}: missing matches list")

    active_by_id: dict[str, dict[str, str]] = {}
    expired_waiver_ids: list[str] = []
    for w in waivers:
        if dep_scanner._parse_iso_utc(w["expires_utc"]) > now_utc:
            active_by_id[w["id"]] = w
        else:
            expired_waiver_ids.append(w["id"])

    blocking: list[dict[str, object]] = []
    waived: list[dict[str, object]] = []
    unfixable_hc: list[dict[str, object]] = []
    severity_counts: dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Negligible": 0,
        "Unknown": 0,
    }

    for match in matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability")
        artifact = match.get("artifact")
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            continue
        sev_raw = vuln.get("severity")
        sev = str(sev_raw) if sev_raw is not None else "Unknown"
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["Unknown"] += 1

        if sev not in ("Critical", "High"):
            continue

        vid = str(vuln.get("id")) if vuln.get("id") is not None else "unknown"
        pkg = str(artifact.get("name")) if artifact.get("name") is not None else "unknown"
        ver = str(artifact.get("version")) if artifact.get("version") is not None else "unknown"
        fix_obj = vuln.get("fix")
        fix_state = (
            str(fix_obj.get("state"))
            if isinstance(fix_obj, dict) and fix_obj.get("state") is not None
            else "unknown"
        )
        raw_fix_versions = fix_obj.get("versions") if isinstance(fix_obj, dict) else None
        fix_versions = (
            [str(v) for v in raw_fix_versions] if isinstance(raw_fix_versions, list) else []
        )
        is_fixable = fix_state == "fixed" and len(fix_versions) > 0

        candidate_ids = [vid]
        related = vuln.get("relatedVulnerabilities")
        if isinstance(related, list):
            for rel in related:
                if isinstance(rel, dict) and rel.get("id") is not None:
                    rel_id = str(rel["id"])
                    if rel_id not in candidate_ids:
                        candidate_ids.append(rel_id)

        matched_waiver: dict[str, str] | None = None
        for cid in candidate_ids:
            waiver = active_by_id.get(cid)
            if waiver is not None and waiver["package"].lower() == pkg.lower():
                matched_waiver = waiver
                break

        entry: dict[str, object] = {
            "id": vid,
            "related_ids": candidate_ids[1:],
            "package": pkg,
            "version": ver,
            "severity": sev,
            "fix_state": fix_state,
            "fix_versions": fix_versions,
        }
        if matched_waiver is not None:
            entry["waiver_id"] = matched_waiver["id"]
            entry["waiver_owner"] = matched_waiver["owner"]
            entry["waiver_expires"] = matched_waiver["expires_date"]
            waived.append(entry)
        elif is_fixable:
            blocking.append(entry)
        else:
            unfixable_hc.append(entry)

    blocking_by_pkg: dict[str, int] = {}
    for entry_b in blocking:
        key = f"{entry_b['package']}=={entry_b['version']} ({entry_b['severity']})"
        blocking_by_pkg[key] = blocking_by_pkg[key] + 1 if key in blocking_by_pkg else 1
    top_blocking_pkgs = [
        {"package_version_severity": k, "count": v}
        for k, v in sorted(blocking_by_pkg.items(), key=lambda kv: (-kv[1], kv[0]))[:25]
    ]
    sample_limit = 25
    return {
        "image": image_ref,
        "severity_counts": severity_counts,
        "blocking_count": len(blocking),
        "blocking_truncated_from": len(blocking) if len(blocking) > sample_limit else None,
        "blocking_by_package_top25": top_blocking_pkgs,
        "blocking": blocking[:sample_limit],
        "waived_count": len(waived),
        "waived": waived,
        "unfixable_high_critical_count": len(unfixable_hc),
        "unfixable_high_critical": unfixable_hc[:sample_limit],
        "unfixable_truncated_from": (
            len(unfixable_hc) if len(unfixable_hc) > sample_limit else None
        ),
        "expired_waiver_count": len(expired_waiver_ids),
        "expired_waiver_ids": expired_waiver_ids,
    }


def summarize_results(
    image_results: list[dict[str, object]],
    expired_waiver_ids: list[str],
) -> tuple[int, list[str]]:
    annotations: list[str] = []
    for wid in expired_waiver_ids:
        annotations.append(f"::error title=Expired Dependency Waiver::Waiver {wid} has expired")

    total_blocking = 0
    for res in image_results:
        img = str(res["image"])
        waived = res["waived"]
        if isinstance(waived, list):
            for item in waived:
                if isinstance(item, dict):
                    annotations.append(
                        f"::warning title=Waived Image Vulnerability::{img} "
                        f"{item['waiver_id']} ({item['id']}) "
                        f"in {item['package']}=={item['version']} "
                        f"(owner={item['waiver_owner']}, expires={item['waiver_expires']})"
                    )
        unfixable = res["unfixable_high_critical"]
        if isinstance(unfixable, list) and unfixable:
            annotations.append(
                f"::warning title=Unfixable High/Critical::{img} has "
                f"{len(unfixable)} unfixable High/Critical vulnerabilities"
            )
        blocking = res["blocking"]
        raw_blocking_cnt = res["blocking_count"]
        if isinstance(raw_blocking_cnt, int):
            total_blocking += raw_blocking_cnt
        if isinstance(blocking, list):
            for item in blocking:
                if isinstance(item, dict):
                    annotations.append(
                        f"::error title=Fixable {item['severity']} Image Vulnerability::{img} "
                        f"{item['id']} in {item['package']}=={item['version']} "
                        f"(fix={','.join(str(v) for v in item['fix_versions'])})"
                        if isinstance(item.get("fix_versions"), list)
                        else f"::error title=Fixable {item['severity']} Image Vulnerability::{img} "
                        f"{item['id']}"
                    )
        trunc = res.get("blocking_truncated_from")
        if isinstance(trunc, int) and isinstance(blocking, list) and trunc > len(blocking):
            annotations.append(
                f"::error title=Fixable Image Vulnerabilities Truncated::{img} "
                f"showing {len(blocking)} of {trunc} blocking High/Critical vulnerabilities"
            )

    exit_code = 1 if (total_blocking > 0 or len(expired_waiver_ids) > 0) else 0
    return exit_code, annotations


def _run_docker(argv: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - explicit fixed argv docker call, shell=False
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _prepare_cache_volume(docker_bin: str, volume_name: str) -> None:
    cv = _run_docker([docker_bin, "volume", "create", volume_name], timeout=30)
    if cv.returncode != 0:
        raise RuntimeError(f"docker volume create failed for {volume_name}: {cv.stderr.strip()}")
    ch = _run_docker(
        [
            docker_bin,
            "run",
            "--rm",
            "-v",
            f"{volume_name}:/cache",
            "python:3.12-slim-bookworm"
            "@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2",
            "chown",
            "65532:65532",
            "/cache",
        ],
        timeout=60,
    )
    if ch.returncode != 0:
        raise RuntimeError(f"Failed to chown cache volume {volume_name}: {ch.stderr.strip()}")


def _update_grype_db(docker_bin: str, cache_mount: str) -> None:
    proc = _run_docker(
        [
            docker_bin,
            "run",
            "--rm",
            "-e",
            "GRYPE_DB_CACHE_DIR=/cache",
            "-e",
            "GRYPE_CHECK_FOR_APP_UPDATE=false",
            "-v",
            f"{cache_mount}:/cache",
            GRYPE_IMAGE,
            "db",
            "update",
        ],
        timeout=480,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"grype db update failed (rc={proc.returncode}): {proc.stderr[-500:].strip()}"
        )


def _scan_one_image(
    docker_bin: str,
    image_ref: str,
    cache_mount: str,
    work_dir: pathlib.Path,
) -> str:
    tar_path = work_dir / "image.tar"
    out_path = work_dir / "grype_raw.json"
    err_path = work_dir / "grype_err.txt"
    for p in (tar_path, out_path, err_path):
        if p.exists():
            p.unlink()
    save_proc = _run_docker([docker_bin, "save", "-o", str(tar_path), image_ref], timeout=360)
    if save_proc.returncode != 0:
        raise RuntimeError(f"docker save failed for {image_ref}: {save_proc.stderr.strip()}")
    os.chmod(tar_path, 0o644)

    with out_path.open("wb") as out_fh, err_path.open("wb") as err_fh:
        scan_proc = subprocess.run(  # noqa: S603 - explicit fixed argv docker call, shell=False
            [
                docker_bin,
                "run",
                "--rm",
                "-e",
                "GRYPE_DB_CACHE_DIR=/cache",
                "-e",
                "GRYPE_DB_AUTO_UPDATE=false",
                "-e",
                "GRYPE_CHECK_FOR_APP_UPDATE=false",
                "-v",
                f"{cache_mount}:/cache:ro",
                "-v",
                f"{work_dir.resolve()}:/scan:ro",
                GRYPE_IMAGE,
                "docker-archive:/scan/image.tar",
                "-o",
                "json",
            ],
            stdout=out_fh,
            stderr=err_fh,
            timeout=480,
            check=False,
        )
    if tar_path.exists():
        tar_path.unlink()
    err_tail = err_path.read_text(encoding="utf-8", errors="replace")[-500:].strip()
    if scan_proc.returncode != 0 or out_path.stat().st_size == 0:
        raise RuntimeError(
            f"grype scan failed for {image_ref} (rc={scan_proc.returncode}): {err_tail}"
        )
    raw_text = out_path.read_text(encoding="utf-8")
    out_path.unlink()
    err_path.unlink()
    return raw_text


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan all stack container images with digest-pinned Grype"
    )
    parser.add_argument("--tag", help="IMAGE_TAG for sas-* built images")
    parser.add_argument("--images", help="Optional comma-separated explicit image list")
    parser.add_argument("--compose-file", default=str(COMPOSE_PATH))
    parser.add_argument("--waivers-file", default=str(DEFAULT_WAIVERS))
    parser.add_argument("--out-json", required=True, help="Output summary JSON path")
    parser.add_argument("--cache-dir", help="Optional persistent Grype DB cache directory")
    parser.add_argument(
        "--cache-volume",
        help="Optional Docker named volume for Grype DB cache (faster than Windows bind mounts)",
    )
    parser.add_argument(
        "--evaluate-json",
        help="Offline test mode: evaluate a saved Grype JSON file instead of invoking docker",
    )
    parser.add_argument("--now-utc", help="Optional ISO-8601 UTC override for tests")
    args = parser.parse_args()

    waivers = dep_scanner.load_waivers(pathlib.Path(args.waivers_file))
    now_utc = (
        dep_scanner._parse_iso_utc(args.now_utc)
        if args.now_utc is not None
        else dt.datetime.now(dt.UTC)
    )
    expired_waiver_ids = [
        w["id"] for w in waivers if dep_scanner._parse_iso_utc(w["expires_utc"]) <= now_utc
    ]

    results: list[dict[str, object]] = []
    if args.evaluate_json:
        raw_path = pathlib.Path(args.evaluate_json)
        img_name = args.images if args.images else raw_path.name
        results.append(
            evaluate_grype_report(img_name, raw_path.read_text(encoding="utf-8"), waivers, now_utc)
        )
    else:
        docker_bin = shutil.which("docker")
        if docker_bin is None:
            raise RuntimeError("docker executable not found on PATH")
        if args.images:
            images = [x.strip() for x in args.images.split(",") if x.strip()]
        elif args.tag:
            images = list_compose_images(pathlib.Path(args.compose_file), args.tag)
        else:
            raise ValueError("Provide either --tag, --images, or --evaluate-json")

        with tempfile.TemporaryDirectory(prefix="sas-grype-") as tmp_dir:
            tmp_path = pathlib.Path(tmp_dir)
            work_dir = tmp_path / "scan"
            work_dir.mkdir(parents=True, exist_ok=True)
            if args.cache_volume:
                _prepare_cache_volume(docker_bin, args.cache_volume)
                cache_mount = args.cache_volume
            elif args.cache_dir:
                cache_dir = pathlib.Path(args.cache_dir).resolve()
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_mount = str(cache_dir)
            else:
                cache_dir = tmp_path / "cache"
                cache_dir.mkdir(parents=True, exist_ok=True)
                cache_mount = str(cache_dir)
            print("Updating Grype v6 vulnerability DB ...", file=sys.stderr, flush=True)
            _update_grype_db(docker_bin, cache_mount)
            for idx, image_ref in enumerate(images, 1):
                print(
                    f"[{idx}/{len(images)}] scanning {image_ref} ...", file=sys.stderr, flush=True
                )
                raw_json = _scan_one_image(docker_bin, image_ref, cache_mount, work_dir)
                results.append(evaluate_grype_report(image_ref, raw_json, waivers, now_utc))

    exit_code, annotations = summarize_results(results, expired_waiver_ids)
    report = {
        "scanner": GRYPE_IMAGE,
        "evaluated_utc": now_utc.isoformat(),
        "image_count": len(results),
        "expired_waiver_ids": expired_waiver_ids,
        "total_blocking": sum(
            int(r["blocking_count"]) for r in results if isinstance(r["blocking_count"], int)
        ),
        "total_waived": sum(
            int(r["waived_count"]) for r in results if isinstance(r["waived_count"], int)
        ),
        "total_unfixable_high_critical": sum(
            int(r["unfixable_high_critical_count"])
            for r in results
            if isinstance(r["unfixable_high_critical_count"], int)
        ),
        "exit_code": exit_code,
        "images": results,
    }
    out_path = pathlib.Path(args.out_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    for line in annotations:
        print(line)
    print(json.dumps({"exit_code": exit_code, "image_count": len(results), "out": str(out_path)}))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
