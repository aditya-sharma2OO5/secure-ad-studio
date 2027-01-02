"""Unit tests for P2d CI pipeline, Grype image scanner waiver policy, and M-8 suite."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import scan_images  # noqa: E402


def _make_waiver(expires_utc: str = "2027-01-09T23:59:59Z") -> list[dict[str, str]]:
    return [
        {
            "id": "CVE-2026-137940",
            "package": "pillow",
            "version": "13.0.0",
            "owner": "repo-maintainer",
            "expires_date": expires_utc[:10],
            "expires_utc": expires_utc,
            "reason": "unit test waiver",
        }
    ]


def test_list_compose_images_returns_all_12_unique_images() -> None:
    images = scan_images.list_compose_images(REPO_ROOT / "infra" / "compose.yml", "deadbeef1234")
    assert len(images) == 12
    assert any(img == "sas-backend:deadbeef1234" for img in images)
    assert any(img == "sas-frontend:deadbeef1234" for img in images)
    assert any(img == "sas-edge:deadbeef1234" for img in images)
    assert any(img == "sas-obs-hub:deadbeef1234" for img in images)
    assert any(img == "sas-synthetic:deadbeef1234" for img in images)
    assert any(img == "sas-dep-scanner:deadbeef1234" for img in images)
    assert all("${" not in img for img in images)


def test_grype_policy_waived_fixable_unfixable_and_expired() -> None:
    waivers = _make_waiver()
    sample = json.dumps(
        {
            "matches": [
                {
                    "vulnerability": {
                        "id": "GHSA-test-pillow",
                        "severity": "High",
                        "fix": {"state": "fixed", "versions": ["13.1.0"]},
                        "relatedVulnerabilities": [{"id": "CVE-2026-137940"}],
                    },
                    "artifact": {"name": "Pillow", "version": "13.0.0"},
                },
                {
                    "vulnerability": {
                        "id": "CVE-2099-0001",
                        "severity": "Critical",
                        "fix": {"state": "fixed", "versions": ["2.0.1"]},
                        "relatedVulnerabilities": [],
                    },
                    "artifact": {"name": "openssl", "version": "1.0.0"},
                },
                {
                    "vulnerability": {
                        "id": "CVE-2099-0002",
                        "severity": "High",
                        "fix": {"state": "not-fixed", "versions": []},
                        "relatedVulnerabilities": [],
                    },
                    "artifact": {"name": "curl", "version": "8.0.0"},
                },
            ]
        }
    )

    now_ok = dt.datetime(2027, 1, 2, tzinfo=dt.UTC)
    res_block = scan_images.evaluate_grype_report("sas-backend:test", sample, waivers, now_ok)
    assert res_block["waived_count"] == 1
    assert res_block["blocking_count"] == 1
    assert res_block["unfixable_high_critical_count"] == 1
    rc_b, ann_b = scan_images.summarize_results([res_block], [])
    assert rc_b == 1
    assert any("::warning " in a and "CVE-2026-137940" in a for a in ann_b)
    assert any("::error " in a and "CVE-2099-0001" in a for a in ann_b)
    assert any("Unfixable High/Critical" in a for a in ann_b)

    # Remove fixable unwaived vuln -> unexpired waiver + unfixable warn only (exit 0).
    warn_only = json.dumps(
        {
            "matches": [
                m
                for m in json.loads(sample)["matches"]
                if m["vulnerability"]["id"] != "CVE-2099-0001"
            ]
        }
    )
    res_warn = scan_images.evaluate_grype_report("sas-backend:test", warn_only, waivers, now_ok)
    rc_w, _ann_w = scan_images.summarize_results([res_warn], [])
    assert rc_w == 0

    # Expired waiver -> fails exit 1.
    now_exp = dt.datetime(2027, 1, 10, tzinfo=dt.UTC)
    res_exp = scan_images.evaluate_grype_report("sas-backend:test", warn_only, waivers, now_exp)
    assert res_exp["waived_count"] == 0
    assert res_exp["blocking_count"] == 1
    rc_e, ann_e = scan_images.summarize_results([res_exp], ["CVE-2026-137940"])
    assert rc_e == 1
    assert any("Expired Dependency Waiver" in a for a in ann_e)


def test_ci_workflow_gates_pinning_permissions_and_release_guard() -> None:
    raw = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pull_request_target" not in raw
    assert "continue-on-error" not in raw
    assert "|| true" not in raw
    assert "trivy" not in raw.lower()
    assert "permissions:\n  contents: read" in raw
    assert "environment: production-release" in raw
    assert "if: github.event_name == 'push' && github.ref == 'refs/heads/main'" in raw
    for uses_ref in re.findall(r"uses:\s*(\S+)", raw):
        assert re.search(r"@[0-9a-f]{40}$", uses_ref), f"Unpinned action: {uses_ref}"
    for job in (
        "governance-and-secrets:",
        "backend-static:",
        "backend-deps:",
        "frontend-checks:",
        "unit-tests:",
        "build-images:",
        "image-scan:",
        "integration-and-isolation:",
        "release:",
    ):
        assert f"\n  {job}\n" in raw, f"Missing CI job: {job}"


def test_m8_suite_counts_and_no_secret_patterns() -> None:
    suite = json.loads((REPO_ROOT / "evals" / "m8" / "suite.json").read_text(encoding="utf-8"))
    bad = suite["bad_cases"]
    clean = suite["clean_cases"]
    pushable_bad = [c for c in bad if not c["local_only"]]
    assert len(pushable_bad) >= 10
    assert len(clean) >= 5
    local_only = [c for c in bad if c["local_only"]]
    assert any(c["id"] == "m8-bad-12" for c in local_only)
    for c in pushable_bad + clean:
        blob = json.dumps(c).lower()
        assert "akia" not in blob
        assert "ghp_" not in blob
        assert "-----begin" not in blob


def test_o7_summary_matches_three_measured_runs() -> None:
    import statistics

    det = []
    rec = []
    for name in ("o7-drill-measured", "o7-drill-measured-2", "o7-drill-measured-3"):
        d = json.loads(
            (REPO_ROOT / "evidence" / "p2c-fix2" / name / "stdout.txt").read_text(encoding="utf-8")
        )
        assert d["slo6_within_300s"] is True
        det.append(float(d["detection_seconds_after_deploy"]))
        rec.append(float(d["recovery_seconds_after_rollback"]))
    assert statistics.median(det) == 42.47
    assert (min(det), max(det)) == (28.47, 43.38)
    assert statistics.median(rec) == 27.77
    assert (min(rec), max(rec)) == (27.38, 28.66)
