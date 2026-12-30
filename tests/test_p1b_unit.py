"""Unit tests for P1b/P1b-FIX metrics, dashboard scoping, eval runner guards, and k6 scripts."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest
from prometheus_client import generate_latest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402
import ops  # noqa: E402
from app.metrics import (  # noqa: E402
    get_api_metrics,
    get_dispatcher_metrics,
    get_reconciler_metrics,
    status_class_label,
)


def test_status_class_label() -> None:
    assert status_class_label(200) == "200"
    assert status_class_label(429) == "429"
    assert status_class_label(503) == "503"


def test_role_scoped_registries_do_not_leak_gauges() -> None:
    api_text = generate_latest(get_api_metrics().registry).decode("utf-8")
    disp_text = generate_latest(get_dispatcher_metrics().registry).decode("utf-8")
    rec_text = generate_latest(get_reconciler_metrics().registry).decode("utf-8")

    assert "sas_queue_length" not in api_text
    assert "sas_dispatcher_last_run_timestamp_seconds" not in api_text
    assert "sas_queue_length" not in disp_text
    assert "sas_dispatcher_last_run_timestamp_seconds" in disp_text
    assert "sas_reconciler_last_run_timestamp_seconds" not in disp_text
    assert "sas_queue_length" in rec_text
    assert "sas_credit_ledger_drift_accounts" in rec_text
    assert "sas_dispatcher_last_run_timestamp_seconds" not in rec_text


def test_dashboard_json_scopes_gauges_and_has_no_vector_zero() -> None:
    dash = json.loads(
        (REPO_ROOT / "infra" / "grafana" / "dashboards" / "sas-overview.json").read_text(
            encoding="utf-8"
        )
    )
    assert dash["uid"] == "sas-overview-v1"
    assert len(dash["panels"]) >= 8
    raw = json.dumps(dash)
    assert "or vector(0)" not in raw
    exprs = [t["expr"] for p in dash["panels"] for t in p["targets"]]
    for gauge in (
        "sas_queue_length",
        "sas_oldest_queued_job_age_seconds",
        "sas_credit_ledger_drift_accounts",
        "sas_queued_jobs_count",
        "sas_running_jobs_count",
        "sas_outstanding_reservations",
    ):
        matched = [e for e in exprs if gauge in e]
        assert matched, f"missing panel query for {gauge}"
        assert all('{job="reconciler"}' in e for e in matched), matched


def test_attack_corpus_meets_minimum_counts() -> None:
    corpus = json.loads((REPO_ROOT / "security" / "m6_corpus.json").read_text(encoding="utf-8"))
    assert len(corpus["attacks"]) >= 50
    assert int(corpus["legitimate_count"]) >= 100


def test_k6_scripts_have_no_localhost_defaults_and_classify_rejections() -> None:
    for rel in ("load/k6_generate.js", "load/k6_scraping.js"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "localhost" not in text.lower()
        assert "127.0.0.1" not in text
        assert "requireEnv(" in text
    scraping_text = (REPO_ROOT / "load" / "k6_scraping.js").read_text(encoding="utf-8")
    assert "scrape_edge_blocked" in scraping_text
    assert "scrape_app_validation_rejected" in scraping_text
    assert "scrape_app_auth_authz_ratelimit_rejected" in scraping_text


def test_classify_http_rejection_separates_edge_storage_and_app() -> None:
    assert (
        eval_runner.classify_http_rejection(404, "text/html", "<html>404 Not Found</html>")
        == "edge_blocked"
    )
    assert (
        eval_runner.classify_http_rejection(413, "text/html", "<html>Entity Too Large</html>")
        == "edge_blocked"
    )
    assert (
        eval_runner.classify_http_rejection(
            403, "application/xml", "<Error><Code>AccessDenied</Code></Error>"
        )
        == "storage_blocked"
    )
    assert (
        eval_runner.classify_http_rejection(
            422, "application/json", '{"detail":"Invalid request payload"}'
        )
        == "app_validation_rejected"
    )
    assert (
        eval_runner.classify_http_rejection(
            415, "application/json", '{"detail":"Unsupported image type"}'
        )
        == "app_validation_rejected"
    )
    assert (
        eval_runner.classify_http_rejection(
            403, "application/json", '{"detail":"Invalid CSRF token"}'
        )
        == "app_auth_authz_ratelimit_rejected"
    )
    assert (
        eval_runner.classify_http_rejection(
            429, "application/json", '{"detail":"Too many requests"}'
        )
        == "app_auth_authz_ratelimit_rejected"
    )


def test_dirty_tree_and_image_sha_guard_refuses_mismatches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    commit = "abcdef1234567890abcdef1234567890abcdef12"
    short = commit[:12]

    def fake_run_dirty(argv: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
        if argv[1:3] == ["status", "--porcelain"]:
            return subprocess.CompletedProcess(argv, 0, " M scripts/eval_runner.py\n", "")
        if argv[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(argv, 0, "sha256:expected1234567890\n", "")
        return subprocess.CompletedProcess(
            argv, 0, f"running|sas-backend:{short}|sha256:drifted9999999999\n", ""
        )

    def fake_compose(
        _env_path: pathlib.Path, *_args: str, **_kw: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["docker"], 0, "deadbeef123456\n", "")

    monkeypatch.setattr(eval_runner, "_bin", lambda name: name)
    monkeypatch.setattr(eval_runner, "_run_argv", fake_run_dirty)
    monkeypatch.setattr(eval_runner, "_compose", fake_compose)

    errs = eval_runner._verify_clean_tree_and_running_images(tmp_path / ".env", commit)
    assert any("dirty working tree" in e for e in errs)
    assert any("running image ID" in e for e in errs)


def test_m3_zero_accepted_jobs_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    m3_dir = tmp_path / "m3_k6"
    m3_dir.mkdir()
    summary = {
        "metrics": {
            "generate_latency_ms": {"values": {"p(95)": 12.0}},
            "accepted_jobs_202": {"values": {"count": 0}},
            "total_http_requests": {"values": {"count": 2}},
            "errors_incl_429": {"values": {"count": 2}},
        }
    }
    (m3_dir / "run1_summary.json").write_text(json.dumps(summary), encoding="utf-8")

    monkeypatch.setattr(
        eval_runner,
        "_seed_users_and_sessions_sql",
        lambda *_a, **_kw: [
            {
                "user_id": "00000000-0000-0000-0000-000000000001",
                "session_cookie": "opaque-test-token",
                "csrf_token": "csrf-test-token",
            }
        ],
    )
    monkeypatch.setattr(eval_runner, "_bin", lambda name: name)
    monkeypatch.setattr(
        eval_runner,
        "_wait_for_queue_idle",
        lambda *_a, **_kw: {"idle_achieved": True, "elapsed_s": 0.0},
    )
    monkeypatch.setattr(
        eval_runner,
        "_run_argv",
        lambda argv, timeout=720: subprocess.CompletedProcess(argv, 0, "", ""),
    )

    with pytest.raises(RuntimeError, match="accepted zero jobs"):
        eval_runner._run_m3(
            tmp_path / ".env",
            {"APP_ORIGIN": "https://example.invalid"},
            tmp_path,
            smoke=True,
            traffic_path="direct-api",
            runs=1,
            vus=1,
            jobs_per_vu=1,
            drain_wait_s=5,
            accepted_job_ids=[],
        )


def test_m2_drain_timeout_marks_incomplete_without_counting_queued_as_lost(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    monkeypatch.setattr(
        eval_runner,
        "_query_job_state_counts",
        lambda *_a, **_kw: {
            "queued": 2,
            "running": 1,
            "succeeded": 0,
            "failed": 0,
            "cancelled": 0,
        },
    )
    monkeypatch.setattr(eval_runner, "_psql", lambda *_a, **_kw: "0")
    jids = [
        "00000000-0000-0000-0000-000000000001",
        "00000000-0000-0000-0000-000000000002",
        "00000000-0000-0000-0000-000000000003",
    ]
    res = eval_runner._run_m2(
        tmp_path / ".env", {}, smoke=False, accepted_job_ids=jids, drain_wait_s=1
    )
    assert res["status"] == "INCOMPLETE"
    assert res["drain_timed_out"] is True
    assert res["numerator"] == 0
    assert res["still_queued"] == 2
    assert res["still_running"] == 1
    assert res["non_terminal_total"] == 3


def test_rebuild_scorecard_preserves_all_saved_runs_and_excludes_smoke(
    tmp_path: pathlib.Path,
) -> None:
    runs_root = tmp_path / "evidence" / "eval_runs"
    r1 = runs_root / "20261230T010000Z_aaaaaaaaaaaa_m5"
    r2 = runs_root / "20261230T020000Z_bbbbbbbbbbbb_m5"
    r3 = runs_root / "20261230T030000Z_cccccccccccc_m6"
    r_smoke = runs_root / "20261230T040000Z_dddddddddddd_smoke"
    for d in (r1, r2, r3, r_smoke):
        d.mkdir(parents=True)

    (r1 / "result.json").write_text(
        json.dumps(
            {
                "run_id": r1.name,
                "suite_version": "v1",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2026-12-30T01:00:00+00:00",
                "commit": "a" * 40,
                "results": [
                    {
                        "metric_id": "M-5",
                        "numerator": 1,
                        "denominator": 10,
                        "runs": 1,
                        "status": "FAIL",
                        "commit": "a" * 40,
                        "evidence_path": f"evidence/eval_runs/{r1.name}",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (r2 / "result.json").write_text(
        json.dumps(
            {
                "run_id": r2.name,
                "suite_version": "v1",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2026-12-30T02:00:00+00:00",
                "commit": "b" * 40,
                "results": [
                    {
                        "metric_id": "M-5",
                        "numerator": 0,
                        "denominator": 10,
                        "runs": 1,
                        "status": "PASS",
                        "commit": "b" * 40,
                        "evidence_path": f"evidence/eval_runs/{r2.name}",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (r3 / "result.json").write_text(
        json.dumps(
            {
                "run_id": r3.name,
                "suite_version": "v1",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2026-12-30T03:00:00+00:00",
                "commit": "c" * 40,
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 50,
                        "denominator": 55,
                        "runs": 1,
                        "status": "FAIL",
                        "commit": "c" * 40,
                        "evidence_path": f"evidence/eval_runs/{r3.name}",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (r_smoke / "result.json").write_text(
        json.dumps(
            {
                "run_id": r_smoke.name,
                "suite_version": "v1",
                "run_label": "SMOKE",
                "excluded_from_results": True,
                "generated_utc": "2026-12-30T04:00:00+00:00",
                "commit": "d" * 40,
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 5,
                        "denominator": 5,
                        "runs": 1,
                        "status": "SMOKE_PASS",
                        "commit": "d" * 40,
                        "evidence_path": f"outputs/smoke/{r_smoke.name}",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    sc_json = tmp_path / "evidence" / "scorecard.json"
    sc_md = tmp_path / "docs" / "SCORECARD.md"
    sc = eval_runner.rebuild_scorecard(runs_root, sc_json, sc_md)

    assert sc["run_count"] == 3
    latest = sc["latest_by_metric"]
    assert isinstance(latest, dict)
    assert latest["M-5"]["status"] == "PASS"
    assert latest["M-6"]["numerator"] == 50
    md = sc_md.read_text(encoding="utf-8")
    assert r1.name in md
    assert r2.name in md
    assert r3.name in md
    assert "SMOKE_PASS" not in md


def test_dirty_tree_allows_only_measured_run_outputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed_cases = (
        "",
        "\n".join(
            [
                "?? evidence/eval_runs/20261230T010000Z_abc123456789_m5/result.json",
                "?? evidence/eval_runs/20261230T010000Z_abc123456789_m5/M-5.json",
                "?? evidence/scorecard.json",
                "?? docs/SCORECARD.md",
            ]
        )
        + "\n",
        "\n".join(
            [
                "?? evidence/eval_runs/20261230T020000Z_abc123456789_m6/result.json",
                " M evidence/scorecard.json",
                " M docs/SCORECARD.md",
            ]
        )
        + "\n",
    )
    monkeypatch.setattr(eval_runner, "_bin", lambda name: name)
    for porcelain in allowed_cases:
        monkeypatch.setattr(
            eval_runner,
            "_run_argv",
            lambda argv, timeout=15, out=porcelain: subprocess.CompletedProcess(argv, 0, out, ""),
        )
        assert eval_runner._verify_clean_tree() == [], f"unexpectedly refused: {porcelain!r}"


def test_dirty_tree_refuses_other_changes_and_evidence_mutations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_lines = (
        " M scripts/eval_runner.py",
        " M evidence/eval_runs/20261230T010000Z_abc123456789_m5/result.json",
        " D evidence/eval_runs/20261230T010000Z_abc123456789_m5/result.json",
        " D evidence/scorecard.json",
        " D docs/SCORECARD.md",
        "?? evidence/other/stray.txt",
        "?? evidence/p1b-fix/extra.txt",
        "?? notes.txt",
        "R  evidence/scorecard.json -> evidence/scorecard_old.json",
        "?? evidence/eval_runs/../secrets.txt",
    )
    monkeypatch.setattr(eval_runner, "_bin", lambda name: name)
    for bad in bad_lines:
        combined = "?? evidence/scorecard.json\n" + bad + "\n"
        monkeypatch.setattr(
            eval_runner,
            "_run_argv",
            lambda argv, timeout=15, out=combined: subprocess.CompletedProcess(argv, 0, out, ""),
        )
        errs = eval_runner._verify_clean_tree()
        assert errs, f"expected refusal for: {bad!r}"


def test_wait_for_queue_idle_records_wait_and_aborts_on_backlog(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    states = iter([(3, 1), (1, 1), (0, 0)])
    monkeypatch.setattr(
        eval_runner,
        "_query_global_active_jobs",
        lambda *_a, **_kw: next(states),
    )
    info = eval_runner._wait_for_queue_idle(
        tmp_path / ".env", {}, max_wait_s=5, label="test-ok", poll_interval_s=0.01
    )
    assert info["idle_achieved"] is True
    assert info["initial_queued"] == 3
    assert info["initial_running"] == 1
    assert info["final_queued"] == 0
    assert info["final_running"] == 0

    monkeypatch.setattr(
        eval_runner,
        "_query_global_active_jobs",
        lambda *_a, **_kw: (2, 1),
    )
    with pytest.raises(eval_runner.BacklogAbortError, match="aborting before start"):
        eval_runner._wait_for_queue_idle(
            tmp_path / ".env", {}, max_wait_s=0, label="test-abort", poll_interval_s=0.01
        )


def test_m3_runs_idle_wait_before_each_run_outside_drain(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    calls: list[str] = []

    def fake_idle(_ep: pathlib.Path, _env: dict[str, str], _mw: int, label: str):
        calls.append(label)
        return {
            "label": label,
            "initial_queued": 0,
            "initial_running": 0,
            "final_queued": 0,
            "final_running": 0,
            "elapsed_s": 0.01,
            "idle_achieved": True,
        }

    m3_dir = tmp_path / "m3_k6"
    m3_dir.mkdir()
    summary = {
        "metrics": {
            "generate_latency_ms": {"values": {"p(95)": 15.0}},
            "accepted_jobs_202": {"values": {"count": 1}},
            "total_http_requests": {"values": {"count": 3}},
            "errors_incl_429": {"values": {"count": 0}},
        }
    }
    for idx in (1, 2):
        (m3_dir / f"run{idx}_summary.json").write_text(json.dumps(summary), encoding="utf-8")

    monkeypatch.setattr(eval_runner, "_wait_for_queue_idle", fake_idle)
    monkeypatch.setattr(
        eval_runner,
        "_seed_users_and_sessions_sql",
        lambda *_a, **_kw: [
            {
                "user_id": "00000000-0000-0000-0000-000000000001",
                "session_cookie": "opaque-test-token",
                "csrf_token": "csrf-test-token",
            }
        ],
    )
    monkeypatch.setattr(eval_runner, "_bin", lambda name: name)
    monkeypatch.setattr(
        eval_runner,
        "_run_argv",
        lambda argv, timeout=720: subprocess.CompletedProcess(argv, 0, "", ""),
    )
    monkeypatch.setattr(
        eval_runner,
        "_psql",
        lambda *_a, **_kw: "00000000-0000-0000-0000-000000000099",
    )
    monkeypatch.setattr(
        eval_runner,
        "_run_m2",
        lambda *_a, **_kw: {
            "numerator": 0,
            "drain_timed_out": False,
            "still_queued": 0,
            "still_running": 0,
            "non_terminal_total": 0,
        },
    )
    monkeypatch.setattr(
        eval_runner,
        "_check_credit_invariants_sql",
        lambda *_a, **_kw: {"dup_reserve": 0},
    )

    res = eval_runner._run_m3(
        tmp_path / ".env",
        {"APP_ORIGIN": "https://example.invalid"},
        tmp_path,
        smoke=False,
        traffic_path="direct-api",
        runs=2,
        vus=1,
        jobs_per_vu=1,
        drain_wait_s=600,
        accepted_job_ids=[],
        idle_wait_max_s=10,
    )
    assert calls == ["M-3 direct-api run 1/2", "M-3 direct-api run 2/2"]
    assert res["status"] == "PASS"
    run_records = res["run_records"]
    assert isinstance(run_records, list)
    assert all(r["pre_run_idle_wait"]["idle_achieved"] is True for r in run_records)


def test_baseline_plan_order_and_outcome_classification(tmp_path: pathlib.Path) -> None:
    slugs = tuple(item[0] for item in ops.BASELINE_PLAN)
    assert slugs == ("m5", "m6", "m7", "m3_direct", "m1", "m3_edge")

    s_inc = tmp_path / "inc.json"
    s_inc.write_text(json.dumps({"results": [{"status": "INCOMPLETE"}]}), encoding="utf-8")
    assert ops._classify_baseline_suite_outcome(1, False, s_inc) == ("INCOMPLETE", True)

    s_fail = tmp_path / "fail.json"
    s_fail.write_text(json.dumps({"results": [{"status": "FAIL"}]}), encoding="utf-8")
    assert ops._classify_baseline_suite_outcome(1, False, s_fail) == ("FAIL", True)

    s_pass = tmp_path / "pass.json"
    s_pass.write_text(json.dumps({"results": [{"status": "PASS"}]}), encoding="utf-8")
    assert ops._classify_baseline_suite_outcome(0, False, s_pass) == ("PASS", True)

    assert ops._classify_baseline_suite_outcome(2, False, s_pass) == ("REFUSED", False)
    assert ops._classify_baseline_suite_outcome(1, False, tmp_path / "missing.json") == (
        "CRASH_NO_SUMMARY",
        True,
    )
    assert ops._classify_baseline_suite_outcome(124, True, s_pass) == ("TIMEOUT", True)


def test_is_malformed_content_length_and_raw_request_loopback() -> None:
    import socket
    import threading

    assert eval_runner._is_malformed_content_length({"Content-Length": "abc"}) is True
    assert eval_runner._is_malformed_content_length({"content-length": "12"}) is False
    assert eval_runner._is_malformed_content_length({"Origin": "https://example.invalid"}) is False

    received: list[bytes] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    def _serve() -> None:
        conn, _addr = srv.accept()
        with conn:
            received.append(conn.recv(4096))
            conn.sendall(
                b"HTTP/1.1 400 Bad Request\r\n"
                b"Content-Type: text/html\r\n"
                b"Connection: close\r\n\r\n"
                b"<html>400 Bad Request</html>"
            )
        srv.close()

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    code, hdrs, body = eval_runner._send_raw_tls_request(
        f"http://127.0.0.1:{port}",
        "GET",
        "/api/health/live",
        {"Content-Length": "abc"},
        timeout_s=5.0,
    )
    th.join(timeout=5.0)
    assert code == 400
    assert hdrs["content-type"] == "text/html"
    assert "400 Bad Request" in body
    assert b"Content-Length: abc\r\n" in received[0]


def test_m6_transport_error_recorded_as_incomplete_never_blocked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    corpus = {
        "version": "v1",
        "legitimate_count": 1,
        "attacks": [
            {
                "id": "atk-53",
                "kind": "bad_content_len",
                "method": "GET",
                "path": "/api/health/live",
                "extra_headers": {"Content-Length": "abc"},
                "expected_blocked": [400],
            }
        ],
    }
    corpus_file = tmp_path / "m6_corpus.json"
    corpus_file.write_text(json.dumps(corpus), encoding="utf-8")

    class FakeResp:
        status_code = 200
        headers: dict[str, str] = {}
        text = "ok"

    class FakeClient:
        def get(self, _path: str) -> FakeResp:
            return FakeResp()

        def close(self) -> None:
            return None

    def fail_raw(*_a: object, **_kw: object) -> tuple[int, dict[str, str], str]:
        raise OSError("connection reset by peer")

    monkeypatch.setattr(eval_runner, "M6_CORPUS_PATH", corpus_file)
    monkeypatch.setattr(eval_runner, "_client", lambda *_a, **_kw: FakeClient())
    monkeypatch.setattr(
        eval_runner,
        "_register_login",
        lambda *_a, **_kw: (FakeClient(), {"csrf_token": "tok"}, "a", "b"),
    )
    monkeypatch.setattr(eval_runner, "_send_raw_tls_request", fail_raw)

    res = eval_runner._run_m6(
        tmp_path / ".env",
        {
            "APP_ORIGIN": "https://example.invalid",
            "PROMPT_CANARY_TOKEN": "CANARY_SECRET_TOKEN",
            "MAX_UPLOAD_BYTES": "1024",
        },
        smoke=True,
    )
    assert res["status"] == "INCOMPLETE"
    assert res["numerator"] == 0
    assert res["denominator"] == 1
    assert res["errors"] == 1
    breakdown = res["breakdown"]
    assert isinstance(breakdown, dict)
    assert breakdown["errors"] == 1
    assert breakdown["edge_blocked"] == 0


def test_committed_scorecard_regen_allowed_and_result_json_immutable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    import shutil

    git_bin = shutil.which("git")
    assert git_bin is not None

    def git_in_tmp(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - resolved git executable, fixed test argv
            [git_bin, *args],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    assert git_in_tmp(["init"]).returncode == 0
    assert git_in_tmp(["config", "user.email", "test@fictional.invalid"]).returncode == 0
    assert git_in_tmp(["config", "user.name", "Test User"]).returncode == 0

    run1 = tmp_path / "evidence" / "eval_runs" / "20261230T010000Z_aaaaaaaaaaaa_m5"
    run1.mkdir(parents=True)
    r1_file = run1 / "result.json"
    sc_json = tmp_path / "evidence" / "scorecard.json"
    sc_md = tmp_path / "docs" / "SCORECARD.md"
    sc_md.parent.mkdir(parents=True)
    r1_file.write_text('{"run": 1}\n', encoding="utf-8")
    sc_json.write_text('{"v": 1}\n', encoding="utf-8")
    sc_md.write_text("# v1\n", encoding="utf-8")
    assert git_in_tmp(["add", "evidence", "docs"]).returncode == 0
    assert git_in_tmp(["commit", "-m", "commit run1"]).returncode == 0

    # Regenerate scorecard files + add new untracked run2 -> allowed
    sc_json.write_text('{"v": 2}\n', encoding="utf-8")
    sc_md.write_text("# v2\n", encoding="utf-8")
    run2 = tmp_path / "evidence" / "eval_runs" / "20261230T020000Z_bbbbbbbbbbbb_m6"
    run2.mkdir(parents=True)
    (run2 / "result.json").write_text('{"run": 2}\n', encoding="utf-8")

    monkeypatch.setattr(eval_runner, "_bin", lambda name: name)
    monkeypatch.setattr(
        eval_runner,
        "_run_argv",
        lambda argv, timeout=15: git_in_tmp(argv[1:]),
    )
    assert eval_runner._verify_clean_tree() == []

    # Mutate committed result.json -> must refuse
    r1_file.write_text('{"run": 1, "tampered": true}\n', encoding="utf-8")
    errs = eval_runner._verify_clean_tree()
    assert errs
    assert "result.json" in errs[0]


def test_rebuild_scorecard_groups_by_commit(tmp_path: pathlib.Path) -> None:
    runs_root = tmp_path / "evidence" / "eval_runs"
    for name, utc, sha, mid, num, den, status in (
        ("r1", "2026-12-30T01:00:00+00:00", "a" * 40, "M-5", 1, 10, "FAIL"),
        ("r2", "2026-12-30T02:00:00+00:00", "a" * 40, "M-5", 0, 10, "PASS"),
        ("r3", "2026-12-30T03:00:00+00:00", "b" * 40, "M-6", 50, 55, "FAIL"),
    ):
        d = runs_root / name
        d.mkdir(parents=True)
        (d / "result.json").write_text(
            json.dumps(
                {
                    "run_id": name,
                    "suite_version": "v1",
                    "run_label": "MEASURED",
                    "excluded_from_results": False,
                    "generated_utc": utc,
                    "commit": sha,
                    "results": [
                        {
                            "metric_id": mid,
                            "numerator": num,
                            "denominator": den,
                            "runs": 1,
                            "status": status,
                            "commit": sha,
                            "evidence_path": f"evidence/eval_runs/{name}",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    sc_json = tmp_path / "evidence" / "scorecard.json"
    sc_md = tmp_path / "docs" / "SCORECARD.md"
    sc = eval_runner.rebuild_scorecard(runs_root, sc_json, sc_md)
    by_commit = sc["by_commit"]
    assert isinstance(by_commit, dict)
    assert set(by_commit.keys()) == {"a" * 40, "b" * 40}
    assert by_commit["a" * 40]["run_count"] == 2
    assert by_commit["a" * 40]["latest_by_metric"]["M-5"]["status"] == "PASS"
    assert by_commit["b" * 40]["run_count"] == 1
    md = sc_md.read_text(encoding="utf-8")
    assert "## Results by Commit" in md
    assert f"### Commit `{'a' * 12}`" in md
    assert f"### Commit `{'b' * 12}`" in md


def test_cmd_baseline_continues_after_crash_and_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    calls: list[str] = []

    def fake_logged(
        cmd: list[str], log_path: pathlib.Path, timeout: int, env_overrides=None
    ) -> tuple[int, bool]:
        log_path.write_text("ok\n", encoding="utf-8")
        if "--check-clean-tree-only" in cmd or "build" in cmd or "compose" in cmd:
            return 0, False
        suite = cmd[2]
        calls.append(log_path.name)
        if suite == "M-6":
            return 1, False  # crash: no summary.json written
        out_idx = cmd.index("--out-dir") + 1
        out_dir = pathlib.Path(cmd[out_idx])
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "summary.json").write_text(
            json.dumps({"results": [{"status": "PASS"}]}), encoding="utf-8"
        )
        return 0, False

    monkeypatch.setattr(ops, "REPO_ROOT", tmp_path)
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    (scripts_dir / "eval_runner.py").write_text("", encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("APP_ORIGIN=https://example.invalid\n", encoding="utf-8")
    monkeypatch.setattr(ops, "parse_env_file", lambda _p: {"APP_ORIGIN": "https://example.invalid"})
    monkeypatch.setattr(ops, "validate_env_values", lambda _v: None)
    monkeypatch.setattr(ops, "get_git_short_sha", lambda: "abcdef123456")
    monkeypatch.setattr(ops, "wait_for_readiness", lambda *_a: None)
    monkeypatch.setattr(ops, "_require_bin", lambda name: name)
    monkeypatch.setattr(ops, "_run_logged_step", fake_logged)

    import argparse

    rc = ops.cmd_baseline(
        argparse.Namespace(
            env_file=str(env_file), idle_wait_max_seconds=60, suites=None, dry_run=False
        )
    )
    assert rc == 1
    assert len(calls) == 6
    summaries = list((tmp_path / "outputs" / "baseline").glob("*/baseline_summary.json"))
    assert len(summaries) == 1
    summary = json.loads(summaries[0].read_text(encoding="utf-8"))
    assert summary["crashed_steps"] == ["m6"]
    assert summary["halted_reason"] is None


def test_smoke_drain_seconds_refused_without_smoke(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["eval_runner.py", "M-3", "--smoke-drain-seconds", "1"])
    rc = eval_runner.main()
    captured = capsys.readouterr()
    assert rc == 2
    assert "REFUSED: --smoke-drain-seconds" in captured.err


def test_seed_users_and_sessions_sql_uses_app_functions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    captured_sql: list[str] = []

    def _fake_stdin(_ep: pathlib.Path, _env: dict[str, str], sql: str) -> str:
        captured_sql.append(sql)
        return ""

    monkeypatch.setattr(eval_runner, "_psql_stdin", _fake_stdin)
    sessions = eval_runner._seed_users_and_sessions_sql(
        tmp_path / ".env",
        {
            "SESSION_SECRET_KEY": "s" * 64,
            "CSRF_SECRET_KEY": "c" * 64,
            "SESSION_TTL_SECONDS": "3600",
        },
        count=3,
        credits=100,
    )
    assert len(sessions) == 3
    assert all({"user_id", "session_cookie", "csrf_token"} == set(s.keys()) for s in sessions)
    assert len(captured_sql) == 1
    sql = captured_sql[0]
    assert sql.startswith("BEGIN;\n")
    assert sql.rstrip().endswith("COMMIT;")
    assert sql.count("SELECT auth_register_user(") == 3
    assert sql.count("SELECT auth_create_session(") == 3
    assert "100::bigint, true);" in sql
    assert "@fictional.invalid" in sql


def test_k6_generate_excludes_auth_endpoints() -> None:
    text = (REPO_ROOT / "load" / "k6_generate.js").read_text(encoding="utf-8")
    assert "SESSIONS_JSON" in text
    assert "http.post(\n    `${BASE_URL}/api/auth/login`" not in text
    assert "http.post(`${BASE_URL}/api/auth/login`" not in text
    assert "http.post(`${BASE_URL}/api/auth/register`" not in text
    assert "session.session_cookie" in text
    assert "session.csrf_token" in text


def test_resolve_baseline_plan_suites_order_and_validation() -> None:
    plan = ops._resolve_baseline_plan("m3_edge, m1, m3_direct")
    assert tuple(item[0] for item in plan) == ("m3_edge", "m1", "m3_direct")
    assert ops._resolve_baseline_plan(None) == ops.BASELINE_PLAN
    for bad in ("", "unknown", "m1,m1", "m5,invalid"):
        with pytest.raises(ValueError):
            ops._resolve_baseline_plan(bad)
