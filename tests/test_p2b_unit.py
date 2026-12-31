"""Unit tests for P2b hardening config: CRS PL1, rate limits, headers, and F-004/F-005/F-009."""

from __future__ import annotations

import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_edge_dockerfile_pins_crs_image_with_digest_and_non_root() -> None:
    text = (REPO_ROOT / "infra" / "edge" / "Dockerfile").read_text(encoding="utf-8")
    assert "owasp/modsecurity-crs:4.25.2-nginx-alpine-202611300311-lts@sha256:" in text
    assert "USER 101:101" in text
    assert 'ENTRYPOINT ["nginx", "-g", "daemon off;"]' in text


def test_modsecurity_uses_pl1_and_omits_sensitive_audit_parts() -> None:
    modsec = (REPO_ROOT / "infra" / "edge" / "modsecurity.conf").read_text(encoding="utf-8")
    setup = (REPO_ROOT / "infra" / "edge" / "modsecurity-setup.conf").read_text(encoding="utf-8")
    assert "SecRuleEngine On" in modsec
    assert "SecAuditLogParts AHZ" in modsec
    assert "setvar:tx.blocking_paranoia_level=1" in setup
    assert "setvar:tx.inbound_anomaly_score_threshold=5" in setup
    assert "setvar:tx.outbound_anomaly_score_threshold=4" in setup
    assert "owasp-crs/rules/*.conf" in setup


def test_edge_nginx_has_rate_limits_path_blocks_and_clears_server_header() -> None:
    conf = (REPO_ROOT / "infra" / "edge" / "nginx.conf").read_text(encoding="utf-8")
    headers = (REPO_ROOT / "infra" / "edge" / "security-headers.conf").read_text(encoding="utf-8")
    assert "ngx_http_modsecurity_module.so" in conf
    assert "ngx_http_headers_more_filter_module.so" in conf
    assert "more_clear_headers Server;" in conf
    assert "merge_slashes off;" in conf
    assert "limit_req_status 429;" in conf
    assert "limit_conn_status 429;" in conf
    for zone in ("spa_zone", "api_health_zone", "api_auth_zone", "api_data_zone", "storage_zone"):
        assert f"zone={zone}:" in conf
    assert "location ~ /\\.(?!well-known/)" in conf
    assert "map|bak|old|swp|sql|ini|env" in conf
    assert "ctl:auditEngine=Off" in (
        REPO_ROOT / "infra" / "edge" / "modsecurity-setup.conf"
    ).read_text(encoding="utf-8")
    assert "unsafe-inline" not in headers
    assert "Cross-Origin-Opener-Policy" in headers
    assert "Cross-Origin-Resource-Policy" in headers
    assert "style-src 'self';" in headers


def test_backend_and_frontend_do_not_duplicate_edge_headers() -> None:
    main_py = (REPO_ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    fe_conf = (REPO_ROOT / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    app_tsx = (REPO_ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    assert 'response.headers["X-Frame-Options"]' not in main_py
    assert 'response.headers["X-Content-Type-Options"]' not in main_py
    assert 'response.headers["Referrer-Policy"]' not in main_py
    assert "X-Content-Type-Options" not in fe_conf
    assert "style={{" not in app_tsx


def test_cmd_evidence_writes_metadata_on_oserror_and_flags_empty_dir(
    tmp_path: pathlib.Path, capsys: object
) -> None:
    import argparse
    import json
    import sys

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import ops

    missing_out = tmp_path / "missing_bin_run"
    rc = ops.cmd_evidence(
        argparse.Namespace(
            out_dir=str(missing_out),
            timeout=10,
            env_file=str(tmp_path / "absent.env"),
            sanitize=True,
            command=["--", "nonexistent_binary_p2br_test"],
        )
    )
    assert rc == 127
    assert (missing_out / "stdout.txt").is_file()
    assert (missing_out / "stderr.txt").is_file()
    meta = json.loads((missing_out / "metadata.json").read_text(encoding="utf-8"))
    assert meta["exit_code"] == 127
    assert "failed to execute command" in (missing_out / "stderr.txt").read_text(encoding="utf-8")

    # Existing empty directory: refuse overwrite and note emptiness.
    empty_dir = tmp_path / "empty_run"
    empty_dir.mkdir()
    rc_empty = ops.cmd_evidence(
        argparse.Namespace(
            out_dir=str(empty_dir),
            timeout=10,
            env_file=str(tmp_path / "absent.env"),
            sanitize=True,
            command=["--", sys.executable, "-c", "print('ok')"],
        )
    )
    assert rc_empty == 2
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "empty" in captured.err


def test_m6_records_legitimate_status_counts_and_updated_waf_note(
    monkeypatch: object, tmp_path: pathlib.Path
) -> None:
    import json
    import sys

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import eval_runner

    corpus = {"version": "v1", "legitimate_count": 3, "attacks": []}
    corpus_file = tmp_path / "m6.json"
    corpus_file.write_text(json.dumps(corpus), encoding="utf-8")

    statuses = iter([200, 429, 429])

    class FakeResp:
        def __init__(self, code: int) -> None:
            self.status_code = code
            self.headers: dict[str, str] = {}
            self.text = ""

    class FakeClient:
        def get(self, _path: str) -> FakeResp:
            return FakeResp(next(statuses))

        def close(self) -> None:
            return None

    monkeypatch.setattr(eval_runner, "M6_CORPUS_PATH", corpus_file)  # type: ignore[attr-defined]
    monkeypatch.setattr(eval_runner, "_client", lambda *_a, **_kw: FakeClient())  # type: ignore[attr-defined]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        eval_runner,
        "_register_login",
        lambda *_a, **_kw: (FakeClient(), {"csrf_token": "tok"}, "a", "b"),
    )
    res = eval_runner._run_m6(
        tmp_path / ".env",
        {
            "APP_ORIGIN": "https://example.invalid",
            "PROMPT_CANARY_TOKEN": "CANARY_SECRET_TOKEN",
            "MAX_UPLOAD_BYTES": "1024",
        },
        smoke=True,
    )
    assert res["legitimate_false_positives"] == 2
    assert res["legitimate_status_counts"] == {"200": 1, "429": 2}
    assert "not deployed yet" not in str(res["waf_note"])
    assert "OWASP CRS v4.25.2" in str(res["waf_note"])
