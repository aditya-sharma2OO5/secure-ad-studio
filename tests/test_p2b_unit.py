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


def test_logout_uses_own_bucket_and_revokes_on_redis_outage(
    monkeypatch: object, capsys: object
) -> None:
    import sys
    import uuid
    from collections.abc import Iterator
    from contextlib import contextmanager

    import redis
    from fastapi.testclient import TestClient

    sys.path.insert(0, str(REPO_ROOT / "backend"))
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    from test_p1a_unit import _valid_env

    for k, v in _valid_env(USER_WRITE_RATE_LIMIT_PER_WINDOW=2, API_RATE_WINDOW_SECONDS=60).items():
        monkeypatch.setenv(k, str(v))  # type: ignore[attr-defined]

    class FakeEngine:
        def dispose(self) -> None:
            return None

    import app.db as db_mod

    monkeypatch.setattr(db_mod, "create_db_engine", lambda _s: FakeEngine())  # type: ignore[attr-defined]
    monkeypatch.setattr(db_mod, "create_session_factory", lambda _e: object())  # type: ignore[attr-defined]

    import app.main as main_mod
    from app.auth_deps import AuthenticatedUser, require_csrf
    from app.metrics import get_api_metrics

    counts = iter([2, 3])
    raise_redis = False
    recorded_keys: list[str] = []
    executed_sql: list[str] = []

    class FakePipe:
        def incr(self, key: str) -> None:
            recorded_keys.append(key)

        def expire(self, _key: str, _ttl: int) -> None:
            return None

        def execute(self) -> list[int]:
            if raise_redis:
                raise redis.RedisError("simulated redis outage")
            return [next(counts)]

    class FakeRedis:
        def __init__(self, **_kwargs: object) -> None:
            return None

        def pipeline(self, transaction: bool = True) -> FakePipe:
            assert transaction is True
            return FakePipe()

        def close(self) -> None:
            return None

    class FakeSession:
        def execute(self, stmt: object, _params: object | None = None) -> None:
            executed_sql.append(str(stmt))

    @contextmanager
    def fake_tx_scope(_sf: object) -> Iterator[FakeSession]:
        yield FakeSession()

    monkeypatch.setattr(main_mod.redis, "Redis", FakeRedis)  # type: ignore[attr-defined]
    monkeypatch.setattr(main_mod, "transaction_scope", fake_tx_scope)  # type: ignore[attr-defined]
    monkeypatch.setattr(main_mod, "set_rls_context", lambda *_a: None)  # type: ignore[attr-defined]

    api_metrics = get_api_metrics()
    metric_sample = api_metrics.rate_limit_unavailable_total.labels(
        action="logout", mode="degraded_allow_logout"
    )
    before_unavail = float(metric_sample._value.get())  # noqa: SLF001

    app = main_mod.create_app()
    fake_user = AuthenticatedUser(
        user_id=uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        session_id=uuid.UUID("11111111-2222-3333-4444-555555555555"),
        email="fictional-logout@example.invalid",
        role="user",
        csrf_token=uuid.uuid4().hex,
        is_fictional=True,
        is_synthetic=False,
    )
    app.dependency_overrides[require_csrf] = lambda: fake_user

    with TestClient(app) as client:
        ok_resp = client.post("/api/auth/logout")
        assert ok_resp.status_code == 200
        assert ok_resp.json() == {"status": "logged_out"}

        limited_resp = client.post("/api/auth/logout")
        assert limited_resp.status_code == 429
        assert limited_resp.headers.get("retry-after") == "60"
        assert limited_resp.json() == {"detail": "Too many requests"}

        executed_sql.clear()
        raise_redis = True
        outage_resp = client.post("/api/auth/logout")
        assert outage_resp.status_code == 200
        assert outage_resp.json() == {"status": "logged_out"}
        assert "set-cookie" in outage_resp.headers

    captured_out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert len(recorded_keys) == 3
    assert all(k.startswith("rl:user:logout:") for k in recorded_keys)
    assert any("UPDATE sessions SET revoked_at = now()" in q for q in executed_sql)
    after_unavail = float(metric_sample._value.get())  # noqa: SLF001
    assert after_unavail == before_unavail + 1.0
    assert '"level":"ERROR"' in captured_out
    assert "per-user rate limiter unavailable" in captured_out
    assert '"action":"logout"' in captured_out
    assert '"mode":"degraded_allow_logout"' in captured_out

    # Ensure POST /api/products remains on the separate 'write' bucket (not 'logout').
    main_src = (REPO_ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    products_block = main_src.split("async def upload_product(", 1)[1].split("clean_name =", 1)[0]
    assert '_enforce_user_rate_limit(user, "write"' in products_block


def test_docs_evidence_citations_exist() -> None:
    import re

    pat = re.compile(r"evidence/[A-Za-z0-9_./-]+")
    checked = 0
    missing: list[str] = []
    for doc_path in sorted((REPO_ROOT / "docs").rglob("*.md")):
        text = doc_path.read_text(encoding="utf-8")
        for match in pat.finditer(text):
            raw_ref = match.group(0)
            end_pos = match.end()
            # Skip directory globs/prefixes followed by '*' or placeholders like '<...>'/'{...}'.
            if end_pos < len(text) and text[end_pos] in ("*", "<", "{"):
                continue
            ref = raw_ref.rstrip(".,;:)")
            if ref in ("evidence/", "evidence/eval_runs/", "evidence/eval_runs_v2/"):
                continue
            checked += 1
            if not (REPO_ROOT / ref).exists():
                missing.append(f"{doc_path.relative_to(REPO_ROOT)} -> {ref}")
    assert checked > 0
    assert missing == [], f"Missing evidence citations in docs/: {missing}"


def test_app_tsx_retry_message_em_dash_and_error_isolation() -> None:
    app_tsx = (REPO_ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    assert "\u2014 retrying in" in app_tsx
    assert "settlementPending" in app_tsx
    assert 'clearErrorFor("poll")' in app_tsx
    assert 'clearErrorFor("settlement")' in app_tsx
    assert "refreshWithRetry" in app_tsx
    # Polling effect must hand off settlement refresh instead of awaiting it before cancel.
    poll_block = app_tsx.split("const tick = async () => {", 1)[1].split(
        "useEffect(() => {\n    if (user === null || !settlementPending)", 1
    )[0]
    assert "await refreshSettlementData" not in poll_block
    assert "setSettlementPending(true)" in poll_block
    assert "setError(null)" not in poll_block
