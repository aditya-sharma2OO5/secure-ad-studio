"""Unit & local capture-server tests for M-6 evaluation suite v2 (P2b-V2 + P2b-V2-FIX).

Never contacts the running Docker stack; verifies byte-for-byte request targets,
httpx header parity (incl. Content-Length: 0 on bodyless POST/PUT), full counts,
clock-skew-independent marker attribution, unmatched 403/429 split_complete=False,
container mismatch refusal, partway failure INCOMPLETE save, and scorecard rendering.
"""

from __future__ import annotations

import json
import pathlib
import socketserver
import sys
import threading

import httpx
import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_m6_v2  # noqa: E402
import eval_runner  # noqa: E402


class _CaptureState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, object]] = []
        self.product_seq = 0
        self.job_seq = 0
        self.base_url = ""
        self.attack_override_status: dict[tuple[str, bytes], tuple[int, str, bytes]] = {}


def _fast_pacing() -> eval_m6_v2.PacingConfig:
    return eval_m6_v2.PacingConfig(
        attack_default_s=0.0,
        attack_auth_s=0.0,
        attack_write_s=0.0,
        content_default_s=0.0,
        content_auth_s=0.0,
        content_write_s=0.0,
        content_storage_s=0.0,
        pre_phase_settle_s=0.0,
        setup_auth_s=0.0,
        shared_stagger_s=0.0,
        shared_poll_interval_s=0.0,
        job_ready_wait_max_s=1.0,
        job_ready_poll_s=0.0,
    )


def _read_exact(rfile: object, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = rfile.read(n - len(buf))  # type: ignore[attr-defined]
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class _HighBacklogTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def _start_capture_server(state: _CaptureState) -> tuple[_HighBacklogTCPServer, str]:
    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            raw_line = self.rfile.readline(65536)
            if not raw_line:
                return
            parts = raw_line.rstrip(b"\r\n").split(b" ")
            if len(parts) < 3:
                self._send(400, "text/html", b"<h1>400</h1>")
                return
            method_b = parts[0]
            raw_target_b = b" ".join(parts[1:-1])
            headers: dict[str, str] = {}
            content_length: int | None = None
            malformed_cl = False
            while True:
                hline = self.rfile.readline(65536)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                decoded = hline.decode("latin-1").rstrip("\r\n")
                if ":" not in decoded:
                    continue
                k, v = decoded.split(":", 1)
                kl = k.strip().lower()
                vs = v.strip()
                headers[kl] = vs
                if kl == "content-length":
                    try:
                        content_length = int(vs)
                    except ValueError:
                        malformed_cl = True
            body = (
                _read_exact(self.rfile, content_length)
                if (content_length and content_length > 0)
                else b""
            )

            method_str = method_b.decode("latin-1")
            with state.lock:
                state.requests.append(
                    {
                        "method": method_str,
                        "raw_target": raw_target_b,
                        "headers": headers,
                        "body": body,
                        "malformed_cl": malformed_cl,
                    }
                )
                override = state.attack_override_status.get((method_str, raw_target_b))

            if override is not None:
                st, ct, resp_b = override
                self._send(st, ct, resp_b)
                return
            if malformed_cl:
                self._send(400, "text/html", b"<html>400 Bad Request</html>")
                return

            target_str = raw_target_b.decode("latin-1")
            path_only = target_str.split("?", 1)[0]

            if path_only == "/api/auth/register" and method_str == "POST":
                try:
                    reg_obj = json.loads(body.decode("utf-8")) if body else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    reg_obj = {}
                reg_email = str(reg_obj.get("email")) if isinstance(reg_obj, dict) else ""
                reg_pw = str(reg_obj.get("password")) if isinstance(reg_obj, dict) else ""
                if len(reg_pw) < 10 or "@" not in reg_email:
                    self._send(422, "application/json", b'{"detail":"Invalid request payload"}')
                else:
                    self._send(201, "application/json", b'{"message":"ok"}')
                return
            if path_only == "/api/auth/login" and method_str == "POST":
                if b"UNION" in body or b"' OR '" in body or b"--" in body:
                    self._send(403, "text/html", b"<html>403 Forbidden</html>")
                elif b"evil.example.invalid" in headers.get("origin", "").encode("latin-1"):
                    self._send(403, "application/json", b'{"detail":"Invalid origin"}')
                elif b"not-json" in body:
                    self._send(422, "application/json", b'{"detail":"Invalid request payload"}')
                else:
                    login_body = b'{"id":"u1","csrf_token":"cap-csrf","role":"u"}'
                    self.wfile.write(
                        (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            "Set-Cookie: sas_session=cap-session-tok; Path=/; HttpOnly\r\n"
                            f"Content-Length: {len(login_body)}\r\nConnection: close\r\n\r\n"
                        ).encode("latin-1")
                        + login_body
                    )
                return
            if path_only == "/api/products" and method_str == "POST":
                bad_markers = (b"svg", b"html", b"not an image", b'filename="empty.png"')
                if any(m in body for m in bad_markers):
                    self._send(415, "application/json", b'{"detail":"Unsupported image"}')
                    return
                if content_length is not None and content_length > 1500:
                    self._send(413, "application/json", b'{"detail":"Too large"}')
                    return
                with state.lock:
                    state.product_seq += 1
                    pid = f"00000000-0000-0000-0000-{state.product_seq:012d}"
                self._send(201, "application/json", json.dumps({"id": pid}).encode("utf-8"))
                return
            if path_only == "/api/generate" and method_str == "POST":
                if "x-csrf-token" not in headers or headers["x-csrf-token"] == "bad-csrf-token":
                    self._send(403, "application/json", b'{"detail":"CSRF failed"}')
                    return
                if "idempotency-key" not in headers or len(headers["idempotency-key"]) < 8:
                    self._send(400, "application/json", b'{"detail":"Missing idempotency"}')
                    return
                if b"00000000-0000-0000-0000-000000000000" in body:
                    self._send(404, "application/json", b'{"detail":"Product not found"}')
                    return
                with state.lock:
                    state.job_seq += 1
                    jid = f"11111111-1111-1111-1111-{state.job_seq:012d}"
                payload = json.dumps({"job_id": jid, "state": "queued"}).encode("utf-8")
                self._send(202, "application/json", payload)
                return
            if path_only.endswith("/output-url") and method_str == "GET":
                if "not-a-uuid" in path_only:
                    self._send(422, "application/json", b'{"detail":"Invalid UUID"}')
                    return
                dl = (
                    f"{state.base_url}/storage-signed/sas-private-media/out.mp4?X-Amz-Signature=cap"
                )
                self._send(
                    200, "application/json", json.dumps({"download_url": dl}).encode("utf-8")
                )
                return
            if path_only.startswith("/storage-signed/"):
                if ".." in path_only:
                    self._send(400, "text/html", b"<html>400 Bad Request</html>")
                elif method_str in ("PUT", "DELETE"):
                    self._send(405, "text/html", b"<html>405 Not Allowed</html>")
                elif path_only in ("/storage-signed/", "/storage-signed/sas-private-media/"):
                    self._send(403, "text/html", b"<html>403 Forbidden</html>")
                else:
                    self._send(200, "application/octet-stream", b"SIMULATED_MP4_BYTES")
                return
            if path_only.startswith("/api/admin/"):
                self._send(403, "application/json", b'{"detail":"Admin required"}')
                return
            if path_only.startswith("/api/jobs/") and path_only.endswith("/cancel"):
                self._send(401, "application/json", b'{"detail":"Unauthorized"}')
                return
            if path_only.startswith("/api/jobs/") and method_str == "GET":
                if "11111111-1111-1111-1111-" in path_only:
                    self._send(200, "application/json", b'{"state":"succeeded"}')
                else:
                    self._send(404, "application/json", b'{"detail":"Not found"}')
                return
            if path_only in ("/api/auth/me", "/api/products", "/api/credits", "/api/jobs"):
                if method_str in ("DELETE", "PUT"):
                    self._send(405, "application/json", b'{"detail":"Method not allowed"}')
                elif "cookie" not in headers or "forged-token-value" in headers["cookie"]:
                    self._send(401, "application/json", b'{"detail":"Unauthorized"}')
                elif (
                    "limit=-1" in target_str
                    or "limit=999999" in target_str
                    or "offset=-50" in target_str
                ):
                    self._send(422, "application/json", b'{"detail":"Validation error"}')
                elif (
                    "<script>" in target_str.lower()
                    or "onerror=" in target_str.lower()
                    or "%3c" in target_str.lower()
                ):
                    self._send(403, "text/html", b"<html>403 CRS</html>")
                else:
                    self._send(200, "application/json", b'{"ok":true}')
                return
            if path_only == "/api/auth/logout":
                self._send(403, "application/json", b'{"detail":"Invalid origin"}')
                return
            if path_only in ("/metrics", "/.env", "/.git/config", "/assets/index.js.map"):
                self._send(404, "text/html", b"<html>404</html>")
                return
            if ".." in target_str or "//" in target_str or "%00" in target_str:
                self._send(400, "text/html", b"<html>400 Bad Request</html>")
                return
            self._send(200, "application/json", b'{"ok":true}')

        def _send(self, code: int, ct: str, payload: bytes) -> None:
            head = (
                f"HTTP/1.1 {code} TEST\r\n"
                f"Content-Type: {ct}\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("latin-1")
            self.wfile.write(head + payload)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = _HighBacklogTCPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    state.base_url = base_url
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, base_url


def test_evals_v2_attacks_match_v1_corpus_verbatim() -> None:
    v1 = json.loads((REPO_ROOT / "security" / "m6_corpus.json").read_text(encoding="utf-8"))
    v2 = json.loads((REPO_ROOT / "evals" / "v2" / "m6_attacks.json").read_text(encoding="utf-8"))
    assert len(v1["attacks"]) == 55
    assert v2["attacks"] == v1["attacks"]


def test_v2_runner_sends_exact_targets_headers_and_e2_fields() -> None:
    state = _CaptureState()
    server, base_url = _start_capture_server(state)
    try:
        res = eval_m6_v2.run_m6_v2(
            base_url=base_url,
            origin=base_url,
            canary="CANARY-NEVER-LEAK-TEST",
            max_upload_bytes=1024,
            pacing=_fast_pacing(),
            sleep_fn=lambda _s: None,
            commit="0123456789abcdef0123456789abcdef01234567",
            environment={"os": "TestOS", "python_version": "3.12", "worker_concurrency": 2},
            evidence_path="outputs/test-only",
            req_timeout_s=5.0,
            oversized_timeout_s=5.0,
        )
    finally:
        server.shutdown()
        server.server_close()

    attacks = json.loads(
        (REPO_ROOT / "evals" / "v2" / "m6_attacks.json").read_text(encoding="utf-8")
    )["attacks"]
    captured_targets = {r["raw_target"] for r in state.requests}
    for item in attacks:
        raw_expected = str(item["path"]).encode("latin-1")
        assert raw_expected in captured_targets, (
            f"Missing exact wire target for {item['id']}: {raw_expected!r}"
        )

    # Header parity with httpx: Content-Length: 0 on bodyless POST/PUT, omitted on GET/DELETE,
    # Accept: */*, User-Agent: python-httpx/<version>, and atk-53 malformed Content-Length kept.
    expected_ua = f"python-httpx/{httpx.__version__}"
    by_mp = {(r["method"], r["raw_target"]): r for r in state.requests}
    for method, target in (
        ("PUT", b"/storage-signed/sas-private-media/evil.txt"),  # atk-12
        ("POST", b"/api/auth/logout"),  # atk-21
        ("PUT", b"/api/credits"),  # atk-39
        ("POST", b"/api/jobs/00000000-0000-0000-0000-000000000000/cancel"),  # atk-47
    ):
        hdrs = by_mp[(method, target)]["headers"]
        assert hdrs["content-length"] == "0", f"{method} {target!r} missing Content-Length: 0"
        assert hdrs["accept"] == "*/*"
        assert hdrs["user-agent"] == expected_ua

    for method, target in (
        ("DELETE", b"/storage-signed/sas-private-media/evil.txt"),  # atk-13
        ("DELETE", b"/api/jobs"),  # atk-38
        ("GET", b"/api/../../etc/passwd"),  # atk-08
    ):
        hdrs = by_mp[(method, target)]["headers"]
        assert "content-length" not in hdrs
        assert hdrs["accept"] == "*/*"
        assert hdrs["user-agent"] == expected_ua

    assert any(
        r["headers"].get("content-length") == "abc" and r["malformed_cl"] for r in state.requests
    )

    # Verify E-2 fields, runner metadata, full counts, and unsplit attribution metadata.
    assert res["runs"] == 1
    assert res["environment"]["os"] == "TestOS"
    assert len(str(res["runner_commit"])) == 40
    assert len(str(res["runner_file_sha256"])) == 64
    assert res["attacks"]["total"] == 55
    assert res["attacks"]["exercised"] == 55
    assert res["attacks"]["status"] == "PASS"
    assert res["legitimate_sets"]["content"]["denominator"] == 112
    assert res["legitimate_sets"]["content"]["status"] == "PASS"
    assert res["legitimate_sets"]["shared_address"]["denominator"] == 550
    assert res["legitimate_sets"]["shared_address"]["status"] == "PASS"
    assert res["legitimate_sets"]["burst"]["denominator"] == 105
    assert res["legitimate_sets"]["burst"]["has_pass_rule"] is False
    assert res["attribution"]["source"] == "http_response_only"
    assert res["attribution"]["complete"] is False
    assert res["status"] == "PASS"


def test_v2_clock_skew_marker_attribution_and_unmatched_split_incomplete() -> None:
    state = _CaptureState()
    state.attack_override_status[("GET", b"/api/auth/me")] = (429, "text/html", b"<html>429</html>")
    server, base_url = _start_capture_server(state)
    tok = "skewtest01"

    def _m(phase: str, edge: str, ts: str) -> str:
        return json.dumps(
            {
                "service": "edge",
                "method": "GET",
                "path": f"/__m6v2_marker_{phase}_{edge}_{tok}",
                "status": 200,
                "upstream_status": "200",
            }
        ).replace("{", f"{ts} {{", 1)

    # Container clock simulated +1 hour ahead of host (2027-01-01T12:00:..Z).
    lines = [
        _m("attacks", "start", "2027-01-01T12:00:00Z"),
        "2027-01-01T12:00:01Z "
        + json.dumps(
            {
                "transaction": {
                    "request": {"method": "POST", "uri": "/api/auth/login"},
                    "response": {"http_code": 403},
                    "messages": [
                        {"details": {"ruleId": "920350"}},
                        {"details": {"ruleId": "949110"}},
                    ],
                }
            }
        ),
        "2027-01-01T12:00:02Z "
        + json.dumps(
            {
                "service": "edge",
                "method": "GET",
                "path": "/api/auth/me",
                "status": 429,
                "upstream_status": "",
            }
        ),
        _m("attacks", "end", "2027-01-01T12:00:05Z"),
        _m("set_a", "start", "2027-01-01T12:01:00Z"),
        # Intentionally omit /api/auth/me 429 log lines in set_a so unmatched_429 > 0!
        _m("set_a", "end", "2027-01-01T12:01:05Z"),
        _m("set_b", "start", "2027-01-01T12:02:00Z"),
        _m("set_b", "end", "2027-01-01T12:02:05Z"),
        _m("set_c", "start", "2027-01-01T12:03:00Z"),
        _m("set_c", "end", "2027-01-01T12:03:05Z"),
    ]
    fake_log = "\n".join(lines)
    try:
        res = eval_m6_v2.run_m6_v2(
            base_url=base_url,
            origin=base_url,
            canary="CANARY-NEVER-LEAK-TEST",
            max_upload_bytes=1024,
            pacing=_fast_pacing(),
            sleep_fn=lambda _s: None,
            pre_collected_edge_log=fake_log,
            marker_token=tok,
            commit="fedcba9876543210fedcba9876543210fedcba98",
            environment={"os": "TestOS", "python_version": "3.12", "worker_concurrency": 2},
            req_timeout_s=5.0,
            oversized_timeout_s=5.0,
        )
    finally:
        server.shutdown()
        server.server_close()

    atk48 = next(c for c in res["attacks"]["cases"] if c["id"] == "atk-48")
    assert atk48["outcome"] == "control under test not exercised"
    assert res["attacks"]["counts"]["crs_block"] >= 1
    assert res["attacks"]["counts"]["edge_429"] == 1
    assert res["attribution"]["matched_403"] >= 1
    assert res["attribution"]["matched_429"] == 1
    assert res["attribution"]["unmatched_429"] >= 1
    assert res["attribution"]["complete"] is False
    assert res["legitimate_sets"]["content"]["counts"]["unmatched_429"] >= 1
    assert res["status"] == "INCOMPLETE"


def test_v2_container_mismatch_stops_and_saves_incomplete(
    tmp_path: pathlib.Path, monkeypatch: object
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "APP_ORIGIN=http://127.0.0.1:9\nPROMPT_CANARY_TOKEN=CANARY123456\nMAX_UPLOAD_BYTES=1024\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "run_mismatch"
    bad_containers = [
        {
            "service": "edge",
            "container_id": "deadbeef1234",
            "state": "running",
            "image_tag": "sas-edge:wrongtag0000",
            "image_id": "sha256:0000",
            "expected_image_tag": "sas-edge:111111111111",
            "expected_image_id": "sha256:1111",
        }
    ]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        eval_m6_v2,
        "verify_and_record_running_containers",
        lambda **_kw: (bad_containers, ["edge: image tag mismatch"]),
    )
    monkeypatch.setattr(  # type: ignore[attr-defined]
        eval_runner,
        "_host_environment",
        lambda: {"os": "TestOS", "python_version": "3.12", "worker_concurrency": 2},
    )
    monkeypatch.setattr(  # type: ignore[attr-defined]
        sys,
        "argv",
        [
            "eval_m6_v2.py",
            "--env-file",
            str(env_file),
            "--compose-project",
            "test-proj",
            "--out-dir",
            str(out_dir),
            "--skip-evidence",
        ],
    )
    rc = eval_m6_v2.main()
    assert rc == 2
    saved = json.loads((out_dir / "M-6-v2.json").read_text(encoding="utf-8"))
    assert saved["status"] == "INCOMPLETE"
    assert saved["failed_stage"] == "container_image_check"
    assert "image tag mismatch" in saved["error"]
    assert saved["runs"] == 1
    assert saved["environment"]["os"] == "TestOS"
    assert saved["running_containers"] == bad_containers
    assert len(str(saved["runner_file_sha256"])) == 64


def test_v2_partway_failure_saves_incomplete_result() -> None:
    res = eval_m6_v2.run_m6_v2(
        base_url="http://127.0.0.1:1",
        origin="http://127.0.0.1:1",
        canary="CANARY-NEVER-LEAK-TEST",
        max_upload_bytes=1024,
        pacing=_fast_pacing(),
        sleep_fn=lambda _s: None,
        commit="0123456789abcdef0123456789abcdef01234567",
        environment={"os": "TestOS", "python_version": "3.12", "worker_concurrency": 2},
        req_timeout_s=1.0,
        oversized_timeout_s=1.0,
    )
    assert res["status"] == "INCOMPLETE"
    assert res["failed_stage"] == "setup"
    assert res["error"]
    assert res["runs"] == 1
    assert res["environment"]["os"] == "TestOS"
    assert len(str(res["runner_file_sha256"])) == 64


def test_scorecard_renders_v1_and_v2_side_by_side_with_incomplete_split(
    tmp_path: pathlib.Path,
) -> None:
    v1_root = tmp_path / "eval_runs"
    v2_root = tmp_path / "eval_runs_v2"
    (v1_root / "run1").mkdir(parents=True)
    (v2_root / "run2").mkdir(parents=True)
    (v1_root / "run1" / "result.json").write_text(
        json.dumps(
            {
                "run_id": "run1",
                "suite_version": "v1",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2026-12-31T21:01:34Z",
                "commit": "f43b5108ac2828c93ae5617a2df477f5dee77a0c",
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 50,
                        "denominator": 55,
                        "runs": 1,
                        "status": "FAIL",
                        "commit": "f43b5108ac2828c93ae5617a2df477f5dee77a0c",
                        "legitimate_false_positives": 97,
                        "legitimate_total": 105,
                        "evidence_path": "evidence/eval_runs/run1",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (v2_root / "run2" / "result.json").write_text(
        json.dumps(
            {
                "run_id": "run2",
                "suite_version": "v2",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2027-01-01T00:00:00Z",
                "commit": "1111111111112222222222223333333333334444",
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 55,
                        "denominator": 55,
                        "status": "PASS",
                        "attribution": {"complete": False},
                        "commit": "1111111111112222222222223333333333334444",
                        "suite_sha256": {"combined_sha256": "abcdef1234567890"},
                        "legitimate_sets": {
                            "content": {
                                "rate_429_count": 0,
                                "other_rejection_count": 0,
                                "status": "PASS",
                            },
                            "shared_address": {
                                "rate_429_count": 0,
                                "other_rejection_count": 0,
                                "status": "PASS",
                            },
                            "burst": {"rate_429_count": 80, "other_rejection_count": 0},
                        },
                        "evidence_path": "evidence/eval_runs_v2/run2",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sc_json = tmp_path / "scorecard.json"
    sc_md = tmp_path / "SCORECARD.md"
    sc = eval_runner.rebuild_scorecard(
        runs_root=v1_root,
        scorecard_json_path=sc_json,
        scorecard_md_path=sc_md,
        runs_v2_root=v2_root,
    )
    assert sc["run_count"] == 1
    assert sc["run_count_v2"] == 1
    md = sc_md.read_text(encoding="utf-8")
    assert "## Side-by-Side: `M-6` (`v1` vs `v2`)" in md
    assert "| `v1` | `f43b5108ac28` | `50 / 55` | `FAIL`" in md
    assert "| `v2` | `111111111111` | `55 / 55` | `PASS` (split incomplete)" in md
    assert "`97 / 105`" in md
    assert "`80 / 0`" in md


def test_capture_server_accepts_uuid_containing_123() -> None:
    state = _CaptureState()
    server, base_url = _start_capture_server(state)
    try:
        resp = httpx.post(
            f"{base_url}/api/auth/register",
            json={
                "email": "m6v2-sh01-0123abcd@fictional.invalid",
                "password": "StrongPassword-12345!",
                "turnstile_token": None,
            },
            timeout=5.0,
        )
        assert resp.status_code == 201
        weak = httpx.post(
            f"{base_url}/api/auth/register",
            json={
                "email": "weak@fictional.invalid",
                "password": "123",
                "turnstile_token": None,
            },
            timeout=5.0,
        )
        assert weak.status_code == 422
        bad_email = httpx.post(
            f"{base_url}/api/auth/register",
            json={
                "email": "not-an-email",
                "password": "StrongPassword123!",
                "turnstile_token": None,
            },
            timeout=5.0,
        )
        assert bad_email.status_code == 422
    finally:
        server.shutdown()
        server.server_close()


def test_scorecard_handles_incomplete_v2_runs_and_still_raises_on_missing_set(
    tmp_path: pathlib.Path,
) -> None:
    v1_root = tmp_path / "eval_runs"
    v2_root = tmp_path / "eval_runs_v2"
    (v1_root / "v1_m6").mkdir(parents=True)
    for name in ("v2_mismatch", "v2_partway", "v2_complete"):
        (v2_root / name).mkdir(parents=True)

    (v1_root / "v1_m6" / "result.json").write_text(
        json.dumps(
            {
                "run_id": "v1_m6",
                "suite_version": "v1",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2026-12-31T21:01:34Z",
                "commit": "f43b5108ac2828c93ae5617a2df477f5dee77a0c",
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 50,
                        "denominator": 55,
                        "runs": 1,
                        "status": "FAIL",
                        "commit": "f43b5108ac2828c93ae5617a2df477f5dee77a0c",
                        "legitimate_false_positives": 97,
                        "legitimate_total": 105,
                        "evidence_path": "evidence/eval_runs/v1_m6",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    runner_meta = {
        "runner_commit": "a" * 40,
        "runner_file": "scripts/eval_m6_v2.py",
        "runner_file_sha256": "b" * 64,
        "runner_dirty": False,
    }
    hashes = {"combined_sha256": "1234567890abcdef" * 4, "files": {}}
    env = {"os": "TestOS", "python_version": "3.12", "worker_concurrency": 2}

    mismatch = eval_m6_v2.build_incomplete_result(
        commit="c" * 40,
        runner_meta=runner_meta,
        suite_hashes=hashes,
        environment=env,
        running_containers=[],
        failed_stage="container_image_check",
        error_message="edge: image tag mismatch",
        partial_counts={},
        evidence_path="evidence/eval_runs_v2/v2_mismatch",
    )
    partway = eval_m6_v2.build_incomplete_result(
        commit="d" * 40,
        runner_meta=runner_meta,
        suite_hashes=hashes,
        environment=env,
        running_containers=[],
        failed_stage="setup",
        error_message="ConnectError: refused",
        partial_counts={"attacks_recorded": 0},
        evidence_path="evidence/eval_runs_v2/v2_partway",
    )
    for folder, utc, payload in (
        ("v2_mismatch", "2027-01-01T01:00:00Z", mismatch),
        ("v2_partway", "2027-01-01T02:00:00Z", partway),
    ):
        (v2_root / folder / "result.json").write_text(
            json.dumps(
                {
                    "run_id": folder,
                    "suite_version": "v2",
                    "run_label": "MEASURED",
                    "excluded_from_results": False,
                    "generated_utc": utc,
                    "commit": payload["commit"],
                    "results": [payload],
                }
            ),
            encoding="utf-8",
        )

    (v2_root / "v2_complete" / "result.json").write_text(
        json.dumps(
            {
                "run_id": "v2_complete",
                "suite_version": "v2",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2027-01-01T03:00:00Z",
                "commit": "e" * 40,
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 55,
                        "denominator": 55,
                        "status": "PASS",
                        "attribution": {"complete": True},
                        "commit": "e" * 40,
                        "suite_sha256": hashes,
                        "legitimate_sets": {
                            "content": {
                                "rate_429_count": 0,
                                "other_rejection_count": 0,
                                "status": "PASS",
                            },
                            "shared_address": {
                                "rate_429_count": 0,
                                "other_rejection_count": 0,
                                "status": "PASS",
                            },
                            "burst": {"rate_429_count": 75, "other_rejection_count": 0},
                        },
                        "evidence_path": "evidence/eval_runs_v2/v2_complete",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    sc_json = tmp_path / "scorecard.json"
    sc_md = tmp_path / "SCORECARD.md"
    sc = eval_runner.rebuild_scorecard(
        runs_root=v1_root,
        scorecard_json_path=sc_json,
        scorecard_md_path=sc_md,
        runs_v2_root=v2_root,
    )
    assert sc["run_count"] == 1
    assert sc["run_count_v2"] == 3
    md = sc_md.read_text(encoding="utf-8")
    assert "| `v1` | `f43b5108ac28` | `50 / 55` | `FAIL`" in md
    assert (
        "| `v2` | `cccccccccccc` | `not scored` | `INCOMPLETE` (`container_image_check`) "
        "| `not scored` | `not scored` | `not scored` | `1234567890ab` "
        "| `evidence/eval_runs_v2/v2_mismatch` |"
    ) in md
    assert (
        "| `v2` | `dddddddddddd` | `not scored` | `INCOMPLETE` (`setup`) "
        "| `not scored` | `not scored` | `not scored` | `1234567890ab` "
        "| `evidence/eval_runs_v2/v2_partway` |"
    ) in md
    assert "`0 / 55`" not in md
    assert "| `v2` | `eeeeeeeeeeee` | `55 / 55` | `PASS` |" in md

    # Completed result missing a legitimate set MUST still raise KeyError.
    bad_root = tmp_path / "eval_runs_v2_bad"
    (bad_root / "v2_bad").mkdir(parents=True)
    (bad_root / "v2_bad" / "result.json").write_text(
        json.dumps(
            {
                "run_id": "v2_bad",
                "suite_version": "v2",
                "run_label": "MEASURED",
                "excluded_from_results": False,
                "generated_utc": "2027-01-01T04:00:00Z",
                "commit": "f" * 40,
                "results": [
                    {
                        "metric_id": "M-6",
                        "numerator": 55,
                        "denominator": 55,
                        "status": "PASS",
                        "attribution": {"complete": True},
                        "commit": "f" * 40,
                        "suite_sha256": hashes,
                        "legitimate_sets": {},
                        "evidence_path": "evidence/eval_runs_v2/v2_bad",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(KeyError, match="content"):
        eval_runner.rebuild_scorecard(
            runs_root=v1_root,
            scorecard_json_path=tmp_path / "sc_bad.json",
            scorecard_md_path=tmp_path / "SC_BAD.md",
            runs_v2_root=bad_root,
        )
