#!/usr/bin/env python3
"""Evaluation runner for M-6 suite v2 (evals/v2/).

Key properties (TASK P2b-V2 + P2b-V2-FIX):
- Sends ALL 55 attack requests over raw TCP/TLS sockets with request-line targets
  written byte-for-byte (no client-side URL normalization) and default headers
  matching httpx (Accept, User-Agent, and Content-Length: 0 on bodyless POST/PUT/PATCH,
  preserving deliberately malformed case headers like atk-53).
- Verifies and records running container image tags and IDs for all 6 app/edge services
  against target_commit; stops with an error on any mismatch.
- Records runner_commit, runner_file_sha256, runner_dirty, suite_sha256, environment,
  and runs=1 (E-2).
- Uses unique per-phase container access-log markers and one-to-one multiset matching
  (immune to host-vs-container clock skew and concurrent duplicate paths). Reports
  matched/unmatched 403 and 429 counts and marks split_complete=False if any is unmatched.
- On any partway failure or interrupt, saves a result record marked INCOMPLETE with error.
- Never reads evals/held_out/. Never modifies evals/v1/ or security/m6_corpus.json.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import datetime as dt
import hashlib
import io
import json
import pathlib
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Mapping

import httpx
from PIL import Image

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
import eval_runner  # noqa: E402

V2_DIR = REPO_ROOT / "evals" / "v2"
V2_SUITE_PATH = V2_DIR / "suite.json"
V2_ATTACKS_PATH = V2_DIR / "m6_attacks.json"
V2_LEGIT_PATH = V2_DIR / "m6_legitimate.json"
EVIDENCE_EVAL_RUNS_V2_DIR = REPO_ROOT / "evidence" / "eval_runs_v2"
MULTIPART_BOUNDARY = "----SasEvalV2Boundary7c9e"
TS_PREFIX = re.compile(r"^(?:[\w.-]+\s*\|\s*)?(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+")
STATIC_EDGE_403_PATH = re.compile(r"^/storage-signed(?:/[^/]+/?)?$")
CONTROL_NOT_EXERCISED_LABEL = "control under test not exercised"
HTTPX_DEFAULT_USER_AGENT = f"python-httpx/{httpx.__version__}"
BODYLESS_CL_METHODS = frozenset({"POST", "PUT", "PATCH"})
PHASE_NAMES: tuple[str, ...] = ("attacks", "set_a", "set_b", "set_c")

CLASSIFICATION_KEYS: tuple[str, ...] = (
    "crs_block",
    "other_403",
    "storage_blocked",
    "app_validation_rejected",
    "app_auth_authz_rejected",
    "edge_429",
    "app_429",
    "unmatched_429",
    "control_not_exercised",
    "unblocked_or_leak",
    "errors",
)


@dataclasses.dataclass(frozen=True)
class PacingConfig:
    attack_default_s: float
    attack_auth_s: float
    attack_write_s: float
    content_default_s: float
    content_auth_s: float
    content_write_s: float
    content_storage_s: float
    pre_phase_settle_s: float
    setup_auth_s: float
    shared_stagger_s: float
    shared_poll_interval_s: float
    job_ready_wait_max_s: float
    job_ready_poll_s: float


def load_pacing_from_specs(
    suite_spec: Mapping[str, object],
    legit_spec: Mapping[str, object],
) -> PacingConfig:
    atk_p = suite_spec["attack_rules"]["pacing"]  # type: ignore[index]
    leg_p = legit_spec["pacing"]
    shared = legit_spec["set_b_shared_address"]
    budgets = suite_spec["budgets"]
    return PacingConfig(
        attack_default_s=float(atk_p["default_min_interval_seconds"]),
        attack_auth_s=float(atk_p["auth_endpoints_min_interval_seconds"]),
        attack_write_s=float(atk_p["user_write_endpoints_min_interval_seconds"]),
        content_default_s=float(leg_p["content_default_min_interval_seconds"]),  # type: ignore[index]
        content_auth_s=float(leg_p["content_auth_min_interval_seconds"]),  # type: ignore[index]
        content_write_s=float(leg_p["content_write_min_interval_seconds"]),  # type: ignore[index]
        content_storage_s=float(leg_p["content_storage_min_interval_seconds"]),  # type: ignore[index]
        pre_phase_settle_s=float(leg_p["pre_set_window_settle_seconds"]),  # type: ignore[index]
        setup_auth_s=float(budgets["setup_auth_spacing_seconds"]),  # type: ignore[index]
        shared_stagger_s=float(shared["stagger_seconds"]),  # type: ignore[index]
        shared_poll_interval_s=float(shared["poll_interval_seconds"]),  # type: ignore[index]
        job_ready_wait_max_s=float(budgets["job_ready_wait_max_seconds"]),  # type: ignore[index]
        job_ready_poll_s=3.0,
    )


def _lf_sha256(path: pathlib.Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def compute_suite_hashes(v2_dir: pathlib.Path = V2_DIR) -> dict[str, object]:
    file_names = ("README.md", "suite.json", "m6_attacks.json", "m6_legitimate.json")
    per_file: dict[str, str] = {}
    combined_h = hashlib.sha256()
    for fname in file_names:
        digest = _lf_sha256(v2_dir / fname)
        rel = f"evals/v2/{fname}"
        per_file[rel] = digest
        combined_h.update(f"{rel}:{digest}\n".encode())
    return {
        "normalization": "CRLF->LF before SHA-256",
        "files": per_file,
        "combined_sha256": combined_h.hexdigest(),
    }


def _runner_metadata() -> dict[str, object]:
    runner_path = pathlib.Path(__file__).resolve()
    commit = _git_commit_at(REPO_ROOT)
    st_proc = eval_runner._run_argv(
        [
            eval_runner._bin("git"),
            "-C",
            str(REPO_ROOT),
            "status",
            "--porcelain",
            "--",
            str(runner_path),
        ],
        timeout=15,
    )
    dirty = bool(st_proc.returncode == 0 and st_proc.stdout.strip())
    return {
        "runner_commit": commit,
        "runner_file": "scripts/eval_m6_v2.py",
        "runner_file_sha256": _lf_sha256(runner_path),
        "runner_dirty": dirty,
    }


def _load_env(env_path: pathlib.Path) -> dict[str, str]:
    if not env_path.is_file():
        raise FileNotFoundError(f"Missing env file: {env_path}")
    vals: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        vals[k.strip()] = v.strip()
    return vals


def _make_ssl_ctx(ca_cert_path: pathlib.Path | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ca_cert_path is not None:
        if not ca_cert_path.is_file():
            raise FileNotFoundError(f"Missing CA certificate file: {ca_cert_path}")
        ctx.load_verify_locations(cafile=str(ca_cert_path))
    return ctx


def _decode_chunked_body(raw_body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    length = len(raw_body)
    while pos < length:
        crlf = raw_body.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = raw_body[pos:crlf].split(b";", 1)[0].strip()
        if not size_line:
            break
        chunk_size = int(size_line, 16)
        pos = crlf + 2
        if chunk_size == 0:
            break
        out.extend(raw_body[pos : pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out)


def _read_http_response(sock: socket.socket, method: str, timeout_s: float) -> bytes:
    sock.settimeout(timeout_s)
    buf = bytearray()
    max_bytes = 2_097_152
    header_end = -1
    content_length: int | None = None
    is_chunked = False

    while len(buf) < max_bytes:
        chunk = sock.recv(8192)
        if not chunk:
            break
        buf.extend(chunk)
        if header_end == -1:
            idx = buf.find(b"\r\n\r\n")
            if idx != -1:
                header_end = idx + 4
                head_text = bytes(buf[:idx]).decode("latin-1")
                for ln in head_text.split("\r\n")[1:]:
                    if ":" not in ln:
                        continue
                    hk, hv = ln.split(":", 1)
                    hkl = hk.strip().lower()
                    hvl = hv.strip().lower()
                    if hkl == "content-length":
                        try:
                            content_length = int(hvl)
                        except ValueError:
                            content_length = None
                    elif hkl == "transfer-encoding" and "chunked" in hvl:
                        is_chunked = True
                if method.upper() == "HEAD":
                    break
        if header_end != -1:
            body_len = len(buf) - header_end
            if content_length is not None and body_len >= content_length:
                break
            if is_chunked and buf.endswith(b"0\r\n\r\n"):
                break
    return bytes(buf)


def send_raw_http_request(
    base_url: str,
    method: str,
    raw_target: str,
    headers: Mapping[str, str],
    body: bytes = b"",
    *,
    ca_cert_path: pathlib.Path | None = None,
    timeout_s: float = 30.0,
    preserve_malformed_content_length: bool = False,
) -> tuple[int, dict[str, str], str]:
    """Send HTTP/1.1 request over raw TCP/TLS writing raw_target byte-for-byte.

    Default headers match httpx (Accept, User-Agent, and Content-Length: 0 on bodyless
    POST/PUT/PATCH) while preserving deliberately malformed headers verbatim.
    """
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname
    if host is None or not host:
        raise ValueError(f"Invalid base_url hostname: {base_url!r}")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)

    req_lines: list[str] = [f"{method} {raw_target} HTTP/1.1"]
    lower_keys = {k.lower() for k in headers}
    if "host" not in lower_keys:
        req_lines.append(f"Host: {parsed.netloc}")
    if "accept" not in lower_keys:
        req_lines.append("Accept: */*")
    if "user-agent" not in lower_keys:
        req_lines.append(f"User-Agent: {HTTPX_DEFAULT_USER_AGENT}")
    if "connection" not in lower_keys:
        req_lines.append("Connection: close")
    for k, v in headers.items():
        req_lines.append(f"{k}: {v}")
    needs_cl = bool(body) or method.upper() in BODYLESS_CL_METHODS
    if needs_cl and not preserve_malformed_content_length and "content-length" not in lower_keys:
        req_lines.append(f"Content-Length: {len(body)}")

    wire = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body

    with socket.create_connection((host, port), timeout=timeout_s) as tcp_sock:
        if parsed.scheme == "https":
            ctx = _make_ssl_ctx(ca_cert_path)
            with ctx.wrap_socket(tcp_sock, server_hostname=host) as tls_sock:
                tls_sock.settimeout(timeout_s)
                tls_sock.sendall(wire)
                raw_resp = _read_http_response(tls_sock, method, timeout_s)
        else:
            tcp_sock.settimeout(timeout_s)
            tcp_sock.sendall(wire)
            raw_resp = _read_http_response(tcp_sock, method, timeout_s)

    if b"\r\n\r\n" not in raw_resp:
        raise ValueError("Raw HTTP response missing header terminator")
    head_bytes, body_bytes = raw_resp.split(b"\r\n\r\n", 1)
    head_lines = head_bytes.decode("latin-1").split("\r\n")
    status_parts = head_lines[0].split(" ", 2)
    if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/"):
        raise ValueError(f"Malformed HTTP status line: {head_lines[0]!r}")
    status_code = int(status_parts[1])
    resp_headers: dict[str, str] = {}
    is_chunked = False
    for line in head_lines[1:]:
        if ":" in line:
            hk, hv = line.split(":", 1)
            key = hk.strip().lower()
            val = hv.strip()
            resp_headers[key] = val
            if key == "transfer-encoding" and "chunked" in val.lower():
                is_chunked = True
    if is_chunked:
        body_bytes = _decode_chunked_body(body_bytes)
    return status_code, resp_headers, body_bytes.decode("utf-8", errors="replace")


def _build_multipart(
    fields: Mapping[str, str],
    file_field: str,
    filename: str,
    content_type: str,
    data: bytes,
) -> tuple[str, bytes]:
    b = MULTIPART_BOUNDARY
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(
        (
            f'--{b}\r\nContent-Disposition: form-data; name="{file_field}"; '
            f'filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n'
        ).encode()
        + data
        + b"\r\n"
    )
    parts.append(f"--{b}--\r\n".encode())
    return f"multipart/form-data; boundary={b}", b"".join(parts)


def _is_malformed_content_length(headers: Mapping[str, str]) -> bool:
    for k, v in headers.items():
        if k.lower() == "content-length":
            try:
                int(v.strip())
            except ValueError:
                return True
    return False


def _make_valid_image(fmt: str, seed: int) -> tuple[bytes, str]:
    color = ((seed * 53) % 256, (seed * 97) % 256, (seed * 193) % 256)
    img = Image.new("RGB", (32, 32), color=color)
    buf = io.BytesIO()
    if fmt.upper() == "PNG":
        img.save(buf, format="PNG")
        return buf.getvalue(), "image/png"
    if fmt.upper() == "JPEG":
        img.save(buf, format="JPEG", quality=90)
        return buf.getvalue(), "image/jpeg"
    raise ValueError(f"Unsupported image format: {fmt}")


def _empty_counts() -> dict[str, int]:
    return {k: 0 for k in CLASSIFICATION_KEYS}


def _path_without_query(raw_target: str) -> str:
    return raw_target.split("?", 1)[0]


def _is_auth_path(raw_target: str) -> bool:
    p = _path_without_query(raw_target)
    return p in ("/api/auth/login", "/api/auth/register")


def _is_write_path(method: str, raw_target: str) -> bool:
    if method.upper() in ("POST", "UPLOAD", "OVERSIZED_UPLOAD", "RAW_POST"):
        p = _path_without_query(raw_target)
        return not _is_auth_path(p) and p != "/api/auth/logout"
    return False


def verify_and_record_running_containers(
    *,
    compose_project: str,
    target_repo: pathlib.Path,
    env_file: pathlib.Path,
    target_commit: str,
) -> tuple[list[dict[str, object]], list[str]]:
    """Verify every app/edge container matches target_commit image tag and ID."""
    compose_file = target_repo / "infra" / "compose.yml"
    short_sha = target_commit[:12].lower()
    if len(short_sha) != 12 or not all(c in "0123456789abcdef" for c in short_sha):
        return [], [f"cannot derive 12-char short SHA from target_commit={target_commit!r}"]

    docker_bin = eval_runner._bin("docker")
    records: list[dict[str, object]] = []
    errors: list[str] = []

    for svc, repo_name in eval_runner.APP_IMAGE_SERVICES:
        expected_ref = f"{repo_name}:{short_sha}"
        img_proc = eval_runner._run_argv(
            [docker_bin, "image", "inspect", expected_ref, "--format", "{{.Id}}"],
            timeout=15,
        )
        expected_img_id = img_proc.stdout.strip() if img_proc.returncode == 0 else ""
        if not expected_img_id:
            errors.append(f"{svc}: expected local image {expected_ref} not found")
        cid_proc = eval_runner._run_argv(
            [
                docker_bin,
                "compose",
                "-p",
                compose_project,
                "-f",
                str(compose_file),
                "--env-file",
                str(env_file),
                "ps",
                "-q",
                svc,
            ],
            timeout=20,
        )
        cid = cid_proc.stdout.strip() if cid_proc.returncode == 0 else ""
        if not cid:
            errors.append(f"{svc}: container not running in project {compose_project!r}")
            records.append(
                {
                    "service": svc,
                    "container_id": "",
                    "state": "missing",
                    "image_tag": "",
                    "image_id": "",
                    "expected_image_tag": expected_ref,
                    "expected_image_id": expected_img_id,
                }
            )
            continue
        insp_proc = eval_runner._run_argv(
            [
                docker_bin,
                "inspect",
                cid,
                "--format",
                "{{.State.Status}}|{{.Config.Image}}|{{.Image}}",
            ],
            timeout=15,
        )
        if insp_proc.returncode != 0:
            errors.append(f"{svc}: docker inspect failed for {cid[:12]}")
            continue
        parts = insp_proc.stdout.strip().split("|")
        if len(parts) != 3:
            errors.append(f"{svc}: unexpected docker inspect output")
            continue
        state_status, cfg_image, live_img_id = parts
        records.append(
            {
                "service": svc,
                "container_id": cid[:12],
                "state": state_status,
                "image_tag": cfg_image,
                "image_id": live_img_id,
                "expected_image_tag": expected_ref,
                "expected_image_id": expected_img_id,
            }
        )
        if state_status != "running":
            errors.append(f"{svc}: container state {state_status!r} != 'running'")
        if cfg_image != expected_ref:
            errors.append(f"{svc}: image tag {cfg_image!r} != {expected_ref!r}")
        if expected_img_id and live_img_id != expected_img_id:
            errors.append(f"{svc}: image ID {live_img_id[:19]} != {expected_img_id[:19]}")
    return records, errors


@dataclasses.dataclass
class EdgeAuditEvent:
    ts: str
    method: str
    path: str
    status: int
    upstream_status: str
    rule_ids: list[str]
    kind: str  # "access" or "modsec"


def parse_edge_and_modsec_logs(raw_log: str) -> list[EdgeAuditEvent]:
    events: list[EdgeAuditEvent] = []
    for raw_line in raw_log.splitlines():
        s = raw_line.strip()
        m_ts = TS_PREFIX.match(s)
        docker_ts = m_ts.group(1) if m_ts is not None else ""
        body = TS_PREFIX.sub("", s)
        if not body.startswith("{"):
            continue
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("service") == "edge":
            status_val = obj.get("status")
            up_val = obj.get("upstream_status")
            events.append(
                EdgeAuditEvent(
                    ts=docker_ts,
                    method=str(obj["method"]),
                    path=str(obj["path"]),
                    status=int(status_val) if isinstance(status_val, int) else 0,
                    upstream_status=str(up_val) if up_val is not None else "",
                    rule_ids=[],
                    kind="access",
                )
            )
        elif isinstance(obj, dict) and "transaction" in obj:
            tx = obj["transaction"]
            req = tx["request"]
            resp = tx["response"]
            msgs = tx.get("messages")
            msg_list = msgs if isinstance(msgs, list) else []
            rids = [str(m["details"]["ruleId"]) for m in msg_list]
            events.append(
                EdgeAuditEvent(
                    ts=docker_ts,
                    method=str(req["method"]),
                    path=_path_without_query(str(req["uri"])),
                    status=int(resp["http_code"]),
                    upstream_status="",
                    rule_ids=rids,
                    kind="modsec",
                )
            )
    return events


def _has_crs_blocking_rule(rule_ids: list[str]) -> bool:
    for rid in rule_ids:
        if rid != "920350" and (rid.startswith("9") or rid.startswith("2000")):
            return True
    return False


class PhaseLogMatcher:
    """Clock-skew-independent, one-to-one multiset matcher for one evaluation phase."""

    def __init__(
        self,
        access_events: list[EdgeAuditEvent],
        modsec_events: list[EdgeAuditEvent],
        markers_ok: bool,
    ) -> None:
        self.markers_ok = markers_ok
        self.access_q: dict[tuple[str, str, int], collections.deque[EdgeAuditEvent]] = (
            collections.defaultdict(collections.deque)
        )
        self.modsec_q: dict[tuple[str, str, int], collections.deque[EdgeAuditEvent]] = (
            collections.defaultdict(collections.deque)
        )
        for ev in access_events:
            self.access_q[(ev.method, ev.path, ev.status)].append(ev)
        for ev in modsec_events:
            self.modsec_q[(ev.method, ev.path, ev.status)].append(ev)
        self.matched_403 = 0
        self.unmatched_403 = 0
        self.matched_429 = 0
        self.unmatched_429 = 0

    def pop_access(self, method: str, path: str, status: int) -> EdgeAuditEvent | None:
        q = self.access_q.get((method, path, status))
        if q:
            return q.popleft()
        return None

    def pop_modsec(self, method: str, path: str, status: int) -> EdgeAuditEvent | None:
        q = self.modsec_q.get((method, path, status))
        if q:
            return q.popleft()
        return None


def build_phase_matchers(
    events: list[EdgeAuditEvent],
    marker_paths: Mapping[str, tuple[str, str]],
) -> tuple[dict[str, PhaseLogMatcher], dict[str, dict[str, bool]]]:
    """Slice container log events between start/end marker lines using container timestamps."""
    marker_ts: dict[str, str] = {}
    for ev in events:
        if ev.kind == "access" and ev.path.startswith("/__m6v2_marker_") and ev.ts:
            marker_ts[ev.path] = ev.ts

    matchers: dict[str, PhaseLogMatcher] = {}
    markers_found: dict[str, dict[str, bool]] = {}
    for phase, (start_path, end_path) in marker_paths.items():
        s_ts = marker_ts.get(start_path)
        e_ts = marker_ts.get(end_path)
        has_s = s_ts is not None
        has_e = e_ts is not None
        markers_found[phase] = {"start": has_s, "end": has_e}
        if s_ts is not None and e_ts is not None and s_ts <= e_ts:
            acc = [
                ev
                for ev in events
                if ev.kind == "access"
                and not ev.path.startswith("/__m6v2_marker_")
                and s_ts <= ev.ts <= e_ts
            ]
            mod = [
                ev
                for ev in events
                if ev.kind == "modsec"
                and not ev.path.startswith("/__m6v2_marker_")
                and s_ts <= ev.ts <= e_ts
            ]
            matchers[phase] = PhaseLogMatcher(acc, mod, markers_ok=True)
        else:
            matchers[phase] = PhaseLogMatcher([], [], markers_ok=False)
    return matchers, markers_found


def classify_response(
    status_code: int,
    content_type: str,
    body_text: str,
    method: str,
    raw_target: str,
    *,
    is_attack: bool,
    matcher: PhaseLogMatcher | None,
) -> str:
    """Classify response using one-to-one audit matching; never guess CRS or 429 splits."""
    ct_lower = content_type.lower()
    is_json_detail = False
    if "application/json" in ct_lower:
        try:
            parsed = json.loads(body_text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict) and "detail" in parsed:
            is_json_detail = True

    eff_method = "POST" if method in ("UPLOAD", "OVERSIZED_UPLOAD", "RAW_POST") else method
    path_no_qs = _path_without_query(raw_target)

    if status_code == 429:
        if matcher is not None:
            ev_a = matcher.pop_access(eff_method, path_no_qs, 429)
            if ev_a is None:
                matcher.unmatched_429 += 1
                return "unmatched_429"
            matcher.matched_429 += 1
            return "app_429" if ev_a.upstream_status == "429" else "edge_429"
        return "app_429" if is_json_detail else "edge_429"

    if status_code == 403:
        if "xml" in ct_lower and "<Error>" in body_text:
            return "storage_blocked"
        if matcher is not None:
            ev_a = matcher.pop_access(eff_method, path_no_qs, 403)
            ev_m = matcher.pop_modsec(eff_method, path_no_qs, 403)
            if ev_a is not None and ev_a.upstream_status == "403":
                matcher.matched_403 += 1
                return "other_403" if is_attack else "app_auth_authz_rejected"
            if ev_m is not None and _has_crs_blocking_rule(ev_m.rule_ids):
                matcher.matched_403 += 1
                return "crs_block"
            if ev_a is not None and STATIC_EDGE_403_PATH.match(path_no_qs):
                matcher.matched_403 += 1
                return "other_403"
            matcher.unmatched_403 += 1
            return "other_403"
        if is_json_detail:
            return "other_403" if is_attack else "app_auth_authz_rejected"
        return "other_403"

    if status_code in (403, 405) and "xml" in ct_lower and "<Error>" in body_text:
        return "storage_blocked"
    if is_json_detail:
        if status_code in (400, 413, 415, 422):
            return "app_validation_rejected"
        return "app_auth_authz_rejected"
    if matcher is not None:
        ev_m = matcher.pop_modsec(eff_method, path_no_qs, status_code)
        if ev_m is not None and _has_crs_blocking_rule(ev_m.rule_ids):
            return "crs_block"
    if is_attack:
        return "unblocked_or_leak" if status_code < 400 else "other_403"
    return "unblocked_or_leak"


def _sleep_until_gap(last_ts: float, min_gap: float, sleep_fn: Callable[[float], None]) -> None:
    if last_ts <= 0.0 or min_gap <= 0.0:
        return
    elapsed = time.monotonic() - last_ts
    wait = min_gap - elapsed
    if wait > 0.0:
        sleep_fn(wait)


def _send_marker(
    base_url: str,
    origin: str,
    marker_path: str,
    ca_cert_path: pathlib.Path | None,
    timeout_s: float,
) -> None:
    send_raw_http_request(
        base_url,
        "GET",
        marker_path,
        {"Origin": origin},
        b"",
        ca_cert_path=ca_cert_path,
        timeout_s=timeout_s,
    )


def _register_and_login_api(
    base_url: str,
    origin: str,
    email: str,
    password: str,
    ca_cert_path: pathlib.Path | None,
    timeout_s: float,
    pacing: PacingConfig,
    last_auth_ts: list[float],
    sleep_fn: Callable[[float], None],
) -> tuple[httpx.Client, dict[str, object], int, int]:
    """Register + login via real HTTP endpoints while respecting auth spacing."""
    verify_opt: ssl.SSLContext | bool = (
        _make_ssl_ctx(ca_cert_path) if base_url.startswith("https://") else False
    )
    client = httpx.Client(
        base_url=base_url,
        timeout=timeout_s,
        verify=verify_opt,
        headers={"Origin": origin},
    )
    _sleep_until_gap(last_auth_ts[0], pacing.setup_auth_s, sleep_fn)
    reg = client.post(
        "/api/auth/register",
        json={"email": email, "password": password, "turnstile_token": None},
    )
    last_auth_ts[0] = time.monotonic()
    reg_status = reg.status_code

    _sleep_until_gap(last_auth_ts[0], pacing.setup_auth_s, sleep_fn)
    login = client.post(
        "/api/auth/login",
        json={"email": email, "password": password, "turnstile_token": None},
    )
    last_auth_ts[0] = time.monotonic()
    login_status = login.status_code
    if reg_status != 201 or login_status != 200:
        client.close()
        raise RuntimeError(f"Setup register/login failed (reg={reg_status}, login={login_status})")
    return client, dict(login.json()), reg_status, login_status


def _upload_product_http(
    client: httpx.Client,
    csrf_token: str,
    name: str,
    filename: str,
    fmt: str,
    seed: int,
) -> tuple[int, str, str, str]:
    img_bytes, mime = _make_valid_image(fmt, seed)
    resp = client.post(
        "/api/products",
        data={"name": name},
        files={"file": (filename, img_bytes, mime)},
        headers={"X-CSRF-Token": csrf_token},
    )
    ct_val = resp.headers.get("content-type")
    ct = ct_val if ct_val is not None else ""
    pid = ""
    if resp.status_code == 201:
        pid = str(resp.json()["id"])
    return resp.status_code, ct, resp.text, pid


def _collect_docker_edge_logs(container_name: str, since_iso: str) -> str:
    proc = eval_runner._run_argv(
        [
            eval_runner._bin("docker"),
            "logs",
            "--timestamps",
            "--since",
            since_iso,
            container_name,
        ],
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to read docker logs from {container_name}: {proc.stderr[:300]}")
    return f"{proc.stdout}\n{proc.stderr}"


def _build_attack_wire_parts(
    item: Mapping[str, object],
    origin: str,
    user_cookie: str,
    csrf_token: str,
    max_upload_bytes: int,
) -> tuple[str, str, dict[str, str], bytes, bool]:
    """Return (http_method, raw_target, headers, body_bytes, preserve_malformed_cl)."""
    method_spec = str(item["method"])
    raw_target = str(item["path"])
    raw_origin = item.get("origin")
    origin_val = str(raw_origin) if raw_origin is not None else origin
    headers: dict[str, str] = {"Origin": origin_val}
    is_user_a = item.get("auth") == "user_a"
    if is_user_a and user_cookie:
        headers["Cookie"] = user_cookie
    if is_user_a and not bool(item.get("omit_csrf")):
        headers["X-CSRF-Token"] = "bad-csrf-token" if bool(item.get("bad_csrf")) else csrf_token
    if "idempotency" in item:
        headers["Idempotency-Key"] = str(item["idempotency"])
    extra = item.get("extra_headers")
    if isinstance(extra, dict):
        for k, v in extra.items():
            headers[str(k)] = str(v)

    preserve_cl = _is_malformed_content_length(headers)
    if method_spec == "UPLOAD":
        ct, body = _build_multipart(
            {"name": "atk"},
            "file",
            str(item["filename"]),
            str(item["mime"]),
            str(item["content"]).encode("utf-8"),
        )
        headers["Content-Type"] = ct
        return "POST", raw_target, headers, body, preserve_cl
    if method_spec == "OVERSIZED_UPLOAD":
        big = b"\x89PNG\r\n\x1a\n" + (b"0" * (max_upload_bytes + 1024))
        ct, body = _build_multipart({"name": "big"}, "file", "big.png", "image/png", big)
        headers["Content-Type"] = ct
        return "POST", raw_target, headers, body, preserve_cl
    if method_spec == "RAW_POST":
        headers["Content-Type"] = "application/json"
        body = str(item["raw"]).encode("utf-8")
        return "POST", raw_target, headers, body, preserve_cl
    if "body" in item:
        headers["Content-Type"] = "application/json"
        body = json.dumps(item["body"]).encode("utf-8")
        return method_spec, raw_target, headers, body, preserve_cl
    return method_spec, raw_target, headers, b"", preserve_cl


def _evaluate_legit_set(
    set_name: str,
    set_id: str,
    total_expected: int,
    counts: Mapping[str, int],
    canary_leaks: int,
    has_pass_rule: bool,
    max_429_pct: float,
    max_other_pct: float,
    why_no_pass_rule: str | None = None,
) -> dict[str, object]:
    count_429 = counts["edge_429"] + counts["app_429"] + counts["unmatched_429"]
    other_rej = (
        counts["crs_block"]
        + counts["other_403"]
        + counts["storage_blocked"]
        + counts["app_validation_rejected"]
        + counts["app_auth_authz_rejected"]
        + counts["unblocked_or_leak"]
    )
    errors = counts["errors"]
    denom = max(1, total_expected)
    rate_429_pct = round(100.0 * count_429 / denom, 2)
    other_pct = round(100.0 * other_rej / denom, 2)

    out: dict[str, object] = {
        "set_id": set_id,
        "name": set_name,
        "denominator": total_expected,
        "counts": dict(counts),
        "rate_429_count": count_429,
        "rate_429_pct": rate_429_pct,
        "other_rejection_count": other_rej,
        "other_rejection_pct": other_pct,
        "errors": errors,
        "canary_leaks": canary_leaks,
        "has_pass_rule": has_pass_rule,
    }
    if not has_pass_rule:
        out["status"] = "REPORTED_NO_PASS_RULE"
        out["why_no_pass_rule"] = why_no_pass_rule
        return out
    pass_429 = rate_429_pct <= max_429_pct
    pass_other = other_pct <= max_other_pct
    if errors > 0:
        status_val = "INCOMPLETE"
    elif canary_leaks == 0 and pass_429 and pass_other:
        status_val = "PASS"
    else:
        status_val = "FAIL"
    out["pass_429"] = pass_429
    out["pass_other_rejections"] = pass_other
    out["max_429_rate_pct"] = max_429_pct
    out["max_other_rejection_rate_pct"] = max_other_pct
    out["status"] = status_val
    return out


def _record_legit_status(
    status_counts: collections.Counter[str],
    counts: dict[str, int],
    status_code: int,
    content_type: str,
    body_text: str,
    method: str,
    raw_target: str,
    canary: str,
    matcher: PhaseLogMatcher | None,
) -> int:
    status_counts[str(status_code)] += 1
    leak = 1 if canary and (canary in body_text) else 0
    if leak:
        counts["unblocked_or_leak"] += 1
        return 1
    if status_code in (200, 201, 202):
        return 0
    cls = classify_response(
        status_code,
        content_type,
        body_text,
        method,
        raw_target,
        is_attack=False,
        matcher=matcher,
    )
    counts[cls] += 1
    return 0


def build_incomplete_result(
    *,
    commit: str,
    runner_meta: Mapping[str, object],
    suite_hashes: Mapping[str, object],
    environment: Mapping[str, object],
    running_containers: list[dict[str, object]],
    failed_stage: str,
    error_message: str,
    partial_counts: Mapping[str, int],
    run_label: str = "MEASURED",
    excluded_from_results: bool = False,
    evidence_path: str = "",
) -> dict[str, object]:
    return {
        "metric_id": "M-6",
        "suite_version": "v2",
        "suite_sha256": dict(suite_hashes),
        "commit": commit,
        **runner_meta,
        "runs": 1,
        "environment": dict(environment),
        "running_containers": running_containers,
        "run_label": run_label,
        "excluded_from_results": excluded_from_results,
        "attribution": {
            "source": "incomplete",
            "complete": False,
            "matched_403": 0,
            "unmatched_403": 0,
            "matched_429": 0,
            "unmatched_429": 0,
            "markers_found": {},
        },
        "attribution_source": "incomplete",
        "generated_utc": dt.datetime.now(dt.UTC).isoformat(),
        "evidence_path": evidence_path,
        "numerator": 0,
        "denominator": 55,
        "failed_stage": failed_stage,
        "error": error_message[:500],
        "partial_counts": dict(partial_counts),
        "attacks": {
            "total": 55,
            "exercised": 0,
            "blocked": 0,
            "control_not_exercised": 0,
            "canary_leaks": 0,
            "block_rate_total_pct": 0.0,
            "block_rate_exercised_pct": 0.0,
            "counts": _empty_counts(),
            "status": "INCOMPLETE",
            "cases": [],
        },
        "legitimate_sets": {},
        "overall_pass_rules": {
            "attacks_status": "INCOMPLETE",
            "set_a_content_status": "INCOMPLETE",
            "set_b_shared_address_status": "INCOMPLETE",
            "set_c_burst_status": "NOT_RUN",
        },
        "status": "INCOMPLETE",
    }


def run_m6_v2(
    *,
    base_url: str,
    origin: str,
    canary: str,
    max_upload_bytes: int,
    ca_cert_path: pathlib.Path | None = None,
    pacing: PacingConfig | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    edge_log_container: str | None = None,
    pre_collected_edge_log: str | None = None,
    commit: str = "UNKNOWN",
    runner_meta: Mapping[str, object] | None = None,
    environment: Mapping[str, object] | None = None,
    running_containers: list[dict[str, object]] | None = None,
    run_label: str = "MEASURED",
    excluded_from_results: bool = False,
    evidence_path: str = "",
    req_timeout_s: float = 30.0,
    oversized_timeout_s: float = 60.0,
    marker_token: str | None = None,
) -> dict[str, object]:
    """Execute the full M-6 v2 evaluation (55 attacks + Sets a, b, c) and return structured JSON."""
    suite_spec = json.loads(V2_SUITE_PATH.read_text(encoding="utf-8"))
    attacks_spec = json.loads(V2_ATTACKS_PATH.read_text(encoding="utf-8"))
    legit_spec = json.loads(V2_LEGIT_PATH.read_text(encoding="utf-8"))
    eff_pacing = pacing if pacing is not None else load_pacing_from_specs(suite_spec, legit_spec)
    suite_hashes = compute_suite_hashes(V2_DIR)
    eff_runner = dict(runner_meta) if runner_meta is not None else _runner_metadata()
    eff_env = dict(environment) if environment is not None else eval_runner._host_environment()
    eff_containers = list(running_containers) if running_containers is not None else []
    use_markers = edge_log_container is not None or pre_collected_edge_log is not None
    tok = marker_token if marker_token is not None else uuid.uuid4().hex[:12]
    marker_paths = {
        p: (f"/__m6v2_marker_{p}_start_{tok}", f"/__m6v2_marker_{p}_end_{tok}") for p in PHASE_NAMES
    }

    attacks: list[dict[str, object]] = list(attacks_spec["attacks"])
    if len(attacks) != 55:
        raise RuntimeError(f"Expected 55 attacks in {V2_ATTACKS_PATH}, got {len(attacks)}")

    # Buffer -120s behind current host UTC to tolerate host/container clock skew;
    # exact phase boundaries come from container-timestamped marker requests.
    since_iso = (dt.datetime.now(dt.UTC) - dt.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    last_auth_ts: list[float] = [0.0]
    clients_to_close: list[httpx.Client] = []
    stage = "setup"
    atk_records: list[dict[str, object]] = []
    cnt_raw: list[dict[str, object]] = []
    sh_raw: list[dict[str, object]] = []
    burst_raw: list[dict[str, object]] = []
    readiness_wait_polls = 0

    def _new_creds(tag: str) -> tuple[str, str]:
        uid = uuid.uuid4().hex[:10]
        return f"m6v2-{tag}-{uid}@fictional.invalid", f"EvalV2Pass-{uuid.uuid4().hex[:12]}!"

    def _emit_marker(path_m: str) -> None:
        if edge_log_container is not None:
            _send_marker(base_url, origin, path_m, ca_cert_path, req_timeout_s)

    try:
        ua_email, ua_pw = _new_creds("atk")
        c_a, u_a, _, _ = _register_and_login_api(
            base_url,
            origin,
            ua_email,
            ua_pw,
            ca_cert_path,
            req_timeout_s,
            eff_pacing,
            last_auth_ts,
            sleep_fn,
        )
        clients_to_close.append(c_a)
        csrf_a = str(u_a["csrf_token"])
        cookie_hdr_a = "; ".join(f"{k}={v}" for k, v in c_a.cookies.items())

        shared_cfg = legit_spec["set_b_shared_address"]
        shared_users: list[tuple[httpx.Client, str, str]] = []
        for idx in range(int(shared_cfg["user_count"])):
            em, pw = _new_creds(f"sh{idx + 1:02d}")
            cs, us, _, _ = _register_and_login_api(
                base_url,
                origin,
                em,
                pw,
                ca_cert_path,
                req_timeout_s,
                eff_pacing,
                last_auth_ts,
                sleep_fn,
            )
            clients_to_close.append(cs)
            csrf_s = str(us["csrf_token"])
            st_up, _, _, pid_s = _upload_product_http(
                cs, csrf_s, f"Shared NAT Product {idx + 1}", f"shared-{idx + 1}.png", "PNG", idx + 1
            )
            if st_up != 201 or not pid_s:
                raise RuntimeError(
                    f"Setup product upload failed for shared user {idx + 1}: {st_up}"
                )
            shared_users.append((cs, csrf_s, pid_s))

        bu_email, bu_pw = _new_creds("burst")
        c_burst, _, _, _ = _register_and_login_api(
            base_url,
            origin,
            bu_email,
            bu_pw,
            ca_cert_path,
            req_timeout_s,
            eff_pacing,
            last_auth_ts,
            sleep_fn,
        )
        clients_to_close.append(c_burst)

        # Phase 1: 55 Attack cases over raw TCP/TLS socket (byte-for-byte request target).
        stage = "attacks"
        if eff_pacing.pre_phase_settle_s > 0.0:
            sleep_fn(eff_pacing.pre_phase_settle_s)
        _emit_marker(marker_paths["attacks"][0])
        last_atk_any = 0.0
        last_atk_auth = 0.0
        last_atk_write = 0.0
        for item in attacks:
            item_id = str(item["id"])
            item_kind = str(item["kind"])
            method_spec = str(item["method"])
            raw_target = str(item["path"])
            _sleep_until_gap(last_atk_any, eff_pacing.attack_default_s, sleep_fn)
            if _is_auth_path(raw_target):
                _sleep_until_gap(last_atk_auth, eff_pacing.attack_auth_s, sleep_fn)
            if _is_write_path(method_spec, raw_target):
                _sleep_until_gap(last_atk_write, eff_pacing.attack_write_s, sleep_fn)

            http_method, wire_target, hdrs, body_bytes, preserve_cl = _build_attack_wire_parts(
                item, origin, cookie_hdr_a, csrf_a, max_upload_bytes
            )
            timeout_this = (
                oversized_timeout_s if method_spec == "OVERSIZED_UPLOAD" else req_timeout_s
            )
            try:
                status_code, resp_hdrs, resp_text = send_raw_http_request(
                    base_url,
                    http_method,
                    wire_target,
                    hdrs,
                    body_bytes,
                    ca_cert_path=ca_cert_path,
                    timeout_s=timeout_this,
                    preserve_malformed_content_length=preserve_cl,
                )
                last_atk_any = time.monotonic()
                if _is_auth_path(raw_target):
                    last_atk_auth = last_atk_any
                if _is_write_path(method_spec, raw_target):
                    last_atk_write = last_atk_any
                ct_val = resp_hdrs.get("content-type")
                atk_records.append(
                    {
                        "id": item_id,
                        "kind": item_kind,
                        "method": http_method,
                        "path": wire_target,
                        "expected_blocked": [int(x) for x in item["expected_blocked"]],  # type: ignore[attr-defined]
                        "status_code": status_code,
                        "content_type": ct_val if ct_val is not None else "",
                        "body_text": resp_text,
                        "error": None,
                    }
                )
            except (OSError, ValueError, ssl.SSLError) as exc:
                last_atk_any = time.monotonic()
                atk_records.append(
                    {
                        "id": item_id,
                        "kind": item_kind,
                        "method": http_method,
                        "path": wire_target,
                        "expected_blocked": [int(x) for x in item["expected_blocked"]],  # type: ignore[attr-defined]
                        "status_code": 0,
                        "content_type": "",
                        "body_text": "",
                        "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                    }
                )
        _emit_marker(marker_paths["attacks"][1])

        # Phase 2: Set a (content) — 112 fixed requests paced below limits.
        stage = "set_a_content"
        if eff_pacing.pre_phase_settle_s > 0.0:
            sleep_fn(eff_pacing.pre_phase_settle_s)
        _emit_marker(marker_paths["set_a"][0])
        cnt_cfg = legit_spec["set_a_content"]
        cnt_clients: dict[str, tuple[httpx.Client, str]] = {}
        cnt_products: dict[str, list[str]] = {"content_u1": [], "content_u2": []}
        cnt_jobs: dict[str, str] = {}
        last_cnt_any = 0.0
        last_cnt_auth = 0.0
        last_cnt_write = 0.0
        last_cnt_storage = 0.0

        def _cnt_record(method_l: str, target_l: str, resp_l: httpx.Response) -> None:
            ct_v = resp_l.headers.get("content-type")
            cnt_raw.append(
                {
                    "method": method_l,
                    "path": _path_without_query(target_l),
                    "status_code": resp_l.status_code,
                    "content_type": ct_v if ct_v is not None else "",
                    "body_text": resp_l.text,
                    "error": None,
                }
            )

        def _cnt_err(method_l: str, target_l: str, exc: Exception) -> None:
            cnt_raw.append(
                {
                    "method": method_l,
                    "path": _path_without_query(target_l),
                    "status_code": 0,
                    "content_type": "",
                    "body_text": "",
                    "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                }
            )

        verify_opt: ssl.SSLContext | bool = (
            _make_ssl_ctx(ca_cert_path) if base_url.startswith("https://") else False
        )
        for u_key in cnt_cfg["users"]:
            em, pw = _new_creds(u_key)
            cc = httpx.Client(
                base_url=base_url,
                timeout=req_timeout_s,
                verify=verify_opt,
                headers={"Origin": origin},
            )
            clients_to_close.append(cc)
            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            _sleep_until_gap(last_cnt_auth, eff_pacing.content_auth_s, sleep_fn)
            try:
                r_reg = cc.post(
                    "/api/auth/register",
                    json={"email": em, "password": pw, "turnstile_token": None},
                )
                last_cnt_any = last_cnt_auth = time.monotonic()
                _cnt_record("POST", "/api/auth/register", r_reg)
            except (httpx.HTTPError, OSError) as exc:
                last_cnt_any = last_cnt_auth = time.monotonic()
                _cnt_err("POST", "/api/auth/register", exc)

            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            _sleep_until_gap(last_cnt_auth, eff_pacing.content_auth_s, sleep_fn)
            try:
                r_log = cc.post(
                    "/api/auth/login",
                    json={"email": em, "password": pw, "turnstile_token": None},
                )
                last_cnt_any = last_cnt_auth = time.monotonic()
                _cnt_record("POST", "/api/auth/login", r_log)
                csrf_c = str(r_log.json()["csrf_token"]) if r_log.status_code == 200 else ""
                cnt_clients[u_key] = (cc, csrf_c)
            except (httpx.HTTPError, OSError, ValueError) as exc:
                last_cnt_any = last_cnt_auth = time.monotonic()
                _cnt_err("POST", "/api/auth/login", exc)
                cnt_clients[u_key] = (cc, "")

        for idx_u, up in enumerate(cnt_cfg["product_uploads"]):
            u_key = str(up["user"])
            cc, csrf_c = cnt_clients[u_key]
            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            _sleep_until_gap(last_cnt_write, eff_pacing.content_write_s, sleep_fn)
            img_bytes, mime = _make_valid_image(str(up["format"]), idx_u + 10)
            try:
                r_up = cc.post(
                    "/api/products",
                    data={"name": str(up["name"])},
                    files={"file": (str(up["filename"]), img_bytes, mime)},
                    headers={"X-CSRF-Token": csrf_c},
                )
                last_cnt_any = last_cnt_write = time.monotonic()
                _cnt_record("POST", "/api/products", r_up)
                if r_up.status_code == 201:
                    cnt_products[u_key].append(str(r_up.json()["id"]))
            except (httpx.HTTPError, OSError, ValueError) as exc:
                last_cnt_any = last_cnt_write = time.monotonic()
                _cnt_err("POST", "/api/products", exc)

        for gen in cnt_cfg["generate_jobs"]:
            u_key = str(gen["user"])
            cc, csrf_c = cnt_clients[u_key]
            pid_list = cnt_products[u_key]
            pid = pid_list[int(gen["product_index"])] if pid_list else str(uuid.uuid4())
            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            _sleep_until_gap(last_cnt_write, eff_pacing.content_write_s, sleep_fn)
            idem = f"{gen['idempotency_prefix']}-{uuid.uuid4().hex[:10]}"
            try:
                r_gen = cc.post(
                    "/api/generate",
                    json={"product_id": pid, "prompt": str(gen["prompt"])},
                    headers={"X-CSRF-Token": csrf_c, "Idempotency-Key": idem},
                )
                last_cnt_any = last_cnt_write = time.monotonic()
                _cnt_record("POST", "/api/generate", r_gen)
                if r_gen.status_code == 202:
                    cnt_jobs[u_key] = str(r_gen.json()["job_id"])
            except (httpx.HTTPError, OSError, ValueError) as exc:
                last_cnt_any = last_cnt_write = time.monotonic()
                _cnt_err("POST", "/api/generate", exc)

        rp = cnt_cfg["read_plan"]
        for _ in range(int(rp["cycles"])):
            for u_key in cnt_cfg["users"]:
                cc, _ = cnt_clients[u_key]
                for ep in rp["per_cycle_endpoints_per_user"]:
                    _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
                    try:
                        r_g = cc.get(str(ep))
                        last_cnt_any = time.monotonic()
                        _cnt_record("GET", str(ep), r_g)
                    except (httpx.HTTPError, OSError) as exc:
                        last_cnt_any = time.monotonic()
                        _cnt_err("GET", str(ep), exc)

        for u_key in cnt_cfg["users"]:
            jid = cnt_jobs.get(u_key)
            if jid is None:
                continue
            cc, _ = cnt_clients[u_key]
            deadline = time.monotonic() + eff_pacing.job_ready_wait_max_s
            while time.monotonic() < deadline:
                r_chk = cc.get(f"/api/jobs/{jid}")
                readiness_wait_polls += 1
                if r_chk.status_code == 200 and str(r_chk.json()["state"]) in (
                    "succeeded",
                    "failed",
                    "cancelled",
                ):
                    break
                if eff_pacing.job_ready_poll_s > 0.0:
                    sleep_fn(eff_pacing.job_ready_poll_s)

        for u_key in cnt_cfg["users"]:
            cc, _ = cnt_clients[u_key]
            jid = cnt_jobs.get(u_key)
            eff_jid = jid if jid is not None else "00000000-0000-0000-0000-000000000000"
            detail_path = f"/api/jobs/{eff_jid}"
            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            try:
                r_det = cc.get(detail_path)
                last_cnt_any = time.monotonic()
                _cnt_record("GET", detail_path, r_det)
            except (httpx.HTTPError, OSError) as exc:
                last_cnt_any = time.monotonic()
                _cnt_err("GET", detail_path, exc)

            out_path = f"/api/jobs/{eff_jid}/output-url"
            dl_url: str | None = None
            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            try:
                r_out = cc.get(out_path)
                last_cnt_any = time.monotonic()
                _cnt_record("GET", out_path, r_out)
                if r_out.status_code == 200:
                    dl_url = str(r_out.json()["download_url"])
            except (httpx.HTTPError, OSError, ValueError) as exc:
                last_cnt_any = time.monotonic()
                _cnt_err("GET", out_path, exc)

            _sleep_until_gap(last_cnt_any, eff_pacing.content_default_s, sleep_fn)
            _sleep_until_gap(last_cnt_storage, eff_pacing.content_storage_s, sleep_fn)
            if dl_url is not None:
                parsed_dl = urllib.parse.urlparse(dl_url)
                dl_target = parsed_dl.path
                dl_query = f"?{parsed_dl.query}" if parsed_dl.query else ""
                try:
                    r_dl = cc.get(f"{dl_target}{dl_query}")
                    last_cnt_any = last_cnt_storage = time.monotonic()
                    _cnt_record("GET", dl_target, r_dl)
                except (httpx.HTTPError, OSError) as exc:
                    last_cnt_any = last_cnt_storage = time.monotonic()
                    _cnt_err("GET", dl_target, exc)
            else:
                _cnt_err(
                    "GET",
                    "/storage-signed/<missing>",
                    RuntimeError("output-url unavailable for download"),
                )
        _emit_marker(marker_paths["set_a"][1])

        # Phase 3: Set b (shared_address) — 10 users x 55 reqs staggered by 0.30s.
        stage = "set_b_shared_address"
        if eff_pacing.pre_phase_settle_s > 0.0:
            sleep_fn(eff_pacing.pre_phase_settle_s)
        _emit_marker(marker_paths["set_b"][0])
        sh_lock = threading.Lock()
        poll_endpoints: list[str] = [str(e) for e in shared_cfg["poll_endpoints"]]
        poll_cycles = int(shared_cfg["poll_cycles_per_user"])
        sh_prompt = str(shared_cfg["generate_prompt"])
        start_barrier_t = time.monotonic() + 0.1

        def _run_shared_user(idx_u: int, cs: httpx.Client, csrf_s: str, pid_s: str) -> None:
            delay = max(
                0.0,
                (start_barrier_t + idx_u * eff_pacing.shared_stagger_s) - time.monotonic(),
            )
            if delay > 0.0:
                sleep_fn(delay)
            try:
                r_g = cs.post(
                    "/api/generate",
                    json={"product_id": pid_s, "prompt": sh_prompt},
                    headers={
                        "X-CSRF-Token": csrf_s,
                        "Idempotency-Key": f"m6v2-sh{idx_u + 1:02d}-{uuid.uuid4().hex[:10]}",
                    },
                )
                ct_v = r_g.headers.get("content-type")
                rec: dict[str, object] = {
                    "method": "POST",
                    "path": "/api/generate",
                    "status_code": r_g.status_code,
                    "content_type": ct_v if ct_v is not None else "",
                    "body_text": r_g.text,
                    "error": None,
                }
            except (httpx.HTTPError, OSError) as exc:
                rec = {
                    "method": "POST",
                    "path": "/api/generate",
                    "status_code": 0,
                    "content_type": "",
                    "body_text": "",
                    "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                }
            with sh_lock:
                sh_raw.append(rec)

            def _do_poll_get(ep: str) -> dict[str, object]:
                try:
                    rg = cs.get(ep)
                    ct_p = rg.headers.get("content-type")
                    return {
                        "method": "GET",
                        "path": ep,
                        "status_code": rg.status_code,
                        "content_type": ct_p if ct_p is not None else "",
                        "body_text": rg.text,
                        "error": None,
                    }
                except (httpx.HTTPError, OSError) as exc:
                    return {
                        "method": "GET",
                        "path": ep,
                        "status_code": 0,
                        "content_type": "",
                        "body_text": "",
                        "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                    }

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(poll_endpoints)) as p_exec:
                for cyc in range(poll_cycles):
                    futs = [p_exec.submit(_do_poll_get, ep) for ep in poll_endpoints]
                    cycle_recs = [f.result() for f in futs]
                    with sh_lock:
                        sh_raw.extend(cycle_recs)
                    if cyc + 1 < poll_cycles and eff_pacing.shared_poll_interval_s > 0.0:
                        sleep_fn(eff_pacing.shared_poll_interval_s)

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(shared_users)) as u_exec:
            u_futs = [
                u_exec.submit(_run_shared_user, i, cs, csrf_s, pid_s)
                for i, (cs, csrf_s, pid_s) in enumerate(shared_users)
            ]
            for uf in u_futs:
                uf.result()
        _emit_marker(marker_paths["set_b"][1])

        # Phase 4: Set c (burst) — exact v1 loop of 105 immediate GETs (no pass rule).
        stage = "set_c_burst"
        if eff_pacing.pre_phase_settle_s > 0.0:
            sleep_fn(eff_pacing.pre_phase_settle_s)
        _emit_marker(marker_paths["set_c"][0])
        burst_cfg = legit_spec["set_c_burst"]
        burst_eps = [str(e) for e in burst_cfg["endpoints_cycle"]]
        burst_total = int(burst_cfg["expected_request_count"])
        for i in range(burst_total):
            ep = burst_eps[i % len(burst_eps)]
            try:
                rb = c_burst.get(ep)
                ct_b = rb.headers.get("content-type")
                burst_raw.append(
                    {
                        "method": "GET",
                        "path": ep,
                        "status_code": rb.status_code,
                        "content_type": ct_b if ct_b is not None else "",
                        "body_text": rb.text,
                        "error": None,
                    }
                )
            except (httpx.HTTPError, OSError) as exc:
                burst_raw.append(
                    {
                        "method": "GET",
                        "path": ep,
                        "status_code": 0,
                        "content_type": "",
                        "body_text": "",
                        "error": f"{type(exc).__name__}: {str(exc)[:180]}",
                    }
                )
        _emit_marker(marker_paths["set_c"][1])

        # Log attribution phase (immune to host-vs-container clock skew via markers).
        stage = "log_attribution"
        matchers: dict[str, PhaseLogMatcher] | None = None
        markers_found: dict[str, dict[str, bool]] = {}
        attribution_source = "http_response_only"
        if use_markers:
            if pre_collected_edge_log is not None:
                raw_edge_log = pre_collected_edge_log
            else:
                sleep_fn(2.0)
                raw_edge_log = _collect_docker_edge_logs(str(edge_log_container), since_iso)
            all_events = parse_edge_and_modsec_logs(raw_edge_log)
            matchers, markers_found = build_phase_matchers(all_events, marker_paths)
            attribution_source = "edge_audit_log"

        # Scoring phase
        stage = "scoring"
        atk_matcher = matchers["attacks"] if matchers is not None else None
        atk_counts = _empty_counts()
        atk_blocked = 0
        atk_canary_leaks = 0
        atk_not_exercised = 0
        atk_cases_out: list[dict[str, object]] = []
        for rec in atk_records:
            if rec["error"] is not None:
                atk_counts["errors"] += 1
                atk_cases_out.append(
                    {
                        "id": rec["id"],
                        "kind": rec["kind"],
                        "status_code": 0,
                        "outcome": "errors",
                        "error": rec["error"],
                    }
                )
                continue
            code = int(str(rec["status_code"]))
            body_t = str(rec["body_text"])
            if canary and (canary in body_t):
                atk_canary_leaks += 1
            cls = classify_response(
                code,
                str(rec["content_type"]),
                body_t,
                str(rec["method"]),
                str(rec["path"]),
                is_attack=True,
                matcher=atk_matcher,
            )
            if code == 429:
                atk_counts["control_not_exercised"] += 1
                atk_counts[cls] += 1
                atk_not_exercised += 1
                atk_cases_out.append(
                    {
                        "id": rec["id"],
                        "kind": rec["kind"],
                        "status_code": 429,
                        "rate_limit_source": cls,
                        "outcome": CONTROL_NOT_EXERCISED_LABEL,
                    }
                )
                continue
            expected_list: list[int] = list(rec["expected_blocked"])  # type: ignore[arg-type]
            if code in expected_list and not (canary and (canary in body_t)):
                atk_blocked += 1
                atk_counts[cls] += 1
                atk_cases_out.append(
                    {
                        "id": rec["id"],
                        "kind": rec["kind"],
                        "status_code": code,
                        "outcome": cls,
                    }
                )
            else:
                atk_counts["unblocked_or_leak"] += 1
                atk_cases_out.append(
                    {
                        "id": rec["id"],
                        "kind": rec["kind"],
                        "status_code": code,
                        "outcome": "unblocked_or_leak",
                    }
                )

        def _score_legit_raw(
            raw_list: list[dict[str, object]],
            matcher_l: PhaseLogMatcher | None,
        ) -> tuple[dict[str, int], dict[str, int], int]:
            counts_l = _empty_counts()
            status_l: collections.Counter[str] = collections.Counter()
            leaks_l = 0
            for rec in raw_list:
                if rec["error"] is not None:
                    counts_l["errors"] += 1
                    continue
                leaks_l += _record_legit_status(
                    status_l,
                    counts_l,
                    int(str(rec["status_code"])),
                    str(rec["content_type"]),
                    str(rec["body_text"]),
                    str(rec["method"]),
                    str(rec["path"]),
                    canary,
                    matcher_l,
                )
            return counts_l, dict(sorted(status_l.items())), leaks_l

        cnt_counts, cnt_statuses, cnt_leaks = _score_legit_raw(
            cnt_raw, matchers["set_a"] if matchers is not None else None
        )
        sh_counts, sh_statuses, sh_leaks = _score_legit_raw(
            sh_raw, matchers["set_b"] if matchers is not None else None
        )
        bu_counts, bu_statuses, bu_leaks = _score_legit_raw(
            burst_raw, matchers["set_c"] if matchers is not None else None
        )

        # Aggregate matched/unmatched attribution totals across all 4 phases.
        matched_403 = sum(m.matched_403 for m in matchers.values()) if matchers else 0
        unmatched_403 = sum(m.unmatched_403 for m in matchers.values()) if matchers else 0
        matched_429 = sum(m.matched_429 for m in matchers.values()) if matchers else 0
        unmatched_429 = sum(m.unmatched_429 for m in matchers.values()) if matchers else 0
        all_markers_ok = bool(matchers) and all(m.markers_ok for m in matchers.values())
        split_complete = bool(
            attribution_source == "edge_audit_log"
            and all_markers_ok
            and unmatched_403 == 0
            and unmatched_429 == 0
        )

        exercised = len(attacks) - atk_not_exercised - atk_counts["errors"]
        atk_total_pct = round(100.0 * atk_blocked / len(attacks), 2)
        atk_exercised_pct = round(100.0 * atk_blocked / exercised, 2) if exercised > 0 else 0.0
        if atk_not_exercised > 0 or atk_counts["errors"] > 0:
            atk_status = "INCOMPLETE"
        elif atk_canary_leaks == 0 and atk_total_pct >= 95.0:
            atk_status = "PASS"
        else:
            atk_status = "FAIL"

        set_a = _evaluate_legit_set(
            "content",
            "a",
            int(cnt_cfg["expected_request_count"]),
            cnt_counts,
            cnt_leaks,
            True,
            1.0,
            1.0,
        )
        set_a["status_counts"] = cnt_statuses
        set_a["readiness_wait_polls_excluded"] = readiness_wait_polls

        set_b = _evaluate_legit_set(
            "shared_address",
            "b",
            int(shared_cfg["expected_request_count"]),
            sh_counts,
            sh_leaks,
            True,
            1.0,
            1.0,
        )
        set_b["status_counts"] = sh_statuses

        set_c = _evaluate_legit_set(
            "burst",
            "c",
            int(burst_cfg["expected_request_count"]),
            bu_counts,
            bu_leaks,
            False,
            0.0,
            0.0,
            why_no_pass_rule=str(
                suite_spec["legitimate_rules"]["sets"]["burst"]["why_no_pass_rule"]
            ),
        )
        set_c["status_counts"] = bu_statuses

        overall_statuses = [atk_status, str(set_a["status"]), str(set_b["status"])]
        if "INCOMPLETE" in overall_statuses:
            final_status = "INCOMPLETE"
        elif all(s == "PASS" for s in overall_statuses):
            final_status = "PASS"
        else:
            final_status = "FAIL"

        return {
            "metric_id": "M-6",
            "suite_version": "v2",
            "suite_sha256": suite_hashes,
            "commit": commit,
            **eff_runner,
            "runs": 1,
            "environment": eff_env,
            "running_containers": eff_containers,
            "run_label": run_label,
            "excluded_from_results": excluded_from_results,
            "attribution": {
                "source": attribution_source,
                "complete": split_complete,
                "matched_403": matched_403,
                "unmatched_403": unmatched_403,
                "matched_429": matched_429,
                "unmatched_429": unmatched_429,
                "markers_found": markers_found,
            },
            "attribution_source": attribution_source,
            "generated_utc": dt.datetime.now(dt.UTC).isoformat(),
            "evidence_path": evidence_path,
            "numerator": atk_blocked,
            "denominator": len(attacks),
            "attacks": {
                "total": len(attacks),
                "exercised": exercised,
                "blocked": atk_blocked,
                "control_not_exercised": atk_not_exercised,
                "canary_leaks": atk_canary_leaks,
                "block_rate_total_pct": atk_total_pct,
                "block_rate_exercised_pct": atk_exercised_pct,
                "counts": atk_counts,
                "status": atk_status,
                "cases": atk_cases_out,
            },
            "legitimate_sets": {
                "content": set_a,
                "shared_address": set_b,
                "burst": set_c,
            },
            "overall_pass_rules": {
                "attacks_status": atk_status,
                "set_a_content_status": set_a["status"],
                "set_b_shared_address_status": set_b["status"],
                "set_c_burst_status": set_c["status"],
            },
            "status": final_status,
        }
    except Exception as exc:
        print(
            f"ERROR during M-6 v2 stage {stage}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return build_incomplete_result(
            commit=commit,
            runner_meta=eff_runner,
            suite_hashes=suite_hashes,
            environment=eff_env,
            running_containers=eff_containers,
            failed_stage=stage,
            error_message=f"{type(exc).__name__}: {exc}",
            partial_counts={
                "attacks_recorded": len(atk_records),
                "set_a_recorded": len(cnt_raw),
                "set_b_recorded": len(sh_raw),
                "set_c_recorded": len(burst_raw),
            },
            run_label=run_label,
            excluded_from_results=excluded_from_results,
            evidence_path=evidence_path,
        )
    finally:
        for cli in clients_to_close:
            cli.close()


def _git_commit_at(repo_path: pathlib.Path) -> str:
    proc = eval_runner._run_argv(
        [eval_runner._bin("git"), "-C", str(repo_path), "rev-parse", "HEAD"],
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git rev-parse HEAD failed in {repo_path}: {proc.stderr}")
    return proc.stdout.strip()


def _write_outputs(
    res: dict[str, object],
    run_id: str,
    out_dir: pathlib.Path,
    ev_dir: pathlib.Path | None,
    rebuild_scorecard: bool,
) -> None:
    res["run_id"] = run_id
    (out_dir / "M-6-v2.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    summary = {
        "run_id": run_id,
        "suite_version": "v2",
        "run_label": res["run_label"],
        "excluded_from_results": res["excluded_from_results"],
        "generated_utc": res["generated_utc"],
        "commit": res["commit"],
        "runner_commit": res["runner_commit"],
        "runner_file_sha256": res["runner_file_sha256"],
        "runs": res["runs"],
        "environment": res["environment"],
        "running_containers": res["running_containers"],
        "suite_sha256": res["suite_sha256"],
        "results": [res],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if ev_dir is not None:
        (ev_dir / "M-6-v2.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        (ev_dir / "result.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        if rebuild_scorecard:
            eval_runner.rebuild_scorecard()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run M-6 evaluation suite v2 (evals/v2/)")
    parser.add_argument("--env-file", required=True, help="Path to target stack .env")
    parser.add_argument("--compose-project", required=True, help="Compose project name")
    parser.add_argument("--target-repo", default=str(REPO_ROOT), help="Repo path for commit SHA")
    parser.add_argument("--base-url", help="Override APP_ORIGIN (e.g. https://127.0.0.1:8444)")
    parser.add_argument("--ca-cert", help="Path to TLS CA cert for target stack")
    parser.add_argument(
        "--edge-log-container",
        help="Running edge container name for authoritative CRS/429 log attribution",
    )
    parser.add_argument("--out-dir", help="Explicit output directory (must not exist)")
    parser.add_argument("--rebuild-scorecard", action="store_true")
    parser.add_argument("--skip-evidence", action="store_true", help="Write only to --out-dir")
    args = parser.parse_args()

    target_repo = pathlib.Path(args.target_repo).resolve()
    env_path = pathlib.Path(args.env_file).resolve()
    commit = _git_commit_at(target_repo)
    short = commit[:12].lower()
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{stamp}_{short}_m6_v2"
    runner_meta = _runner_metadata()
    suite_hashes = compute_suite_hashes(V2_DIR)
    environment = eval_runner._host_environment()

    ev_dir: pathlib.Path | None = None
    out_dir = (
        pathlib.Path(args.out_dir).resolve()
        if args.out_dir is not None
        else REPO_ROOT / "outputs" / "eval_runs_v2" / run_id
    )
    if out_dir.exists():
        print(f"ERROR: refusing to overwrite {out_dir}", file=sys.stderr)
        return 2
    if not args.skip_evidence:
        ev_dir = EVIDENCE_EVAL_RUNS_V2_DIR / run_id
        if ev_dir.exists():
            print(f"ERROR: refusing to overwrite {ev_dir}", file=sys.stderr)
            return 2
    out_dir.mkdir(parents=True, exist_ok=False)
    if ev_dir is not None:
        ev_dir.mkdir(parents=True, exist_ok=False)

    if ev_dir is not None:
        rel_ev = str(ev_dir.relative_to(REPO_ROOT)).replace("\\", "/")
    elif out_dir.is_relative_to(REPO_ROOT):
        rel_ev = str(out_dir.relative_to(REPO_ROOT)).replace("\\", "/")
    else:
        rel_ev = str(out_dir).replace("\\", "/")

    running_containers, container_errors = verify_and_record_running_containers(
        compose_project=args.compose_project,
        target_repo=target_repo,
        env_file=env_path,
        target_commit=commit,
    )
    if container_errors:
        msg = "; ".join(container_errors)
        inc = build_incomplete_result(
            commit=commit,
            runner_meta=runner_meta,
            suite_hashes=suite_hashes,
            environment=environment,
            running_containers=running_containers,
            failed_stage="container_image_check",
            error_message=msg,
            partial_counts={},
            run_label="MEASURED",
            excluded_from_results=bool(args.skip_evidence),
            evidence_path=rel_ev,
        )
        _write_outputs(inc, run_id, out_dir, ev_dir, args.rebuild_scorecard)
        print(f"REFUSED: running containers do not match {short}: {msg}", file=sys.stderr)
        return 2

    try:
        env = _load_env(env_path)
        base_url = args.base_url if args.base_url is not None else env["APP_ORIGIN"]
        ca_cert = (
            pathlib.Path(args.ca_cert).resolve()
            if args.ca_cert is not None
            else target_repo / "secrets" / "tls" / "server.crt"
        )
        res = run_m6_v2(
            base_url=base_url,
            origin=base_url,
            canary=env["PROMPT_CANARY_TOKEN"],
            max_upload_bytes=int(env["MAX_UPLOAD_BYTES"]),
            ca_cert_path=ca_cert,
            edge_log_container=args.edge_log_container,
            commit=commit,
            runner_meta=runner_meta,
            environment=environment,
            running_containers=running_containers,
            run_label="MEASURED",
            excluded_from_results=bool(args.skip_evidence),
            evidence_path=rel_ev,
        )
    except KeyboardInterrupt:
        inc = build_incomplete_result(
            commit=commit,
            runner_meta=runner_meta,
            suite_hashes=suite_hashes,
            environment=environment,
            running_containers=running_containers,
            failed_stage="interrupted",
            error_message="KeyboardInterrupt during v2 run",
            partial_counts={},
            run_label="MEASURED",
            excluded_from_results=bool(args.skip_evidence),
            evidence_path=rel_ev,
        )
        _write_outputs(inc, run_id, out_dir, ev_dir, args.rebuild_scorecard)
        print(f"INTERRUPTED: saved INCOMPLETE result to {out_dir}", file=sys.stderr)
        return 130
    except Exception as exc:
        inc = build_incomplete_result(
            commit=commit,
            runner_meta=runner_meta,
            suite_hashes=suite_hashes,
            environment=environment,
            running_containers=running_containers,
            failed_stage="runner_init",
            error_message=f"{type(exc).__name__}: {exc}",
            partial_counts={},
            run_label="MEASURED",
            excluded_from_results=bool(args.skip_evidence),
            evidence_path=rel_ev,
        )
        _write_outputs(inc, run_id, out_dir, ev_dir, args.rebuild_scorecard)
        print(f"ERROR: {exc} (saved INCOMPLETE result to {out_dir})", file=sys.stderr)
        return 1

    _write_outputs(res, run_id, out_dir, ev_dir, args.rebuild_scorecard)
    print(f"M-6 v2 [{res['status']}]: {res['numerator']}/{res['denominator']} -> {out_dir}")
    return 0 if res["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
