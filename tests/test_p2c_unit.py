"""Unit tests for P2c observability, alerts, O-7 drill guards, and frontend session handling."""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import sys

from prometheus_client import generate_latest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_bundle  # noqa: E402
import ops  # noqa: E402
from app.metrics import get_api_metrics, get_dispatcher_metrics, get_reconciler_metrics  # noqa: E402


def _load_obs_hub(tmp_path: pathlib.Path) -> object:
    import os

    os.environ["OBS_DATA_DIR"] = str(tmp_path)
    spec = importlib.util.spec_from_file_location(
        "obs_hub_test", REPO_ROOT / "infra" / "observability" / "obs_hub.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_alerts_yml_matches_declaration_and_has_no_vector_zero() -> None:
    declared = json.loads(
        (REPO_ROOT / "evidence" / "p2c-fix" / "alert_thresholds_declared.json").read_text(
            encoding="utf-8"
        )
    )
    raw_rules = (REPO_ROOT / "infra" / "prometheus" / "alerts.yml").read_text(encoding="utf-8")
    code_rules = "\n".join(ln for ln in raw_rules.splitlines() if not ln.lstrip().startswith("#"))
    assert "or vector(0)" not in code_rules
    declared_names = {a["name"] for a in declared["alerts"]}
    assert len(declared_names) == 20
    rule_names = set(re.findall(r"^\s*-\s*alert:\s*(\S+)\s*$", raw_rules, flags=re.MULTILINE))
    assert rule_names == declared_names
    assert "and on()" in code_rules
    severities = re.findall(r"^\s*severity:\s*(\S+)\s*$", raw_rules, flags=re.MULTILINE)
    assert len(severities) == len(declared_names)
    assert all(s in {"critical", "warning"} for s in severities)
    owners = re.findall(r"^\s*owner:\s*(\S+)\s*$", raw_rules, flags=re.MULTILINE)
    assert len(owners) == len(declared_names)
    runbooks = re.findall(r'^\s*runbook:\s*"([^"]+)"\s*$', raw_rules, flags=re.MULTILINE)
    assert len(runbooks) == len(declared_names)
    runbook_text = (REPO_ROOT / "docs" / "runbooks" / "alerts.md").read_text(encoding="utf-8")
    anchors = set(re.findall(r"\{#([a-z0-9-]+)\}", runbook_text))
    for rb in runbooks:
        assert rb.startswith("docs/runbooks/alerts.md#")
        anchor = rb.split("#", 1)[1]
        assert anchor in anchors, f"Missing runbook anchor #{anchor}"


def test_alertmanager_config_is_local_only_with_no_secrets() -> None:
    raw = (REPO_ROOT / "infra" / "alertmanager" / "alertmanager.yml").read_text(encoding="utf-8")
    urls = re.findall(r'^\s*-\s*url:\s*"([^"]+)"\s*$', raw, flags=re.MULTILINE)
    assert urls == ["http://obs-hub:9104/webhook/alerts"]
    assert "smtp" not in raw.lower()
    assert "slack" not in raw.lower()
    assert "password" not in raw.lower()


def test_obs_hub_omits_absent_metrics_until_real_ingest(tmp_path: pathlib.Path) -> None:
    mod = _load_obs_hub(tmp_path)
    metrics_text = mod.render_metrics()  # type: ignore[attr-defined]
    assert "sas_alerts_received_total" in metrics_text
    assert "sas_synthetic_journey_success" not in metrics_text
    assert "sas_dependency_critical_vulns_count" not in metrics_text


def test_bundle_gate_drill_override_skips_only_local_url(tmp_path: pathlib.Path) -> None:
    (tmp_path / "app.js").write_text(
        "fetch('http://localhost:8000/api/me'); const c='CANARY_VAL';", encoding="utf-8"
    )
    strict = check_bundle.scan_dist(tmp_path, "CANARY_VAL", allow_localhost_drill=False)
    assert any("local_url" in f for f in strict)
    assert any("PROMPT_CANARY_TOKEN" in f for f in strict)

    drill = check_bundle.scan_dist(tmp_path, "CANARY_VAL", allow_localhost_drill=True)
    assert not any("local_url" in f for f in drill)
    assert any("PROMPT_CANARY_TOKEN" in f for f in drill)

    (tmp_path / "bad.js.map").write_text("{}", encoding="utf-8")
    drill_map = check_bundle.scan_dist(tmp_path, "NONE", allow_localhost_drill=True)
    assert any("source map" in f for f in drill_map)


def test_ops_refuses_drill_overrides_in_production(
    monkeypatch: object, tmp_path: pathlib.Path
) -> None:
    env_file = tmp_path / "prod.env"
    env_file.write_text("APP_ENV=production\nIMAGE_TAG=test\n", encoding="utf-8")
    monkeypatch.setattr(  # type: ignore[attr-defined]
        ops,
        "parse_env_file",
        lambda _p: {
            "APP_ENV": "production",
            "IMAGE_TAG": "test",
            "PROMPT_CANARY_TOKEN": "x" * 32,
        },
    )
    monkeypatch.setattr(ops, "validate_env_values", lambda _v: None)  # type: ignore[attr-defined]

    rc_build = ops.cmd_build(
        argparse.Namespace(
            env_file=str(env_file),
            tag="drill-test",
            frontend_context=None,
            drill_allow_localhost_bundle=True,
        )
    )
    assert rc_build == 2

    rc_deploy = ops.cmd_deploy(
        argparse.Namespace(
            env_file=str(env_file),
            tag="drill-test",
            previous_tag="good",
            drill_allow_localhost_bundle=True,
            drill_skip_smoke=True,
        )
    )
    assert rc_deploy == 2

    # In non-production, --drill-skip-smoke without --drill-allow-localhost-bundle is rejected.
    monkeypatch.setattr(  # type: ignore[attr-defined]
        ops,
        "parse_env_file",
        lambda _p: {
            "APP_ENV": "development",
            "IMAGE_TAG": "test",
            "PROMPT_CANARY_TOKEN": "x" * 32,
        },
    )
    rc_mismatch = ops.cmd_deploy(
        argparse.Namespace(
            env_file=str(env_file),
            tag="drill-test",
            previous_tag="good",
            drill_allow_localhost_bundle=False,
            drill_skip_smoke=True,
        )
    )
    assert rc_mismatch == 2


def test_active_sessions_metric_scoped_to_reconciler_only() -> None:
    api_text = generate_latest(get_api_metrics().registry).decode("utf-8")
    disp_text = generate_latest(get_dispatcher_metrics().registry).decode("utf-8")
    rec_text = generate_latest(get_reconciler_metrics().registry).decode("utf-8")
    assert "sas_active_sessions_count" not in api_text
    assert "sas_active_sessions_count" not in disp_text
    assert "sas_active_sessions_count" in rec_text
    assert 'sas_auth_failures_total{action="login",reason="invalid_credentials"}' in api_text
    assert 'sas_rate_limit_hits_total{action="read"}' in api_text
    assert 'sas_rate_limit_unavailable_total{action="login",mode="fail_closed"}' in api_text
    assert 'sas_admin_actions_total{action="credits_adjust"}' in api_text
    assert 'sas_jobs_created_total{traffic_class="user"}' in api_text
    assert 'sas_jobs_created_total{traffic_class="synthetic"}' in api_text


def test_dashboard_v4_has_14_panels_waived_and_no_vector_zero() -> None:
    dash = json.loads(
        (REPO_ROOT / "infra" / "grafana" / "dashboards" / "sas-overview.json").read_text(
            encoding="utf-8"
        )
    )
    assert dash["version"] == 4
    assert len(dash["panels"]) == 14
    raw = json.dumps(dash)
    assert "or vector(0)" not in raw
    assert "sas_dependency_waived_vulns_count" in raw
    assert 'traffic_class=\\"user\\"' in raw


def test_dep_scanner_classifies_unwaived_waived_and_expired() -> None:
    import datetime as dt

    spec = importlib.util.spec_from_file_location(
        "dep_scanner_test", REPO_ROOT / "infra" / "dep-scanner" / "scanner.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    raw_audit = json.dumps(
        {
            "dependencies": [
                {"name": "pillow", "version": "13.0.0", "vulns": [{"id": "CVE-2026-137940"}]},
                {"name": "django", "version": "2.2.0", "vulns": [{"id": "CVE-2099-0001"}]},
            ]
        }
    )
    waiver = [
        {
            "id": "CVE-2026-137940",
            "package": "pillow",
            "version": "13.0.0",
            "owner": "repo-maintainer",
            "expires_date": "2027-01-09",
            "expires_utc": "2027-01-09T23:59:59Z",
            "reason": "test",
        }
    ]
    before_exp = mod.classify_advisories(
        raw_audit, waiver, dt.datetime(2027, 1, 2, tzinfo=dt.UTC)
    )
    assert before_exp["critical_count"] == 1
    assert before_exp["waived_count"] == 1
    assert before_exp["expired_waiver_count"] == 0

    after_exp = mod.classify_advisories(
        raw_audit, waiver, dt.datetime(2027, 1, 10, tzinfo=dt.UTC)
    )
    assert after_exp["critical_count"] == 2
    assert after_exp["waived_count"] == 0
    assert after_exp["expired_waiver_count"] == 1


def test_compose_has_no_hardcoded_insecure_ca_and_ops_rejects_it_in_prod() -> None:
    compose_raw = (REPO_ROOT / "infra" / "compose.yml").read_text(encoding="utf-8")
    assert 'SYNTHETIC_INSECURE_LOCAL_CA: "true"' not in compose_raw
    assert "${SYNTHETIC_INSECURE_LOCAL_CA:?" in compose_raw
    assert "dep-scanner:" in compose_raw

    reconciler_raw = (REPO_ROOT / "backend" / "app" / "reconciler.py").read_text(encoding="utf-8")
    assert reconciler_raw.count("reconciler_active_user_sessions_count") == 1
    assert "reconciler_active_sessions_count" not in reconciler_raw

    env_vals = {
        k: "x" * 20
        for k in (
            "APP_ORIGIN",
            "EDGE_BIND_ADDRESS",
            "EDGE_HTTPS_PORT",
            "IMAGE_TAG",
            "PUBLIC_TLS_CERT_PATH",
            "PUBLIC_TLS_KEY_PATH",
            "POSTGRES_DB",
            "POSTGRES_HOST",
            "POSTGRES_PORT",
            "POSTGRES_SUPERUSER_USER",
            "POSTGRES_SUPERUSER_PASSWORD",
            "MIGRATOR_DB_USER",
            "MIGRATOR_DB_PASSWORD",
            "API_DB_USER",
            "API_DB_PASSWORD",
            "WORKER_DB_USER",
            "WORKER_DB_PASSWORD",
            "DISPATCHER_DB_USER",
            "DISPATCHER_DB_PASSWORD",
            "RECONCILER_DB_USER",
            "RECONCILER_DB_PASSWORD",
            "REDIS_PASSWORD",
            "GARAGE_RPC_SECRET",
            "GARAGE_ADMIN_TOKEN",
            "GARAGE_S3_REGION",
            "GARAGE_BUCKET_NAME",
            "GARAGE_S3_ACCESS_KEY_ID",
            "GARAGE_S3_SECRET_ACCESS_KEY",
            "GARAGE_DOWNLOAD_ACCESS_KEY_ID",
            "GARAGE_DOWNLOAD_SECRET_ACCESS_KEY",
            "USER_READ_RATE_LIMIT_PER_WINDOW",
            "USER_WRITE_RATE_LIMIT_PER_WINDOW",
            "ADMIN_RATE_LIMIT_PER_WINDOW",
            "API_RATE_WINDOW_SECONDS",
            "SESSION_SECRET_KEY",
            "CSRF_SECRET_KEY",
            "PROMPT_CANARY_TOKEN",
            "TURNSTILE_MODE",
            "TURNSTILE_SITE_KEY",
            "TURNSTILE_SECRET_KEY",
            "SEED_ADMIN_EMAIL",
            "SEED_ADMIN_PASSWORD",
            "SYNTHETIC_USER_EMAIL",
            "SYNTHETIC_USER_PASSWORD",
            "DEP_SCAN_INTERVAL_SECONDS",
        )
    }
    env_vals["APP_ENV"] = "production"
    env_vals["GENERATOR_MODE"] = "simulator"
    env_vals["ALLOW_FAILURE_INJECTION"] = "false"
    env_vals["SYNTHETIC_INSECURE_LOCAL_CA"] = "true"
    raised = False
    try:
        ops.validate_env_values(env_vals)
    except ValueError as exc:
        raised = "SYNTHETIC_INSECURE_LOCAL_CA" in str(exc)
    assert raised


def test_o7_generate_only_patch_leaves_login_relative(tmp_path: pathlib.Path) -> None:
    import o7_incident_drill

    ctx = o7_incident_drill._make_localhost_drill_context(tmp_path / "fe", "generate-only")
    patched = (ctx / "src" / "api.ts").read_text(encoding="utf-8")
    assert '"http://localhost:8000/api/generate"' in patched
    assert '"/api/auth/login"' in patched
    assert '"/api/auth/me"' in patched


def test_app_tsx_manual_refresh_clears_initial_and_401_stops_polling() -> None:
    app_tsx = (REPO_ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
    assert 'clearErrorFor("initial", "refresh", "settlement")' in app_tsx
    assert "initRetryTimerRef" in app_tsx
    assert "handleSessionExpired" in app_tsx
    poll_block = app_tsx.split("const tick = async () => {", 1)[1].split(
        "useEffect(() => {\n    if (user === null || !settlementPending)", 1
    )[0]
    assert "err.status === 401" in poll_block
    assert "handleSessionExpired();" in poll_block


def test_ai_usage_commit_hashes_exist_and_verified_col_empty() -> None:
    text = (REPO_ROOT / "docs" / "AI_USAGE.md").read_text(encoding="utf-8")
    table_lines = [ln for ln in text.splitlines() if ln.startswith("| 20")]
    assert len(table_lines) >= 19
    import shutil

    git_bin = shutil.which("git")
    assert git_bin is not None
    head_p1a = subprocess.run(  # noqa: S603 - explicit argv static git show
        [git_bin, "show", "HEAD:docs/AI_USAGE.md"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    p1a_head_line = [ln for ln in head_p1a.splitlines() if "| P1a |" in ln][0]
    assert p1a_head_line in text.splitlines()
    for ln in table_lines:
        cols = [c.strip() for c in ln.split("|")]
        assert cols[-2] == "", f"Independently verified column must stay empty: {ln}"
        for sha in re.findall(r"`([0-9a-f]{7})`", cols[2]):
            proc = subprocess.run(  # noqa: S603 - explicit argv static git cat-file
                [git_bin, "cat-file", "-t", sha],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0 and proc.stdout.strip() == "commit", sha


def test_dep_scan_workflow_is_scheduled_and_sha_pinned() -> None:
    raw = (REPO_ROOT / ".github" / "workflows" / "dep-scan.yml").read_text(encoding="utf-8")
    assert "schedule:" in raw
    assert "cron:" in raw
    assert "continue-on-error" not in raw
    assert "|| true" not in raw
    for uses_line in re.findall(r"uses:\s*(\S+)", raw):
        assert re.search(r"@[0-9a-f]{40}$", uses_line), f"Unpinned action: {uses_line}"
