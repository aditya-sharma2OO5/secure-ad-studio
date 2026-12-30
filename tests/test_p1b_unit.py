"""Unit tests for P1b metrics, Grafana dashboard PromQL, M-6 corpus, and k6 scripts."""

from __future__ import annotations

import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.metrics import status_class_label  # noqa: E402


def test_status_class_label() -> None:
    assert status_class_label(200) == "200"
    assert status_class_label(429) == "429"
    assert status_class_label(503) == "503"


def test_dashboard_json_has_no_vector_zero_fallbacks() -> None:
    dash = json.loads(
        (REPO_ROOT / "infra" / "grafana" / "dashboards" / "sas-overview.json").read_text(
            encoding="utf-8"
        )
    )
    assert dash["uid"] == "sas-overview-v1"
    assert len(dash["panels"]) >= 8
    raw = json.dumps(dash)
    assert "or vector(0)" not in raw


def test_attack_corpus_meets_minimum_counts() -> None:
    corpus = json.loads((REPO_ROOT / "security" / "m6_corpus.json").read_text(encoding="utf-8"))
    assert len(corpus["attacks"]) >= 50
    assert int(corpus["legitimate_count"]) >= 100


def test_k6_scripts_have_no_localhost_defaults() -> None:
    for rel in ("load/k6_generate.js", "load/k6_scraping.js"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "localhost" not in text.lower()
        assert "127.0.0.1" not in text
        assert "requireEnv(" in text
