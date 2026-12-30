"""Prometheus metrics definitions for API, worker, dispatcher, and reconciler (O-1)."""

from __future__ import annotations

import os
import threading

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    multiprocess,
    start_http_server,
)

# API HTTP metrics (route template paths only to avoid cardinality explosion).
HTTP_REQUESTS_TOTAL = Counter(
    "sas_http_requests_total",
    "Total HTTP requests handled by the API.",
    labelnames=("service", "method", "path", "status"),
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "sas_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    labelnames=("service", "method", "path"),
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

# Auth, RBAC, Admin, and rate-limit metrics (O-1, O-5).
AUTH_FAILURES_TOTAL = Counter(
    "sas_auth_failures_total",
    "Authentication failures by action and reason.",
    labelnames=("action", "reason"),
)
AUTH_SUCCESS_TOTAL = Counter(
    "sas_auth_success_total",
    "Successful auth lifecycle events.",
    labelnames=("action",),
)
AUTHZ_DENIALS_TOTAL = Counter(
    "sas_authz_denials_total",
    "Authorization/CSRF/Origin denials by reason.",
    labelnames=("reason",),
)
ADMIN_ACTIONS_TOTAL = Counter(
    "sas_admin_actions_total",
    "Admin endpoint actions executed.",
    labelnames=("action",),
)
RATE_LIMIT_HITS_TOTAL = Counter(
    "sas_rate_limit_hits_total",
    "Rate-limit rejections by action.",
    labelnames=("action",),
)
JOBS_CREATED_TOTAL = Counter(
    "sas_jobs_created_total",
    "Jobs accepted with HTTP 202.",
)
IDEMPOTENT_REPLAYS_TOTAL = Counter(
    "sas_idempotent_replays_total",
    "Duplicate generate requests replayed via Idempotency-Key.",
)

# Worker metrics (automatically multiprocess-aware when PROMETHEUS_MULTIPROC_DIR is set).
JOB_COMPLETED_TOTAL = Counter(
    "sas_job_completed_total",
    "Worker job processing outcomes.",
    labelnames=("state",),
)
JOB_FAILURES_TOTAL = Counter(
    "sas_job_failures_total",
    "Job failures grouped by failure reason class.",
    labelnames=("reason",),
)
JOB_RETRIES_TOTAL = Counter(
    "sas_job_retries_total",
    "Job retries scheduled by worker.",
)
JOB_QUEUE_WAIT_SECONDS = Histogram(
    "sas_job_queue_wait_seconds",
    "Seconds elapsed between job creation and worker claim.",
    buckets=(0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0),
)
JOB_DURATION_SECONDS = Histogram(
    "sas_job_duration_seconds",
    "Seconds spent executing generator work.",
    buckets=(1.0, 5.0, 10.0, 30.0, 45.0, 60.0, 75.0, 90.0, 120.0, 300.0),
)

# Dispatcher metrics.
OUTBOX_DISPATCHED_TOTAL = Counter(
    "sas_outbox_dispatched_total",
    "Outbox rows successfully published to Celery.",
)
OUTBOX_DISPATCH_FAILURES_TOTAL = Counter(
    "sas_outbox_dispatch_failures_total",
    "Failed attempts to publish outbox rows.",
    labelnames=("error_type",),
)
DISPATCHER_LAST_RUN_TS = Gauge(
    "sas_dispatcher_last_run_timestamp_seconds",
    "Unix timestamp of the last dispatcher loop iteration.",
    multiprocess_mode="liveall",
)

# Reconciler & queue/credit invariant gauges.
QUEUE_LENGTH = Gauge(
    "sas_queue_length",
    "Current Redis Celery queue length (LLEN celery).",
    multiprocess_mode="liveall",
)
QUEUED_JOBS_COUNT = Gauge(
    "sas_queued_jobs_count",
    "Number of jobs currently in queued state in PostgreSQL.",
    multiprocess_mode="liveall",
)
RUNNING_JOBS_COUNT = Gauge(
    "sas_running_jobs_count",
    "Number of jobs currently in running state in PostgreSQL.",
    multiprocess_mode="liveall",
)
OLDEST_QUEUED_JOB_AGE_SECONDS = Gauge(
    "sas_oldest_queued_job_age_seconds",
    "Age in seconds of the oldest queued job (0 when queue is empty).",
    multiprocess_mode="liveall",
)
OUTSTANDING_RESERVATIONS = Gauge(
    "sas_outstanding_reservations",
    "Count of credit accounts with reserved_balance > 0.",
    multiprocess_mode="liveall",
)
OUTSTANDING_RESERVED_CREDITS = Gauge(
    "sas_outstanding_reserved_credits",
    "Total credits currently reserved across all accounts.",
    multiprocess_mode="liveall",
)
CREDIT_LEDGER_DRIFT_ACCOUNTS = Gauge(
    "sas_credit_ledger_drift_accounts",
    "Accounts whose cached balance differs from SUM(credit_ledger) or is negative.",
    multiprocess_mode="liveall",
)
RECONCILER_ACTIONS_TOTAL = Counter(
    "sas_reconciler_actions_total",
    "Reconciler corrective actions by type.",
    labelnames=("action",),
)
RECONCILER_LAST_RUN_TS = Gauge(
    "sas_reconciler_last_run_timestamp_seconds",
    "Unix timestamp of the last completed reconciler cycle.",
    multiprocess_mode="liveall",
)


def status_class_label(status_code: int) -> str:
    """Return low-cardinality HTTP status string for Prometheus labels."""
    return str(int(status_code))


def render_metrics_bytes() -> tuple[bytes, str]:
    """Serialize metrics (multiprocess-aware when PROMETHEUS_MULTIPROC_DIR is set)."""
    if "PROMETHEUS_MULTIPROC_DIR" in os.environ:
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        return generate_latest(registry), CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST


def start_metrics_server(port: int, addr: str = "0.0.0.0") -> threading.Thread:  # noqa: S104
    """Start internal Prometheus HTTP scrape endpoint on a daemon thread."""
    if "PROMETHEUS_MULTIPROC_DIR" in os.environ:
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        _server, thread = start_http_server(port=port, addr=addr, registry=registry)
        return thread
    _server, thread = start_http_server(port=port, addr=addr)
    return thread
