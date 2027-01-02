"""Role-scoped Prometheus metrics for API, worker, dispatcher, and reconciler (O-1)."""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass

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


@dataclass(frozen=True)
class ApiMetrics:
    registry: CollectorRegistry
    http_requests_total: Counter
    http_request_duration_seconds: Histogram
    auth_failures_total: Counter
    auth_success_total: Counter
    authz_denials_total: Counter
    admin_actions_total: Counter
    rate_limit_hits_total: Counter
    rate_limit_unavailable_total: Counter
    jobs_created_total: Counter
    idempotent_replays_total: Counter


@dataclass(frozen=True)
class WorkerMetrics:
    job_completed_total: Counter
    job_failures_total: Counter
    job_retries_total: Counter
    job_queue_wait_seconds: Histogram
    job_duration_seconds: Histogram


@dataclass(frozen=True)
class DispatcherMetrics:
    registry: CollectorRegistry
    outbox_dispatched_total: Counter
    outbox_dispatch_failures_total: Counter
    dispatcher_last_run_ts: Gauge


@dataclass(frozen=True)
class ReconcilerMetrics:
    registry: CollectorRegistry
    queue_length: Gauge
    queued_jobs_count: Gauge
    running_jobs_count: Gauge
    oldest_queued_job_age_seconds: Gauge
    outstanding_reservations: Gauge
    outstanding_reserved_credits: Gauge
    credit_ledger_drift_accounts: Gauge
    active_sessions_count: Gauge
    reconciler_actions_total: Counter
    reconciler_last_run_ts: Gauge


_API_METRICS: ApiMetrics | None = None
_WORKER_METRICS: WorkerMetrics | None = None
_DISPATCHER_METRICS: DispatcherMetrics | None = None
_RECONCILER_METRICS: ReconcilerMetrics | None = None


def get_api_metrics() -> ApiMetrics:
    """Return cached API-only metrics on a dedicated CollectorRegistry."""
    global _API_METRICS
    if _API_METRICS is not None:
        return _API_METRICS
    reg = CollectorRegistry()
    _API_METRICS = ApiMetrics(
        registry=reg,
        http_requests_total=Counter(
            "sas_http_requests_total",
            "Total HTTP requests handled by the API.",
            labelnames=("service", "method", "path", "status", "traffic_class"),
            registry=reg,
        ),
        http_request_duration_seconds=Histogram(
            "sas_http_request_duration_seconds",
            "HTTP request duration in seconds.",
            labelnames=("service", "method", "path"),
            buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
            registry=reg,
        ),
        auth_failures_total=Counter(
            "sas_auth_failures_total",
            "Authentication failures by action and reason.",
            labelnames=("action", "reason"),
            registry=reg,
        ),
        auth_success_total=Counter(
            "sas_auth_success_total",
            "Successful auth lifecycle events.",
            labelnames=("action",),
            registry=reg,
        ),
        authz_denials_total=Counter(
            "sas_authz_denials_total",
            "Authorization/CSRF/Origin denials by reason.",
            labelnames=("reason",),
            registry=reg,
        ),
        admin_actions_total=Counter(
            "sas_admin_actions_total",
            "Admin endpoint actions executed.",
            labelnames=("action",),
            registry=reg,
        ),
        rate_limit_hits_total=Counter(
            "sas_rate_limit_hits_total",
            "Rate-limit rejections by action.",
            labelnames=("action",),
            registry=reg,
        ),
        rate_limit_unavailable_total=Counter(
            "sas_rate_limit_unavailable_total",
            "Rate-limiter backend outages by action and mode.",
            labelnames=("action", "mode"),
            registry=reg,
        ),
        jobs_created_total=Counter(
            "sas_jobs_created_total",
            "Jobs accepted with HTTP 202.",
            labelnames=("traffic_class",),
            registry=reg,
        ),
        idempotent_replays_total=Counter(
            "sas_idempotent_replays_total",
            "Duplicate generate requests replayed via Idempotency-Key.",
            registry=reg,
        ),
    )
    # Pre-initialize known low-cardinality label series to 0 so Prometheus increase()/rate()
    # observes the first 0 -> N transition instead of missing absent -> N after startup/restart.
    for action, reason in (
        ("register", "bot_challenge"),
        ("login", "bot_challenge"),
        ("login", "invalid_credentials"),
    ):
        _API_METRICS.auth_failures_total.labels(action=action, reason=reason).inc(0)
    for reason in ("origin", "unauthenticated", "csrf", "rbac"):
        _API_METRICS.authz_denials_total.labels(reason=reason).inc(0)
    for action in ("list_users", "list_jobs", "credits_adjust"):
        _API_METRICS.admin_actions_total.labels(action=action).inc(0)
    for action in ("register", "login", "logout", "read", "write", "admin"):
        _API_METRICS.rate_limit_hits_total.labels(action=action).inc(0)
    for action, mode in (
        ("register", "fail_closed"),
        ("login", "fail_closed"),
        ("read", "fail_closed"),
        ("write", "fail_closed"),
        ("write", "degraded_allow_outbox"),
        ("logout", "degraded_allow_logout"),
        ("admin", "fail_closed"),
    ):
        _API_METRICS.rate_limit_unavailable_total.labels(action=action, mode=mode).inc(0)
    for traffic_class in ("user", "synthetic"):
        _API_METRICS.jobs_created_total.labels(traffic_class=traffic_class).inc(0)
    return _API_METRICS


def get_worker_metrics() -> WorkerMetrics:
    """Return cached worker-only metrics (multiprocess-aware when PROMETHEUS_MULTIPROC_DIR set)."""
    global _WORKER_METRICS
    if _WORKER_METRICS is not None:
        return _WORKER_METRICS
    _WORKER_METRICS = WorkerMetrics(
        job_completed_total=Counter(
            "sas_job_completed_total",
            "Worker job processing outcomes.",
            labelnames=("state",),
        ),
        job_failures_total=Counter(
            "sas_job_failures_total",
            "Job failures grouped by failure reason class.",
            labelnames=("reason",),
        ),
        job_retries_total=Counter(
            "sas_job_retries_total",
            "Job retries scheduled by worker.",
        ),
        job_queue_wait_seconds=Histogram(
            "sas_job_queue_wait_seconds",
            "Seconds elapsed between job creation and worker claim.",
            buckets=(0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0),
        ),
        job_duration_seconds=Histogram(
            "sas_job_duration_seconds",
            "Seconds spent executing generator work.",
            buckets=(1.0, 5.0, 10.0, 30.0, 45.0, 60.0, 75.0, 90.0, 120.0, 300.0),
        ),
    )
    return _WORKER_METRICS


def get_dispatcher_metrics() -> DispatcherMetrics:
    """Return cached dispatcher-only metrics on a dedicated CollectorRegistry."""
    global _DISPATCHER_METRICS
    if _DISPATCHER_METRICS is not None:
        return _DISPATCHER_METRICS
    reg = CollectorRegistry()
    _DISPATCHER_METRICS = DispatcherMetrics(
        registry=reg,
        outbox_dispatched_total=Counter(
            "sas_outbox_dispatched_total",
            "Outbox rows successfully published to Celery.",
            registry=reg,
        ),
        outbox_dispatch_failures_total=Counter(
            "sas_outbox_dispatch_failures_total",
            "Failed attempts to publish outbox rows.",
            labelnames=("error_type",),
            registry=reg,
        ),
        dispatcher_last_run_ts=Gauge(
            "sas_dispatcher_last_run_timestamp_seconds",
            "Unix timestamp of the last dispatcher loop iteration.",
            registry=reg,
        ),
    )
    return _DISPATCHER_METRICS


def get_reconciler_metrics() -> ReconcilerMetrics:
    """Return cached reconciler-only metrics on a dedicated CollectorRegistry."""
    global _RECONCILER_METRICS
    if _RECONCILER_METRICS is not None:
        return _RECONCILER_METRICS
    reg = CollectorRegistry()
    _RECONCILER_METRICS = ReconcilerMetrics(
        registry=reg,
        queue_length=Gauge(
            "sas_queue_length",
            "Current Redis Celery queue length (LLEN celery).",
            registry=reg,
        ),
        queued_jobs_count=Gauge(
            "sas_queued_jobs_count",
            "Number of jobs currently in queued state in PostgreSQL.",
            registry=reg,
        ),
        running_jobs_count=Gauge(
            "sas_running_jobs_count",
            "Number of jobs currently in running state in PostgreSQL.",
            registry=reg,
        ),
        oldest_queued_job_age_seconds=Gauge(
            "sas_oldest_queued_job_age_seconds",
            "Age in seconds of the oldest queued job (0 when queue is empty).",
            registry=reg,
        ),
        outstanding_reservations=Gauge(
            "sas_outstanding_reservations",
            "Count of credit accounts with reserved_balance > 0.",
            registry=reg,
        ),
        outstanding_reserved_credits=Gauge(
            "sas_outstanding_reserved_credits",
            "Total credits currently reserved across all accounts.",
            registry=reg,
        ),
        credit_ledger_drift_accounts=Gauge(
            "sas_credit_ledger_drift_accounts",
            "Accounts whose cached balance differs from SUM(credit_ledger) or is negative.",
            registry=reg,
        ),
        active_sessions_count=Gauge(
            "sas_active_sessions_count",
            "Count of non-revoked, unexpired user sessions (for traffic-absence alerts, O-4).",
            registry=reg,
        ),
        reconciler_actions_total=Counter(
            "sas_reconciler_actions_total",
            "Reconciler corrective actions by type.",
            labelnames=("action",),
            registry=reg,
        ),
        reconciler_last_run_ts=Gauge(
            "sas_reconciler_last_run_timestamp_seconds",
            "Unix timestamp of the last completed reconciler cycle.",
            registry=reg,
        ),
    )
    return _RECONCILER_METRICS


def status_class_label(status_code: int) -> str:
    """Return low-cardinality HTTP status string for Prometheus labels."""
    return str(int(status_code))


def render_api_metrics_bytes() -> tuple[bytes, str]:
    """Serialize API-only metrics registry."""
    return generate_latest(get_api_metrics().registry), CONTENT_TYPE_LATEST


def init_worker_metric_labels() -> None:
    """Pre-initialize known worker Counter labels to 0 in multiprocess storage."""
    w_metrics = get_worker_metrics()
    for state in ("succeeded", "failed", "skipped", "stale_fence", "lease_lost"):
        w_metrics.job_completed_total.labels(state=state).inc(0)
    for reason in ("retryable", "retries_exhausted", "non_retryable"):
        w_metrics.job_failures_total.labels(reason=reason).inc(0)


def start_worker_metrics_server(port: int, addr: str = "0.0.0.0") -> threading.Thread:  # noqa: S104
    """Start internal worker Prometheus HTTP scrape endpoint (multiprocess collector)."""
    if "PROMETHEUS_MULTIPROC_DIR" not in os.environ:
        raise RuntimeError("PROMETHEUS_MULTIPROC_DIR must be set for worker metrics server")
    registry = CollectorRegistry()
    multiprocess.MultiProcessCollector(registry)
    _server, thread = start_http_server(port=port, addr=addr, registry=registry)
    return thread


def start_registry_metrics_server(
    port: int,
    registry: CollectorRegistry,
    addr: str = "0.0.0.0",  # noqa: S104
) -> threading.Thread:
    """Start internal Prometheus HTTP scrape endpoint for a single-process role registry."""
    _server, thread = start_http_server(port=port, addr=addr, registry=registry)
    return thread
