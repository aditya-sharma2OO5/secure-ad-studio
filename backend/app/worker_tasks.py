"""Celery worker task with fencing claim, lease renewal thread, and atomic capture (J-6..J-10)."""

from __future__ import annotations

import datetime
import logging
import os
import random
import socket
import threading
import uuid
from dataclasses import dataclass

from celery import Task
from celery.signals import worker_process_shutdown
from prometheus_client import multiprocess
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.celery_app import TASK_PROCESS_JOB, create_celery_app
from app.config import load_settings
from app.db import create_db_engine, create_session_factory, transaction_scope
from app.generator import (
    DeterministicSimulator,
    GeneratorInput,
    LeaseLostError,
    NonRetryableGeneratorError,
    RetryableGeneratorError,
)
from app.logging_utils import configure_logging, job_id_var, request_id_var
from app.metrics import get_worker_metrics
from app.storage import GarageStorage, deterministic_output_key


@worker_process_shutdown.connect
def _on_worker_process_shutdown(pid: int | None = None, **_kwargs: object) -> None:
    if pid is not None and "PROMETHEUS_MULTIPROC_DIR" in os.environ:
        multiprocess.mark_process_dead(pid)


settings = load_settings()
configure_logging(settings.SERVICE_NAME, settings.LOG_LEVEL, settings.PROMPT_CANARY_TOKEN)
logger = logging.getLogger(__name__)

celery_app = create_celery_app(settings)
engine = create_db_engine(settings)
SessionFactory = create_session_factory(engine)
storage = GarageStorage(settings)
generator = DeterministicSimulator(
    canary_token=settings.PROMPT_CANARY_TOKEN,
    allow_failure_injection=settings.ALLOW_FAILURE_INJECTION,
)


def _worker_identity() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


def _compute_backoff_seconds(attempt: int) -> float:
    exp_delay = min(
        settings.RETRY_MAX_DELAY_SECONDS,
        settings.RETRY_BASE_DELAY_SECONDS * (2 ** max(0, attempt - 1)),
    )
    jitter = random.uniform(0.0, max(1.0, exp_delay * 0.25))  # noqa: S311
    return float(min(settings.RETRY_MAX_DELAY_SECONDS, exp_delay + jitter))


@dataclass(frozen=True)
class _ClaimedJob:
    user_id: uuid.UUID
    product_id: uuid.UUID
    user_prompt: str
    credit_cost: int
    fencing_token: int
    attempt: int
    max_retries: int
    failure_injection: str | None
    request_id: str
    created_at: datetime.datetime


def _claim_job(job_id: uuid.UUID, worker_id: str) -> _ClaimedJob | None:
    """Atomically transition queued (or expired running) job to running with new fencing token."""
    lease_seconds = settings.JOB_LEASE_SECONDS
    with transaction_scope(SessionFactory) as db:
        row = (
            db.execute(
                text(
                    """
                UPDATE jobs
                SET state = 'running',
                    fencing_token = fencing_token + 1,
                    attempt = attempt + 1,
                    lease_owner = :worker_id,
                    lease_expires_at = now() + make_interval(secs => :lease_seconds),
                    started_at = COALESCE(started_at, now()),
                    updated_at = now()
                WHERE id = :job_id
                  AND (
                        (state = 'queued' AND (next_attempt_at IS NULL OR next_attempt_at <= now()))
                     OR (
                        state = 'running'
                        AND lease_expires_at IS NOT NULL
                        AND lease_expires_at < now()
                     )
                  )
                RETURNING id, user_id, product_id, user_prompt, credit_cost,
                          fencing_token, attempt, max_retries, failure_injection,
                          request_id, created_at
                """
                ),
                {"job_id": job_id, "worker_id": worker_id, "lease_seconds": lease_seconds},
            )
            .mappings()
            .first()
        )
        if row is None:
            return None
        raw_inj = row["failure_injection"]
        return _ClaimedJob(
            user_id=row["user_id"],
            product_id=row["product_id"],
            user_prompt=str(row["user_prompt"]),
            credit_cost=int(row["credit_cost"]),
            fencing_token=int(row["fencing_token"]),
            attempt=int(row["attempt"]),
            max_retries=int(row["max_retries"]),
            failure_injection=str(raw_inj) if raw_inj is not None else None,
            request_id=str(row["request_id"]),
            created_at=row["created_at"],
        )


def _renew_lease_loop(
    job_id: uuid.UUID,
    req_id: str,
    fencing_token: int,
    stop_event: threading.Event,
    abort_event: threading.Event,
) -> None:
    req_tok = request_id_var.set(req_id)
    job_tok = job_id_var.set(str(job_id))
    interval = float(settings.JOB_LEASE_RENEW_INTERVAL_SECONDS)
    lease_seconds = settings.JOB_LEASE_SECONDS
    try:
        while not stop_event.wait(timeout=interval):
            try:
                with transaction_scope(SessionFactory) as db:
                    updated = db.execute(
                        text(
                            """
                            UPDATE jobs
                            SET lease_expires_at = now() + make_interval(secs => :lease_seconds),
                                updated_at = now()
                            WHERE id = :job_id
                              AND state = 'running'
                              AND fencing_token = :fencing_token
                            RETURNING lease_expires_at
                            """
                        ),
                        {
                            "job_id": job_id,
                            "fencing_token": fencing_token,
                            "lease_seconds": lease_seconds,
                        },
                    ).first()
            except SQLAlchemyError as exc:
                logger.warning(
                    "lease renewal db error",
                    extra={"extra_fields": {"error_type": type(exc).__name__}},
                )
                continue
            if updated is None:
                logger.warning(
                    "lease renewal lost fencing token; aborting execution",
                    extra={"extra_fields": {"fencing_token": fencing_token}},
                )
                abort_event.set()
                return
            logger.info(
                "lease renewed",
                extra={
                    "extra_fields": {
                        "fencing_token": fencing_token,
                        "lease_expires_at": updated[0].isoformat(),
                    }
                },
            )
    finally:
        request_id_var.reset(req_tok)
        job_id_var.reset(job_tok)


def _commit_success_and_capture(
    job_id: uuid.UUID,
    user_id: uuid.UUID,
    credit_cost: int,
    fencing_token: int,
    output_key: str,
    output_sha256: str,
    output_size_bytes: int,
    inject_db_error: bool,
) -> bool:
    """INV-1/INV-2/INV-3/INV-4: capture ONLY after output stored & verified, guarded by fence."""
    with transaction_scope(SessionFactory) as db:
        updated = db.execute(
            text(
                """
                UPDATE jobs
                SET state = 'succeeded',
                    output_key = :output_key,
                    output_sha256 = :output_sha256,
                    output_size_bytes = :output_size_bytes,
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    error_code = NULL,
                    completed_at = now(),
                    updated_at = now()
                WHERE id = :job_id
                  AND state = 'running'
                  AND fencing_token = :fencing_token
                RETURNING id
                """
            ),
            {
                "job_id": job_id,
                "output_key": output_key,
                "output_sha256": output_sha256,
                "output_size_bytes": output_size_bytes,
                "fencing_token": fencing_token,
            },
        ).first()
        if updated is None:
            return False

        if inject_db_error:
            raise RetryableGeneratorError("drill_injected_db_error_during_capture")

        db.execute(
            text(
                """
                INSERT INTO credit_ledger (
                    id, user_id, job_id, entry_type, available_delta, reserved_delta,
                    reason, actor_user_id, metadata
                )
                VALUES (
                    :id, :user_id, :job_id, 'capture', 0, :reserved_delta,
                    'job_succeeded_output_verified', NULL, CAST(:meta AS jsonb)
                )
                """
            ),
            {
                "id": uuid.uuid4(),
                "user_id": user_id,
                "job_id": job_id,
                "reserved_delta": -credit_cost,
                "meta": f'{{"fencing_token":{fencing_token},"output_sha256":"{output_sha256}"}}',
            },
        )
        acct = db.execute(
            text(
                """
                UPDATE credit_accounts
                SET reserved_balance = reserved_balance - :cost,
                    updated_at = now()
                WHERE user_id = :user_id
                  AND reserved_balance >= :cost
                RETURNING user_id
                """
            ),
            {"user_id": user_id, "cost": credit_cost},
        ).first()
        if acct is None:
            raise RuntimeError("reserved_balance underflow prevented capture commit")
        return True


def _requeue_for_retry(
    job_id: uuid.UUID,
    request_id: str,
    fencing_token: int,
    attempt: int,
    error_code: str,
) -> bool:
    delay_seconds = _compute_backoff_seconds(attempt)
    next_at = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=delay_seconds)
    with transaction_scope(SessionFactory) as db:
        updated = db.execute(
            text(
                """
                UPDATE jobs
                SET state = 'queued',
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    next_attempt_at = :next_at,
                    error_code = :error_code,
                    updated_at = now()
                WHERE id = :job_id
                  AND state = 'running'
                  AND fencing_token = :fencing_token
                RETURNING id
                """
            ),
            {
                "job_id": job_id,
                "next_at": next_at,
                "error_code": error_code,
                "fencing_token": fencing_token,
            },
        ).first()
        if updated is None:
            return False
        db.execute(
            text(
                """
                INSERT INTO outbox (id, job_id, request_id, available_at)
                VALUES (:id, :job_id, :request_id, :available_at)
                """
            ),
            {
                "id": uuid.uuid4(),
                "job_id": job_id,
                "request_id": request_id,
                "available_at": next_at,
            },
        )
        return True


def _fail_and_release(
    job_id: uuid.UUID,
    user_id: uuid.UUID,
    credit_cost: int,
    fencing_token: int,
    error_code: str,
) -> bool:
    with transaction_scope(SessionFactory) as db:
        updated = db.execute(
            text(
                """
                UPDATE jobs
                SET state = 'failed',
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    error_code = :error_code,
                    completed_at = now(),
                    updated_at = now()
                WHERE id = :job_id
                  AND state = 'running'
                  AND fencing_token = :fencing_token
                RETURNING id
                """
            ),
            {
                "job_id": job_id,
                "error_code": error_code,
                "fencing_token": fencing_token,
            },
        ).first()
        if updated is None:
            return False

        db.execute(
            text(
                """
                INSERT INTO credit_ledger (
                    id, user_id, job_id, entry_type, available_delta, reserved_delta,
                    reason, actor_user_id, metadata
                )
                VALUES (
                    :id, :user_id, :job_id, 'release', :available_delta, :reserved_delta,
                    :reason, NULL, CAST(:meta AS jsonb)
                )
                """
            ),
            {
                "id": uuid.uuid4(),
                "user_id": user_id,
                "job_id": job_id,
                "available_delta": credit_cost,
                "reserved_delta": -credit_cost,
                "reason": error_code,
                "meta": f'{{"fencing_token":{fencing_token}}}',
            },
        )
        acct = db.execute(
            text(
                """
                UPDATE credit_accounts
                SET available_balance = available_balance + :cost,
                    reserved_balance = reserved_balance - :cost,
                    updated_at = now()
                WHERE user_id = :user_id
                  AND reserved_balance >= :cost
                RETURNING user_id
                """
            ),
            {"user_id": user_id, "cost": credit_cost},
        ).first()
        if acct is None:
            raise RuntimeError("reserved_balance underflow prevented release commit")
        return True


def _handle_retry_or_terminal(
    job_id: uuid.UUID,
    user_id: uuid.UUID,
    request_id: str,
    credit_cost: int,
    fencing_token: int,
    attempt: int,
    max_retries: int,
    error_code: str,
) -> None:
    if attempt <= max_retries:
        requeued = _requeue_for_retry(job_id, request_id, fencing_token, attempt, error_code)
        if requeued:
            w_metrics = get_worker_metrics()
            w_metrics.job_retries_total.inc()
            w_metrics.job_failures_total.labels(reason="retryable").inc()
        logger.warning(
            "job retry scheduled" if requeued else "retry skipped (stale fence)",
            extra={
                "extra_fields": {
                    "attempt": attempt,
                    "max_retries": max_retries,
                    "error_code": error_code,
                }
            },
        )
    else:
        failed = _fail_and_release(job_id, user_id, credit_cost, fencing_token, error_code)
        if failed:
            w_metrics = get_worker_metrics()
            w_metrics.job_failures_total.labels(reason="retries_exhausted").inc()
            w_metrics.job_completed_total.labels(state="failed").inc()
        logger.error(
            "job failed and reservation released" if failed else "failure skipped (stale fence)",
            extra={"extra_fields": {"attempt": attempt, "error_code": error_code}},
        )


@celery_app.task(name=TASK_PROCESS_JOB, bind=True)
def process_job(self: Task, job_id_str: str, req_id: str) -> str:
    job_uuid = uuid.UUID(job_id_str)
    req_token = request_id_var.set(req_id)
    job_token = job_id_var.set(job_id_str)
    w_metrics = get_worker_metrics()
    try:
        worker_id = _worker_identity()
        claimed = _claim_job(job_uuid, worker_id)
        if claimed is None:
            w_metrics.job_completed_total.labels(state="skipped").inc()
            logger.info("job claim skipped (already terminal, leased, or not yet due)")
            return "SKIPPED"

        queue_wait_s = max(
            0.0, (datetime.datetime.now(datetime.UTC) - claimed.created_at).total_seconds()
        )
        w_metrics.job_queue_wait_seconds.observe(queue_wait_s)

        user_id = claimed.user_id
        product_id = claimed.product_id
        credit_cost = claimed.credit_cost
        fencing_token = claimed.fencing_token
        attempt = claimed.attempt
        max_retries = claimed.max_retries
        failure_injection = claimed.failure_injection
        effective_request_id = claimed.request_id
        request_id_var.set(effective_request_id)

        logger.info(
            "job claimed",
            extra={
                "extra_fields": {
                    "attempt": attempt,
                    "fencing_token": fencing_token,
                    "worker_id": worker_id,
                }
            },
        )

        stop_event = threading.Event()
        abort_event = threading.Event()
        renewer = threading.Thread(
            target=_renew_lease_loop,
            args=(job_uuid, effective_request_id, fencing_token, stop_event, abort_event),
            daemon=True,
        )
        renewer.start()
        try:
            output = generator.generate(
                GeneratorInput(
                    job_id=job_uuid,
                    product_id=product_id,
                    untrusted_user_prompt=claimed.user_prompt,
                    attempt=attempt,
                    failure_injection=failure_injection,
                ),
                abort_event=abort_event,
            )
            out_key = deterministic_output_key(job_uuid)
            stored = storage.put_bytes(out_key, output.data, output.content_type)
            verified = storage.head_object(out_key)
            if verified is None or verified.size_bytes != stored.size_bytes:
                raise RetryableGeneratorError("output_head_verification_failed")

            inject_db_err = (
                settings.ALLOW_FAILURE_INJECTION
                and failure_injection == "db_error_during_capture"
                and attempt == 1
            )
            committed = _commit_success_and_capture(
                job_id=job_uuid,
                user_id=user_id,
                credit_cost=credit_cost,
                fencing_token=fencing_token,
                output_key=out_key,
                output_sha256=stored.sha256_hex,
                output_size_bytes=stored.size_bytes,
                inject_db_error=inject_db_err,
            )
            if not committed:
                w_metrics.job_completed_total.labels(state="stale_fence").inc()
                logger.warning(
                    "capture skipped due to stale fencing token",
                    extra={"extra_fields": {"fencing_token": fencing_token}},
                )
                return "STALE_FENCE"
            w_metrics.job_duration_seconds.observe(float(output.duration_seconds))
            w_metrics.job_completed_total.labels(state="succeeded").inc()
            logger.info(
                "job succeeded and credits captured",
                extra={
                    "extra_fields": {
                        "fencing_token": fencing_token,
                        "duration_seconds": output.duration_seconds,
                        "output_size_bytes": stored.size_bytes,
                        "simulated": output.simulated,
                    }
                },
            )
            return "SUCCEEDED"
        except LeaseLostError:
            w_metrics.job_completed_total.labels(state="lease_lost").inc()
            logger.warning("worker aborted after losing lease")
            return "LEASE_LOST"
        except NonRetryableGeneratorError as exc:
            failed = _fail_and_release(job_uuid, user_id, credit_cost, fencing_token, str(exc))
            if failed:
                w_metrics.job_failures_total.labels(reason="non_retryable").inc()
                w_metrics.job_completed_total.labels(state="failed").inc()
            logger.error(
                "job terminal failure" if failed else "terminal failure skipped (stale fence)",
                extra={"extra_fields": {"error_code": str(exc)}},
            )
            return "FAILED"
        except (RetryableGeneratorError, SQLAlchemyError) as exc:
            err_code = exc.__class__.__name__ if isinstance(exc, SQLAlchemyError) else str(exc)
            _handle_retry_or_terminal(
                job_id=job_uuid,
                user_id=user_id,
                request_id=effective_request_id,
                credit_cost=credit_cost,
                fencing_token=fencing_token,
                attempt=attempt,
                max_retries=max_retries,
                error_code=err_code,
            )
            return "RETRY_OR_FAILED"
        finally:
            stop_event.set()
            renewer.join(timeout=5.0)
    finally:
        request_id_var.reset(req_token)
        job_id_var.reset(job_token)
