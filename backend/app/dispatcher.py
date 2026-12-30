"""Dedicated outbox dispatcher using least-privilege sas_dispatcher role (J-4, ADR-0004)."""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time

from kombu.exceptions import KombuError
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.celery_app import TASK_PROCESS_JOB, create_celery_app
from app.config import load_settings
from app.db import create_db_engine, create_session_factory, transaction_scope
from app.logging_utils import configure_logging, job_id_var, request_id_var
from app.metrics import (
    get_dispatcher_metrics,
    start_registry_metrics_server,
)

BATCH_SIZE = 25
DISPATCHER_METRICS_PORT = 9102


def run_once(session_factory, celery_app, logger: logging.Logger) -> int:
    dispatched = 0
    with transaction_scope(session_factory) as db:
        rows = (
            db.execute(
                text(
                    """
                SELECT id, job_id, request_id, attempts
                FROM outbox
                WHERE published_at IS NULL
                  AND available_at <= now()
                ORDER BY available_at ASC, created_at ASC
                LIMIT :limit
                FOR UPDATE SKIP LOCKED
                """
                ),
                {"limit": BATCH_SIZE},
            )
            .mappings()
            .all()
        )
        for row in rows:
            req_tok = request_id_var.set(str(row["request_id"]))
            job_tok = job_id_var.set(str(row["job_id"]))
            try:
                celery_app.send_task(
                    TASK_PROCESS_JOB,
                    args=[str(row["job_id"]), str(row["request_id"])],
                    headers={"request_id": str(row["request_id"])},
                )
                db.execute(
                    text(
                        """
                        UPDATE outbox
                        SET published_at = now(),
                            attempts = attempts + 1,
                            last_error = NULL
                        WHERE id = :id
                        """
                    ),
                    {"id": row["id"]},
                )
                dispatched += 1
                get_dispatcher_metrics().outbox_dispatched_total.inc()
                logger.info("outbox message dispatched")
            except (KombuError, RedisError, OSError) as exc:
                err_name = type(exc).__name__
                get_dispatcher_metrics().outbox_dispatch_failures_total.labels(
                    error_type=err_name
                ).inc()
                db.execute(
                    text(
                        """
                        UPDATE outbox
                        SET attempts = attempts + 1,
                            last_error = :err
                        WHERE id = :id
                        """
                    ),
                    {"id": row["id"], "err": err_name},
                )
                logger.warning(
                    "outbox publish failed; row remains pending",
                    extra={"extra_fields": {"error_type": err_name}},
                )
                continue
            finally:
                request_id_var.reset(req_tok)
                job_id_var.reset(job_tok)
    return dispatched


def main() -> int:
    settings = load_settings()
    configure_logging(settings.SERVICE_NAME, settings.LOG_LEVEL, settings.PROMPT_CANARY_TOKEN)
    logger = logging.getLogger(__name__)
    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)
    celery_app = create_celery_app(settings)

    stop_event = threading.Event()

    def _stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    d_metrics = get_dispatcher_metrics()
    start_registry_metrics_server(port=DISPATCHER_METRICS_PORT, registry=d_metrics.registry)
    logger.info("dispatcher started")
    while not stop_event.is_set():
        d_metrics.dispatcher_last_run_ts.set(time.time())
        try:
            count = run_once(session_factory, celery_app, logger)
            if count == 0:
                stop_event.wait(timeout=settings.DISPATCH_POLL_INTERVAL_SECONDS)
        except SQLAlchemyError as exc:
            logger.error(
                "dispatcher db error",
                extra={"extra_fields": {"error_type": type(exc).__name__}},
            )
            stop_event.wait(timeout=settings.DISPATCH_POLL_INTERVAL_SECONDS)
    logger.info("dispatcher stopped gracefully")
    engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
