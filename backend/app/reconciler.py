"""Scheduled reconciler using least-privilege sas_reconciler role (J-9, ADR-0004)."""

from __future__ import annotations

import logging
import signal
import sys
import threading

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.config import load_settings
from app.db import create_db_engine, create_session_factory, transaction_scope
from app.logging_utils import configure_logging, job_id_var

STUCK_OUTBOX_GRACE_SECONDS = 10


def run_reconcile_cycle(session_factory, logger: logging.Logger) -> dict[str, int]:
    counts: dict[str, int] = {
        "expired_requeued": 0,
        "expired_failed": 0,
        "stuck_requeued": 0,
        "orphans_released": 0,
        "drift_accounts": 0,
    }
    with transaction_scope(session_factory) as db:
        # 1. Expired running leases: requeue if retries left, else terminal fail + release.
        expired_rows = db.execute(
            text(
                """
                SELECT id, fencing_token, attempt, max_retries
                FROM jobs
                WHERE state = 'running'
                  AND lease_expires_at IS NOT NULL
                  AND lease_expires_at < now()
                ORDER BY lease_expires_at ASC
                LIMIT 50
                """
            )
        ).mappings().all()
        for row in expired_rows:
            j_tok = job_id_var.set(str(row["id"]))
            try:
                if int(row["attempt"]) <= int(row["max_retries"]):
                    changed = db.execute(
                        text(
                            "SELECT reconciler_requeue_expired_job(:job_id, :fencing_token)"
                        ),
                        {"job_id": row["id"], "fencing_token": row["fencing_token"]},
                    ).scalar_one()
                    if changed:
                        counts["expired_requeued"] += 1
                        logger.warning(
                            "reconciler requeued expired lease",
                            extra={"extra_fields": {"fencing_token": int(row["fencing_token"])}},
                        )
                else:
                    changed = db.execute(
                        text(
                            "SELECT reconciler_fail_expired_job(:job_id, :fencing_token, :err)"
                        ),
                        {
                            "job_id": row["id"],
                            "fencing_token": row["fencing_token"],
                            "err": "lease_expired_retries_exhausted",
                        },
                    ).scalar_one()
                    if changed:
                        counts["expired_failed"] += 1
                        logger.error(
                            "reconciler failed expired job and released reservation",
                            extra={"extra_fields": {"fencing_token": int(row["fencing_token"])}},
                        )
            finally:
                job_id_var.reset(j_tok)

        # 2. Queued jobs with no pending outbox entry and no recent dispatch (safety net).
        stuck_rows = db.execute(
            text(
                """
                SELECT j.id
                FROM jobs j
                WHERE j.state = 'queued'
                  AND (j.next_attempt_at IS NULL OR j.next_attempt_at <= now())
                  AND j.updated_at < now() - make_interval(secs => :grace_seconds)
                  AND NOT EXISTS (
                      SELECT 1 FROM outbox o
                      WHERE o.job_id = j.id
                        AND o.published_at IS NULL
                  )
                LIMIT 50
                """
            ),
            {"grace_seconds": STUCK_OUTBOX_GRACE_SECONDS},
        ).all()
        for (job_id,) in stuck_rows:
            j_tok = job_id_var.set(str(job_id))
            try:
                added = db.execute(
                    text("SELECT reconciler_enqueue_stuck_job(:job_id)"),
                    {"job_id": job_id},
                ).scalar_one()
                if added:
                    counts["stuck_requeued"] += 1
                    logger.warning("reconciler re-enqueued stuck queued job")
            finally:
                job_id_var.reset(j_tok)

        # 3. Orphaned reservations on terminal failed/cancelled jobs.
        orphan_rows = db.execute(
            text(
                """
                SELECT j.id
                FROM jobs j
                WHERE j.state IN ('failed', 'cancelled')
                  AND EXISTS (
                      SELECT 1 FROM credit_ledger r
                      WHERE r.job_id = j.id AND r.entry_type = 'reserve'
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM credit_ledger s
                      WHERE s.job_id = j.id AND s.entry_type IN ('capture', 'release')
                  )
                LIMIT 50
                """
            )
        ).all()
        for (job_id,) in orphan_rows:
            j_tok = job_id_var.set(str(job_id))
            try:
                released = db.execute(
                    text("SELECT reconciler_release_orphan_reservation(:job_id)"),
                    {"job_id": job_id},
                ).scalar_one()
                if released:
                    counts["orphans_released"] += 1
                    logger.error("reconciler released orphaned reservation")
            finally:
                job_id_var.reset(j_tok)

        # 4. Ledger drift detection (INV-4).
        drift_count = db.execute(
            text(
                """
                SELECT count(*)
                FROM credit_accounts a
                LEFT JOIN (
                    SELECT user_id,
                           COALESCE(SUM(available_delta), 0) AS avail_sum,
                           COALESCE(SUM(reserved_delta), 0) AS res_sum
                    FROM credit_ledger
                    GROUP BY user_id
                ) l ON l.user_id = a.user_id
                WHERE a.available_balance <> COALESCE(l.avail_sum, 0)
                   OR a.reserved_balance <> COALESCE(l.res_sum, 0)
                   OR a.available_balance < 0
                   OR a.reserved_balance < 0
                """
            )
        ).scalar_one()
        counts["drift_accounts"] = int(drift_count)
        if counts["drift_accounts"] > 0:
            logger.critical(
                "ledger drift detected",
                extra={"extra_fields": {"drift_accounts": counts["drift_accounts"]}},
            )
    return counts


def main() -> int:
    settings = load_settings()
    configure_logging(settings.SERVICE_NAME, settings.LOG_LEVEL, settings.PROMPT_CANARY_TOKEN)
    logger = logging.getLogger(__name__)
    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)

    stop_event = threading.Event()

    def _stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    logger.info("reconciler started")
    while not stop_event.is_set():
        try:
            counts = run_reconcile_cycle(session_factory, logger)
            if any(v > 0 for v in counts.values()):
                logger.info("reconcile cycle actions", extra={"extra_fields": counts})
        except SQLAlchemyError as exc:
            logger.error(
                "reconciler db error",
                extra={"extra_fields": {"error_type": type(exc).__name__}},
            )
        stop_event.wait(timeout=settings.RECONCILE_INTERVAL_SECONDS)
    logger.info("reconciler stopped gracefully")
    engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
