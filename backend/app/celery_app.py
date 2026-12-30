"""Celery broker configuration sized for 5-minute video jobs (J-7)."""

from __future__ import annotations

from celery import Celery

from app.config import Settings

TASK_PROCESS_JOB = "app.worker_tasks.process_job"


def create_celery_app(settings: Settings) -> Celery:
    broker_url = settings.redis_url(0)
    app = Celery("secure_ad_studio", broker=broker_url)
    app.conf.update(
        task_serializer="json",
        accept_content=["json"],
        result_backend=None,
        task_ignore_result=True,
        task_acks_late=True,
        task_reject_on_worker_loss=True,
        worker_prefetch_multiplier=1,
        worker_send_task_events=False,
        task_soft_time_limit=settings.JOB_SOFT_TIME_LIMIT_SECONDS,
        task_time_limit=settings.JOB_HARD_TIME_LIMIT_SECONDS,
        broker_transport_options={
            "visibility_timeout": settings.CELERY_VISIBILITY_TIMEOUT_SECONDS,
            "socket_timeout": settings.HTTP_TIMEOUT_SECONDS,
            "socket_connect_timeout": settings.HTTP_TIMEOUT_SECONDS,
        },
        broker_connection_retry_on_startup=True,
        broker_connection_max_retries=5,
        timezone="UTC",
        enable_utc=True,
        worker_hijack_root_logger=False,
    )
    return app
