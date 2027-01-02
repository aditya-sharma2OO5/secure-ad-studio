"""Celery worker launcher with multiprocess Prometheus metrics endpoint on :9101."""

from __future__ import annotations

import os
import pathlib
import shutil
import sys

WORKER_METRICS_PORT = 9101


def _prepare_multiproc_dir() -> pathlib.Path:
    raw = os.environ.get("PROMETHEUS_MULTIPROC_DIR")
    if raw is None or not raw.strip():
        raise RuntimeError("PROMETHEUS_MULTIPROC_DIR must be set for worker metrics")
    target = pathlib.Path(raw)
    if target.exists():
        for child in target.iterdir():
            if child.is_file():
                child.unlink()
            elif child.is_dir():
                shutil.rmtree(child)
    else:
        target.mkdir(parents=True, exist_ok=True)
    return target


def main() -> int:
    _prepare_multiproc_dir()
    from app.metrics import init_worker_metric_labels, start_worker_metrics_server
    from app.worker_tasks import celery_app

    init_worker_metric_labels()
    start_worker_metrics_server(port=WORKER_METRICS_PORT)
    argv = [
        "worker",
        "--loglevel=INFO",
        "--concurrency=2",
        "--prefetch-multiplier=1",
        "--without-gossip",
        "--without-mingle",
    ]
    celery_app.worker_main(argv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
