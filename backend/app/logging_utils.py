"""Structured JSON logging with request_id/job_id propagation and redaction (O-3, HR-C5)."""

from __future__ import annotations

import contextvars
import datetime
import json
import logging
import re
import sys
from typing import Any

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "request_id", default=None
)
job_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("job_id", default=None)

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "token",
        "session_token",
        "csrf_token",
        "secret",
        "authorization",
        "cookie",
        "set-cookie",
        "x-csrf-token",
        "x-amz-signature",
        "x-amz-credential",
        "signed_url",
        "url",
        "email",
        "prompt",
        "prompt_canary_token",
    }
)

QUERY_SECRET_RE = re.compile(r"X-Amz-[A-Za-z-]+=[A-Za-z0-9%._~/-]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)


def redact_string(value: str, canary: str | None) -> str:
    redacted = QUERY_SECRET_RE.sub("X-Amz-[REDACTED]", value)
    redacted = EMAIL_RE.sub("[EMAIL_REDACTED]", redacted)
    redacted = BEARER_RE.sub("Bearer [REDACTED]", redacted)
    if canary is not None and canary in redacted:
        redacted = redacted.replace(canary, "[CANARY_REDACTED]")
    return redacted


def sanitize_value(key: str | None, value: Any, canary: str | None) -> Any:
    if key is not None and key.lower() in SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_string(value, canary)
    if isinstance(value, dict):
        return {str(k): sanitize_value(str(k), v, canary) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_value(None, item, canary) for item in value]
    return value


class JsonFormatter(logging.Formatter):
    def __init__(self, service_name: str, canary_token: str | None) -> None:
        super().__init__()
        self._service_name = service_name
        self._canary_token = canary_token

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.datetime.now(datetime.UTC).isoformat(),
            "level": record.levelname,
            "service": self._service_name,
            "logger": record.name,
            "message": redact_string(record.getMessage(), self._canary_token),
            "request_id": request_id_var.get(),
            "job_id": job_id_var.get(),
        }
        extra_fields = record.__dict__.get("extra_fields")
        if isinstance(extra_fields, dict):
            payload["fields"] = sanitize_value(None, extra_fields, self._canary_token)
        if isinstance(record.exc_info, tuple) and record.exc_info[0] is not None:
            payload["error_type"] = record.exc_info[0].__name__
        elif record.exc_info:
            payload["error_type"] = "Error"
        return json.dumps(payload, separators=(",", ":"))


def configure_logging(service_name: str, level: str, canary_token: str | None) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(service_name=service_name, canary_token=canary_token))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
    for noisy in ("uvicorn.access", "botocore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
