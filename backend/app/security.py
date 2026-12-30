"""Authentication, password hashing, CSRF, Turnstile verification, and Redis throttling (S-2)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
import uuid

import httpx
import redis
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.config import Settings

_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
_DUMMY_HASH = _hasher.hash("non-matching-constant-work-sentinel-value")

SESSION_COOKIE_NAME = "sas_session"
CSRF_HEADER_NAME = "x-csrf-token"


def hash_password(plain: str) -> str:
    return _hasher.hash(plain)


def verify_password(plain: str, stored_hash: str) -> bool:
    try:
        return _hasher.verify(stored_hash, plain)
    except (VerifyMismatchError, InvalidHashError):
        return False


def verify_dummy_password(plain: str) -> None:
    """Equalize Argon2 work when an email is unknown (prevents timing user enumeration)."""
    try:
        _hasher.verify(_DUMMY_HASH, plain)
    except (VerifyMismatchError, InvalidHashError):
        return None


def generate_opaque_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str, secret_key: str) -> str:
    mac = hmac.new(secret_key.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256)
    return mac.hexdigest()


def generate_csrf_token(session_id: uuid.UUID, secret_key: str) -> str:
    nonce = secrets.token_urlsafe(24)
    msg = f"{session_id}:{nonce}".encode()
    sig = hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{nonce}.{sig}"


def verify_csrf_token(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided, expected)


def verify_turnstile(settings: Settings, token: str | None, remote_ip: str | None) -> bool:
    if settings.TURNSTILE_MODE == "bypass_non_prod":
        if settings.APP_ENV == "production":
            raise RuntimeError("Turnstile bypass attempted in production")
        return True
    if token is None or not token.strip():
        return False
    payload: dict[str, str] = {
        "secret": settings.TURNSTILE_SECRET_KEY,
        "response": token,
    }
    if remote_ip is not None:
        payload["remoteip"] = remote_ip
    try:
        with httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
            resp = client.post(settings.TURNSTILE_VERIFY_URL, data=payload)
            resp.raise_for_status()
            body = resp.json()
    except (httpx.HTTPError, ValueError):
        return False
    return bool(body.get("success") is True)


class RateLimiterUnavailableError(RuntimeError):
    """Raised when Redis throttling backend is unreachable (fail closed with 503)."""


def check_rate_limit(
    redis_client: redis.Redis,
    bucket_key: str,
    limit: int,
    window_seconds: int,
) -> bool:
    """Fixed-window atomic Redis counter. Returns True if allowed, False if over limit."""
    now_bucket = int(time.time()) // window_seconds
    full_key = f"rl:{bucket_key}:{now_bucket}"
    try:
        pipe = redis_client.pipeline(transaction=True)
        pipe.incr(full_key)
        pipe.expire(full_key, window_seconds + 5)
        result = pipe.execute()
        count = int(result[0])
    except redis.RedisError as exc:
        raise RateLimiterUnavailableError(
            f"Rate limiter backend error: {type(exc).__name__}"
        ) from exc
    return count <= limit


def hash_identifier(value: str, secret_key: str) -> str:
    mac = hmac.new(
        secret_key.encode("utf-8"), value.strip().lower().encode("utf-8"), hashlib.sha256
    )
    return mac.hexdigest()[:24]
