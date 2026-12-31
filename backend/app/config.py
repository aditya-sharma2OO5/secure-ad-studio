"""Strict runtime configuration loader (docs/BRIEF.md D-2, AGENTS.md HR-A2).

Zero silent defaults: every field is required and validated at startup.
Placeholders, test keys in production, and failure injection in production are rejected.
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PLACEHOLDER_PREFIX = "CHANGE_ME_"
TURNSTILE_TEST_SITE_KEYS = frozenset(
    {
        "1x00000000000000000000AA",
        "2x00000000000000000000AB",
        "1x00000000000000000000BB",
        "2x00000000000000000000BB",
        "3x00000000000000000000FF",
    }
)
TURNSTILE_TEST_SECRET_KEYS = frozenset(
    {
        "1x0000000000000000000000000000000AA",
        "2x0000000000000000000000000000000AA",
        "3x0000000000000000000000000000000AA",
    }
)


def _reject_placeholder(field_name: str, value: str) -> None:
    if not value or not value.strip():
        raise ValueError(f"Setting {field_name} must not be empty")
    if PLACEHOLDER_PREFIX in value.upper():
        raise ValueError(f"Setting {field_name} still contains a placeholder value")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True, extra="ignore")

    APP_ENV: Literal["development", "staging", "production"] = Field(...)
    APP_ORIGIN: str = Field(...)

    POSTGRES_DB: str = Field(...)
    POSTGRES_HOST: str = Field(...)
    POSTGRES_PORT: int = Field(..., ge=1, le=65535)

    DB_ROLE_NAME: str = Field(...)
    DB_ROLE_PASSWORD: str = Field(...)
    DB_POOL_SIZE: int = Field(..., ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(..., ge=0, le=100)

    REDIS_HOST: str = Field(...)
    REDIS_PORT: int = Field(..., ge=1, le=65535)
    REDIS_PASSWORD: str = Field(...)

    GARAGE_ENDPOINT_URL: str = Field(...)
    GARAGE_S3_REGION: str = Field(...)
    GARAGE_BUCKET_NAME: str = Field(...)
    GARAGE_S3_ACCESS_KEY_ID: str = Field(...)
    GARAGE_S3_SECRET_ACCESS_KEY: str = Field(...)
    GARAGE_DOWNLOAD_ACCESS_KEY_ID: str = Field(...)
    GARAGE_DOWNLOAD_SECRET_ACCESS_KEY: str = Field(...)
    SIGNED_URL_TTL_SECONDS: int = Field(..., ge=10, le=600)

    SESSION_SECRET_KEY: str = Field(..., min_length=32)
    CSRF_SECRET_KEY: str = Field(..., min_length=32)
    SESSION_TTL_SECONDS: int = Field(..., ge=300, le=86400)
    SESSION_COOKIE_SECURE: bool = Field(...)
    PROMPT_CANARY_TOKEN: str = Field(..., min_length=12)

    TURNSTILE_MODE: Literal["siteverify", "bypass_non_prod"] = Field(...)
    TURNSTILE_SITE_KEY: str = Field(...)
    TURNSTILE_SECRET_KEY: str = Field(...)
    TURNSTILE_VERIFY_URL: str = Field(...)

    GENERATOR_MODE: Literal["simulator"] = Field(...)
    ALLOW_FAILURE_INJECTION: bool = Field(...)
    JOB_CREDIT_COST: int = Field(..., ge=1)
    JOB_SOFT_TIME_LIMIT_SECONDS: int = Field(..., ge=10)
    JOB_HARD_TIME_LIMIT_SECONDS: int = Field(..., ge=15)
    CELERY_VISIBILITY_TIMEOUT_SECONDS: int = Field(..., ge=30)
    JOB_LEASE_SECONDS: int = Field(..., ge=6)
    JOB_LEASE_RENEW_INTERVAL_SECONDS: int = Field(..., ge=1)
    MAX_JOB_RETRIES: int = Field(..., ge=0, le=10)
    RETRY_BASE_DELAY_SECONDS: int = Field(..., ge=1)
    RETRY_MAX_DELAY_SECONDS: int = Field(..., ge=1)
    DISPATCH_POLL_INTERVAL_SECONDS: float = Field(..., gt=0.05, le=60.0)
    RECONCILE_INTERVAL_SECONDS: float = Field(..., gt=0.5, le=300.0)
    HTTP_TIMEOUT_SECONDS: float = Field(..., gt=0.5, le=60.0)

    MAX_UPLOAD_BYTES: int = Field(..., ge=1024, le=20971520)
    LOGIN_RATE_LIMIT_PER_WINDOW: int = Field(..., ge=1, le=1000)
    LOGIN_RATE_WINDOW_SECONDS: int = Field(..., ge=10, le=3600)
    USER_READ_RATE_LIMIT_PER_WINDOW: int = Field(..., ge=1, le=1000)
    USER_WRITE_RATE_LIMIT_PER_WINDOW: int = Field(..., ge=1, le=1000)
    ADMIN_RATE_LIMIT_PER_WINDOW: int = Field(..., ge=1, le=1000)
    API_RATE_WINDOW_SECONDS: int = Field(..., ge=10, le=3600)
    REGISTER_INITIAL_CREDITS: int = Field(..., ge=0, le=10000)

    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(...)
    SERVICE_NAME: str = Field(...)

    @model_validator(mode="after")
    def validate_cross_field_rules(self) -> Settings:
        secret_fields = (
            ("APP_ORIGIN", self.APP_ORIGIN),
            ("POSTGRES_DB", self.POSTGRES_DB),
            ("POSTGRES_HOST", self.POSTGRES_HOST),
            ("DB_ROLE_NAME", self.DB_ROLE_NAME),
            ("DB_ROLE_PASSWORD", self.DB_ROLE_PASSWORD),
            ("REDIS_HOST", self.REDIS_HOST),
            ("REDIS_PASSWORD", self.REDIS_PASSWORD),
            ("GARAGE_ENDPOINT_URL", self.GARAGE_ENDPOINT_URL),
            ("GARAGE_S3_REGION", self.GARAGE_S3_REGION),
            ("GARAGE_BUCKET_NAME", self.GARAGE_BUCKET_NAME),
            ("GARAGE_S3_ACCESS_KEY_ID", self.GARAGE_S3_ACCESS_KEY_ID),
            ("GARAGE_S3_SECRET_ACCESS_KEY", self.GARAGE_S3_SECRET_ACCESS_KEY),
            ("GARAGE_DOWNLOAD_ACCESS_KEY_ID", self.GARAGE_DOWNLOAD_ACCESS_KEY_ID),
            ("GARAGE_DOWNLOAD_SECRET_ACCESS_KEY", self.GARAGE_DOWNLOAD_SECRET_ACCESS_KEY),
            ("SESSION_SECRET_KEY", self.SESSION_SECRET_KEY),
            ("CSRF_SECRET_KEY", self.CSRF_SECRET_KEY),
            ("PROMPT_CANARY_TOKEN", self.PROMPT_CANARY_TOKEN),
            ("TURNSTILE_SITE_KEY", self.TURNSTILE_SITE_KEY),
            ("TURNSTILE_SECRET_KEY", self.TURNSTILE_SECRET_KEY),
            ("TURNSTILE_VERIFY_URL", self.TURNSTILE_VERIFY_URL),
            ("SERVICE_NAME", self.SERVICE_NAME),
        )
        for name, val in secret_fields:
            _reject_placeholder(name, val)

        origin = urlparse(self.APP_ORIGIN)
        if origin.scheme not in {"http", "https"} or not origin.netloc:
            raise ValueError("APP_ORIGIN must be a valid http(s) origin")

        if self.JOB_HARD_TIME_LIMIT_SECONDS <= self.JOB_SOFT_TIME_LIMIT_SECONDS:
            raise ValueError("JOB_HARD_TIME_LIMIT_SECONDS must exceed JOB_SOFT_TIME_LIMIT_SECONDS")
        if self.CELERY_VISIBILITY_TIMEOUT_SECONDS <= self.JOB_HARD_TIME_LIMIT_SECONDS:
            raise ValueError(
                "CELERY_VISIBILITY_TIMEOUT_SECONDS must exceed JOB_HARD_TIME_LIMIT_SECONDS"
            )
        if self.JOB_LEASE_RENEW_INTERVAL_SECONDS >= self.JOB_LEASE_SECONDS:
            raise ValueError("JOB_LEASE_RENEW_INTERVAL_SECONDS must be less than JOB_LEASE_SECONDS")
        if self.RETRY_MAX_DELAY_SECONDS < self.RETRY_BASE_DELAY_SECONDS:
            raise ValueError("RETRY_MAX_DELAY_SECONDS must be >= RETRY_BASE_DELAY_SECONDS")
        if self.GARAGE_DOWNLOAD_ACCESS_KEY_ID == self.GARAGE_S3_ACCESS_KEY_ID:
            raise ValueError(
                "GARAGE_DOWNLOAD_ACCESS_KEY_ID must be distinct from GARAGE_S3_ACCESS_KEY_ID"
            )

        if self.APP_ENV == "production":
            if self.ALLOW_FAILURE_INJECTION:
                raise ValueError("ALLOW_FAILURE_INJECTION must be false in production")
            if not self.SESSION_COOKIE_SECURE:
                raise ValueError("SESSION_COOKIE_SECURE must be true in production")
            if origin.scheme != "https":
                raise ValueError("APP_ORIGIN must use https in production")
            if self.TURNSTILE_MODE != "siteverify":
                raise ValueError("TURNSTILE_MODE must be siteverify in production")
            if self.TURNSTILE_SITE_KEY in TURNSTILE_TEST_SITE_KEYS:
                raise ValueError("Cloudflare Turnstile test sitekey rejected in production")
            if self.TURNSTILE_SECRET_KEY in TURNSTILE_TEST_SECRET_KEYS:
                raise ValueError("Cloudflare Turnstile test secret key rejected in production")
        return self

    def sqlalchemy_url(self) -> str:
        from urllib.parse import quote_plus

        user = quote_plus(self.DB_ROLE_NAME)
        password = quote_plus(self.DB_ROLE_PASSWORD)
        return (
            f"postgresql+psycopg://{user}:{password}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    def redis_url(self, db_index: int) -> str:
        from urllib.parse import quote_plus

        password = quote_plus(self.REDIS_PASSWORD)
        return f"redis://:{password}@{self.REDIS_HOST}:{self.REDIS_PORT}/{db_index}"


def load_settings() -> Settings:
    return Settings()
