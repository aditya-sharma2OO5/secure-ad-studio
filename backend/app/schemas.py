"""Pydantic request and response schemas (strict extra='forbid', generic safe fields)."""

from __future__ import annotations

import datetime
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuthCredentialsRequest(StrictModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=10, max_length=128)
    turnstile_token: str | None = None


class LoginRequest(StrictModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)
    turnstile_token: str | None = None


class UserMeResponse(BaseModel):
    id: uuid.UUID
    email: str
    role: Literal["user", "admin"]
    csrf_token: str
    is_fictional: bool
    job_credit_cost: int


class ProductResponse(BaseModel):
    id: uuid.UUID
    name: str
    content_type: str
    size_bytes: int
    created_at: datetime.datetime


class GenerateJobRequest(StrictModel):
    product_id: uuid.UUID
    prompt: str = Field(..., min_length=1, max_length=1000)
    failure_injection: (
        Literal[
            "retryable_once",
            "retryable_always",
            "non_retryable",
            "db_error_during_capture",
            "sleep_short_5s",
            "sleep_lease_test_14s",
            "sleep_kill_test_45s",
        ]
        | None
    ) = None


class JobResponse(BaseModel):
    id: uuid.UUID
    product_id: uuid.UUID
    state: Literal["queued", "running", "succeeded", "failed", "cancelled"]
    credit_cost: int
    attempt: int
    max_retries: int
    is_simulated: bool
    error_code: str | None
    has_output: bool
    request_id: str
    created_at: datetime.datetime
    started_at: datetime.datetime | None
    completed_at: datetime.datetime | None


class GenerateJobResponse(BaseModel):
    job_id: uuid.UUID
    state: str
    credit_cost: int
    idempotent_replay: bool
    is_simulated: bool


class OutputUrlResponse(BaseModel):
    job_id: uuid.UUID
    download_url: str
    expires_in_seconds: int
    is_simulated: bool


class CreditLedgerItem(BaseModel):
    id: uuid.UUID
    job_id: uuid.UUID | None
    entry_type: str
    available_delta: int
    reserved_delta: int
    reason: str
    created_at: datetime.datetime


class CreditsResponse(BaseModel):
    available_balance: int
    reserved_balance: int
    ledger: list[CreditLedgerItem]
    limit: int
    offset: int


class AdminCreditAdjustRequest(StrictModel):
    user_id: uuid.UUID
    delta: int = Field(..., ge=-100000, le=100000)
    reason: str = Field(..., min_length=5, max_length=500)


class AdminUserItem(BaseModel):
    id: uuid.UUID
    email: str
    role: str
    is_fictional: bool
    is_active: bool
    available_balance: int
    reserved_balance: int
    created_at: datetime.datetime


class AdminJobItem(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    product_id: uuid.UUID
    state: str
    credit_cost: int
    attempt: int
    fencing_token: int
    lease_expires_at: datetime.datetime | None
    error_code: str | None
    is_simulated: bool
    created_at: datetime.datetime
    completed_at: datetime.datetime | None


class AdminAuditItem(BaseModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_role: str
    action: str
    target_type: str
    target_id: str
    request_id: str | None
    details: dict[str, object]
    created_at: datetime.datetime


class PageResponse(BaseModel):
    items: list[dict[str, object]]
    limit: int
    offset: int
