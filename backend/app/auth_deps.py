"""Authentication, CSRF, Origin, and RBAC FastAPI dependencies (S-2, S-3)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session as DbSession

from app.config import Settings
from app.metrics import get_api_metrics
from app.security import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    hash_session_token,
    verify_csrf_token,
)


@dataclass(frozen=True)
class AuthenticatedUser:
    session_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    role: str
    csrf_token: str
    is_fictional: bool
    is_synthetic: bool


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _check_origin(request: Request, settings: Settings) -> None:
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") != settings.APP_ORIGIN.rstrip("/"):
        get_api_metrics().authz_denials_total.labels(reason="origin").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin check failed",
        )


def require_same_origin(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> None:
    _check_origin(request, settings)


def get_current_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthenticatedUser:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if raw_token is None or not raw_token:
        get_api_metrics().authz_denials_total.labels(reason="unauthenticated").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    token_hash = hash_session_token(raw_token, settings.SESSION_SECRET_KEY)
    session_factory = request.app.state.session_factory
    db: DbSession = session_factory()
    try:
        row = (
            db.execute(
                text(
                    "SELECT session_id, user_id, csrf_token, email, role, "
                    "is_fictional, is_synthetic "
                    "FROM auth_lookup_session_v2(:token_hash)"
                ),
                {"token_hash": token_hash},
            )
            .mappings()
            .first()
        )
        db.commit()
    finally:
        db.close()
    if row is None:
        get_api_metrics().authz_denials_total.labels(reason="unauthenticated").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    is_synth = bool(row["is_synthetic"])
    request.state.is_synthetic = is_synth
    return AuthenticatedUser(
        session_id=row["session_id"],
        user_id=row["user_id"],
        email=row["email"],
        role=row["role"],
        csrf_token=row["csrf_token"],
        is_fictional=bool(row["is_fictional"]),
        is_synthetic=is_synth,
    )


def require_csrf(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthenticatedUser:
    _check_origin(request, settings)
    provided = request.headers.get(CSRF_HEADER_NAME)
    if provided is None or not verify_csrf_token(provided, user.csrf_token):
        get_api_metrics().authz_denials_total.labels(reason="csrf").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )
    return user


def require_admin(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
) -> AuthenticatedUser:
    if user.role != "admin":
        get_api_metrics().authz_denials_total.labels(reason="rbac").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden",
        )
    return user


def require_admin_csrf(
    user: Annotated[AuthenticatedUser, Depends(require_csrf)],
) -> AuthenticatedUser:
    if user.role != "admin":
        get_api_metrics().authz_denials_total.labels(reason="rbac").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden",
        )
    return user
