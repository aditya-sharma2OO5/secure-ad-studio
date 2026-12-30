"""Database engine, session factory, and transaction-local RLS context helpers (ADR-0004)."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session as DbSession
from sqlalchemy.orm import sessionmaker

from app.config import Settings


def create_db_engine(settings: Settings) -> Engine:
    return create_engine(
        settings.sqlalchemy_url(),
        pool_size=settings.DB_POOL_SIZE,
        max_overflow=settings.DB_MAX_OVERFLOW,
        pool_pre_ping=True,
        pool_timeout=settings.HTTP_TIMEOUT_SECONDS,
        future=True,
    )


def create_session_factory(engine: Engine) -> sessionmaker[DbSession]:
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def set_rls_context(db: DbSession, user_id: uuid.UUID, role: str) -> None:
    """Bind tenant context strictly for the current transaction (fail-closed when unset)."""
    db.execute(
        text("SELECT set_config('app.current_user_id', :uid, true)"),
        {"uid": str(user_id)},
    )
    db.execute(
        text("SELECT set_config('app.current_role', :role, true)"),
        {"role": role},
    )


@contextmanager
def transaction_scope(session_factory: sessionmaker[DbSession]) -> Iterator[DbSession]:
    db = session_factory()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
