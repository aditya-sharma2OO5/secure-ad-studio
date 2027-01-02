"""Idempotent FICTIONAL seed script for local/test environments (HR-A3)."""

from __future__ import annotations

import os
import sys
import uuid

from sqlalchemy import text

from app.config import load_settings
from app.db import create_db_engine, create_session_factory, transaction_scope
from app.security import hash_password


def _require_env(name: str) -> str:
    value = os.environ[name].strip()
    if not value or "CHANGE_ME_" in value.upper():
        raise ValueError(f"Environment variable {name} is empty or contains placeholder")
    return value


def _upsert_fictional_user(
    session_factory,
    email: str,
    password: str,
    role: str,
    initial_credits: int,
    *,
    is_synthetic: bool = False,
) -> None:
    norm = email.strip().lower()
    with transaction_scope(session_factory) as db:
        existing = db.execute(
            text("SELECT id, is_synthetic FROM users WHERE email = :email"),
            {"email": norm},
        ).first()
        if existing is not None:
            if bool(existing[1]) != is_synthetic:
                db.execute(
                    text("UPDATE users SET is_synthetic = :synth WHERE id = :id"),
                    {"synth": is_synthetic, "id": existing[0]},
                )
                print(f"SEED_UPDATED {norm} (is_synthetic={is_synthetic})")
            else:
                print(f"SEED_EXISTS  {norm} ({role}, is_synthetic={is_synthetic})")
            return
        uid = uuid.uuid4()
        pw_hash = hash_password(password)
        db.execute(
            text(
                """
                INSERT INTO users (
                    id, email, password_hash, role, is_fictional, is_synthetic, is_active
                )
                VALUES (:id, :email, :pw, :role, true, :synth, true)
                """
            ),
            {"id": uid, "email": norm, "pw": pw_hash, "role": role, "synth": is_synthetic},
        )
        db.execute(
            text(
                """
                INSERT INTO credit_accounts (user_id, available_balance, reserved_balance)
                VALUES (:uid, :credits, 0)
                """
            ),
            {"uid": uid, "credits": initial_credits},
        )
        if initial_credits > 0:
            db.execute(
                text(
                    """
                    INSERT INTO credit_ledger (
                        id, user_id, job_id, entry_type, available_delta, reserved_delta,
                        reason, actor_user_id, metadata
                    )
                    VALUES (
                        :id, :uid, NULL, 'grant', :credits, 0,
                        'fictional_seed_grant', :uid, CAST(:meta AS jsonb)
                    )
                    """
                ),
                {
                    "id": uuid.uuid4(),
                    "uid": uid,
                    "credits": initial_credits,
                    "meta": '{"fictional":true}',
                },
            )
        print(f"SEED_CREATED {norm} ({role}, credits={initial_credits})")


def main() -> int:
    settings = load_settings()
    if settings.APP_ENV == "production":
        raise RuntimeError("Refusing to run FICTIONAL seed script in production")
    admin_email = _require_env("SEED_ADMIN_EMAIL")
    admin_password = _require_env("SEED_ADMIN_PASSWORD")
    synth_email = _require_env("SYNTHETIC_USER_EMAIL")
    synth_password = _require_env("SYNTHETIC_USER_PASSWORD")

    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)
    try:
        _upsert_fictional_user(
            session_factory, admin_email, admin_password, "admin", 500, is_synthetic=False
        )
        _upsert_fictional_user(
            session_factory, synth_email, synth_password, "user", 100, is_synthetic=True
        )
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
