"""Alembic environment reading DB settings strictly from environment (no fallback URL)."""

from __future__ import annotations

import os
from logging.config import fileConfig
from urllib.parse import quote_plus

from alembic import context
from sqlalchemy import create_engine, pool

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)


def _migration_url() -> str:
    host = os.environ["POSTGRES_HOST"]
    port = os.environ["POSTGRES_PORT"]
    db = os.environ["POSTGRES_DB"]
    user = os.environ["MIGRATOR_DB_USER"]
    password = os.environ["MIGRATOR_DB_PASSWORD"]
    for name, val in (
        ("POSTGRES_HOST", host),
        ("POSTGRES_PORT", port),
        ("POSTGRES_DB", db),
        ("MIGRATOR_DB_USER", user),
        ("MIGRATOR_DB_PASSWORD", password),
    ):
        if not val or "CHANGE_ME_" in val.upper():
            raise ValueError(f"Migration setting {name} is missing or placeholder")
    return f"postgresql+psycopg://{quote_plus(user)}:{quote_plus(password)}@{host}:{port}/{db}"


def run_migrations_offline() -> None:
    context.configure(
        url=_migration_url(), literal_binds=True, dialect_opts={"paramstyle": "named"}
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_migration_url(), poolclass=pool.NullPool, future=True)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
