"""Add narrow SECURITY DEFINER active-sessions count function for sas_reconciler (O-4).

Revision ID: 0002_reconciler_active_sessions
Revises: 0001_initial_schema_and_rls
Create Date: 2027-01-02
"""

from __future__ import annotations

from alembic import op

revision = "0002_reconciler_active_sessions"
down_revision = "0001_initial_schema_and_rls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.get_bind().exec_driver_sql(
        """
        CREATE OR REPLACE FUNCTION reconciler_active_sessions_count()
        RETURNS bigint
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT count(*)::bigint
            FROM public.sessions
            WHERE revoked_at IS NULL
              AND expires_at > now();
        $$;
        REVOKE ALL ON FUNCTION reconciler_active_sessions_count() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reconciler_active_sessions_count() TO sas_reconciler;
        """
    )


def downgrade() -> None:
    op.get_bind().exec_driver_sql("DROP FUNCTION IF EXISTS reconciler_active_sessions_count();")
