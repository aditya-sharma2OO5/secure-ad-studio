"""Add users.is_synthetic flag, v2 session lookup, outbox cancel helper, and active-session window.

Revision ID: 0003_synthetic_active_sessions
Revises: 0002_reconciler_active_sessions
Create Date: 2027-01-02
"""

from __future__ import annotations

from alembic import op

revision = "0003_synthetic_active_sessions"
down_revision = "0002_reconciler_active_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.get_bind().exec_driver_sql(
        """
        ALTER TABLE public.users
            ADD COLUMN IF NOT EXISTS is_synthetic boolean NOT NULL DEFAULT false;

        -- Expand-only v2 lookup returning server-side is_synthetic (no client header trusted).
        CREATE OR REPLACE FUNCTION auth_lookup_session_v2(p_token_hash text)
        RETURNS TABLE (
            session_id uuid,
            user_id uuid,
            csrf_token text,
            email text,
            role text,
            is_fictional boolean,
            is_synthetic boolean
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RETURN QUERY
            WITH valid AS (
                SELECT s.id AS sid, s.user_id AS uid, s.csrf_token AS csrf,
                       u.email AS uemail, u.role AS urole,
                       u.is_fictional AS ufic, u.is_synthetic AS usynth
                FROM public.sessions s
                JOIN public.users u ON u.id = s.user_id
                WHERE s.token_hash = p_token_hash
                  AND s.revoked_at IS NULL
                  AND s.expires_at > now()
                  AND u.is_active = true
                LIMIT 1
            ),
            touched AS (
                UPDATE public.sessions
                SET last_seen_at = now()
                WHERE id IN (SELECT sid FROM valid)
                RETURNING id
            )
            SELECT v.sid, v.uid, v.csrf, v.uemail, v.urole, v.ufic, v.usynth
            FROM valid v;
        END;
        $$;
        REVOKE ALL ON FUNCTION auth_lookup_session_v2(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth_lookup_session_v2(text) TO sas_api;

        -- Narrow helper so cancel_job suppresses unpublished outbox rows atomically.
        CREATE OR REPLACE FUNCTION api_cancel_outbox(p_job_id uuid, p_user_id uuid)
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_count integer;
        BEGIN
            UPDATE public.outbox o
            SET published_at = now(),
                last_error = 'cancelled_before_dispatch'
            FROM public.jobs j
            WHERE o.job_id = p_job_id
              AND j.id = o.job_id
              AND j.user_id = p_user_id
              AND j.state = 'cancelled'
              AND o.published_at IS NULL;
            GET DIAGNOSTICS v_count = ROW_COUNT;
            RETURN v_count;
        END;
        $$;
        REVOKE ALL ON FUNCTION api_cancel_outbox(uuid, uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION api_cancel_outbox(uuid, uuid) TO sas_api;

        -- Count only recently active, non-synthetic user sessions (no BYPASSRLS).
        CREATE OR REPLACE FUNCTION reconciler_active_user_sessions_count(
            p_active_window_seconds integer
        )
        RETURNS bigint
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT count(*)::bigint
            FROM public.sessions s
            JOIN public.users u ON u.id = s.user_id
            WHERE s.revoked_at IS NULL
              AND s.expires_at > now()
              AND s.last_seen_at > now() - make_interval(secs => p_active_window_seconds)
              AND u.is_active = true
              AND u.is_synthetic = false;
        $$;
        REVOKE ALL ON FUNCTION reconciler_active_user_sessions_count(integer) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reconciler_active_user_sessions_count(integer) TO sas_reconciler;
        """
    )


def downgrade() -> None:
    op.get_bind().exec_driver_sql(
        """
        DROP FUNCTION IF EXISTS reconciler_active_user_sessions_count(integer);
        DROP FUNCTION IF EXISTS api_cancel_outbox(uuid, uuid);
        DROP FUNCTION IF EXISTS auth_lookup_session_v2(text);
        ALTER TABLE public.users DROP COLUMN IF EXISTS is_synthetic;
        """
    )
