"""Initial schema, append-only ledger constraints, FORCE RLS policies, and role functions.

Revision ID: 0001_initial_schema_and_rls
Revises:
Create Date: 2026-12-30
"""

from __future__ import annotations

from alembic import op

revision = "0001_initial_schema_and_rls"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.get_bind().exec_driver_sql(
        """
        CREATE TABLE users (
            id uuid PRIMARY KEY,
            email text NOT NULL UNIQUE,
            password_hash text NOT NULL,
            role text NOT NULL CHECK (role IN ('user', 'admin')),
            is_fictional boolean NOT NULL,
            is_active boolean NOT NULL DEFAULT true,
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE sessions (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash text NOT NULL UNIQUE,
            csrf_token text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            last_seen_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz
        );
        CREATE INDEX ix_sessions_user_id ON sessions(user_id);

        CREATE TABLE products (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name text NOT NULL,
            storage_key text NOT NULL UNIQUE,
            content_type text NOT NULL CHECK (
                content_type IN ('image/png', 'image/jpeg', 'image/webp')
            ),
            size_bytes integer NOT NULL CHECK (size_bytes > 0),
            sha256_hex text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_products_user_id ON products(user_id);

        CREATE TABLE credit_accounts (
            user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            available_balance bigint NOT NULL CHECK (available_balance >= 0),
            reserved_balance bigint NOT NULL CHECK (reserved_balance >= 0),
            updated_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE jobs (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            product_id uuid NOT NULL REFERENCES products(id) ON DELETE RESTRICT,
            user_prompt text NOT NULL,
            state text NOT NULL CHECK (
                state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')
            ),
            credit_cost bigint NOT NULL CHECK (credit_cost > 0),
            fencing_token bigint NOT NULL CHECK (fencing_token >= 0),
            attempt integer NOT NULL CHECK (attempt >= 0),
            max_retries integer NOT NULL CHECK (max_retries >= 0),
            lease_owner text,
            lease_expires_at timestamptz,
            next_attempt_at timestamptz,
            output_key text,
            output_sha256 text,
            output_size_bytes integer,
            is_simulated boolean NOT NULL,
            failure_injection text,
            error_code text,
            request_id text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            started_at timestamptz,
            completed_at timestamptz,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_jobs_state_lease ON jobs(state, lease_expires_at);
        CREATE INDEX ix_jobs_user_created ON jobs(user_id, created_at DESC);

        CREATE TABLE idempotency_keys (
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            key text NOT NULL,
            request_hash text NOT NULL,
            job_id uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            created_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (user_id, key)
        );

        CREATE TABLE outbox (
            id uuid PRIMARY KEY,
            job_id uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            request_id text NOT NULL,
            available_at timestamptz NOT NULL DEFAULT now(),
            published_at timestamptz,
            attempts integer NOT NULL DEFAULT 0,
            last_error text,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_outbox_job_id ON outbox(job_id);
        CREATE INDEX ix_outbox_pending
            ON outbox(available_at, created_at) WHERE published_at IS NULL;

        CREATE TABLE credit_ledger (
            id uuid PRIMARY KEY,
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            job_id uuid REFERENCES jobs(id) ON DELETE RESTRICT,
            entry_type text NOT NULL CHECK (
                entry_type IN ('grant', 'reserve', 'capture', 'release', 'refund', 'adjustment')
            ),
            available_delta bigint NOT NULL,
            reserved_delta bigint NOT NULL,
            reason text NOT NULL,
            actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
            metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            CHECK (available_delta <> 0 OR reserved_delta <> 0)
        );
        CREATE UNIQUE INDEX uq_credit_ledger_reserve_per_job
            ON credit_ledger(job_id) WHERE entry_type = 'reserve' AND job_id IS NOT NULL;
        CREATE UNIQUE INDEX uq_credit_ledger_settlement_per_job
            ON credit_ledger(job_id)
            WHERE entry_type IN ('capture', 'release') AND job_id IS NOT NULL;
        CREATE INDEX ix_credit_ledger_user_created ON credit_ledger(user_id, created_at DESC);

        CREATE TABLE audit_log (
            id uuid PRIMARY KEY,
            actor_user_id uuid,
            actor_role text NOT NULL,
            action text NOT NULL,
            target_type text NOT NULL,
            target_id text NOT NULL,
            request_id text,
            details jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_audit_log_created ON audit_log(created_at DESC);

        CREATE TABLE reconciler_events (
            id uuid PRIMARY KEY,
            job_id uuid,
            action text NOT NULL,
            details jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );

        -- Append-only enforcement triggers (J-5)
        CREATE OR REPLACE FUNCTION deny_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Table %% is append-only; %% is prohibited', TG_TABLE_NAME, TG_OP;
        END;
        $$;

        CREATE TRIGGER trg_credit_ledger_no_update
            BEFORE UPDATE ON credit_ledger FOR EACH ROW EXECUTE FUNCTION deny_mutation();
        CREATE TRIGGER trg_credit_ledger_no_delete
            BEFORE DELETE ON credit_ledger FOR EACH ROW EXECUTE FUNCTION deny_mutation();
        CREATE TRIGGER trg_audit_log_no_update
            BEFORE UPDATE ON audit_log FOR EACH ROW EXECUTE FUNCTION deny_mutation();
        CREATE TRIGGER trg_audit_log_no_delete
            BEFORE DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION deny_mutation();
        CREATE TRIGGER trg_reconciler_events_no_update
            BEFORE UPDATE ON reconciler_events FOR EACH ROW EXECUTE FUNCTION deny_mutation();
        CREATE TRIGGER trg_reconciler_events_no_delete
            BEFORE DELETE ON reconciler_events FOR EACH ROW EXECUTE FUNCTION deny_mutation();

        -- Enable AND Force RLS on every tenant/sensitive table (S-4, ADR-0004)
        ALTER TABLE users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE users FORCE ROW LEVEL SECURITY;
        ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE sessions FORCE ROW LEVEL SECURITY;
        ALTER TABLE products ENABLE ROW LEVEL SECURITY;
        ALTER TABLE products FORCE ROW LEVEL SECURITY;
        ALTER TABLE credit_accounts ENABLE ROW LEVEL SECURITY;
        ALTER TABLE credit_accounts FORCE ROW LEVEL SECURITY;
        ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE jobs FORCE ROW LEVEL SECURITY;
        ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
        ALTER TABLE idempotency_keys FORCE ROW LEVEL SECURITY;
        ALTER TABLE outbox ENABLE ROW LEVEL SECURITY;
        ALTER TABLE outbox FORCE ROW LEVEL SECURITY;
        ALTER TABLE credit_ledger ENABLE ROW LEVEL SECURITY;
        ALTER TABLE credit_ledger FORCE ROW LEVEL SECURITY;
        ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
        ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
        ALTER TABLE reconciler_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE reconciler_events FORCE ROW LEVEL SECURITY;

        -- Explicit owner (sas_migrator) policies so SECURITY DEFINER works under FORCE RLS
        CREATE POLICY users_migrator_all ON users
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY sessions_migrator_all ON sessions
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY products_migrator_all ON products
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY credit_accounts_migrator_all ON credit_accounts
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY jobs_migrator_all ON jobs
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY idempotency_keys_migrator_all ON idempotency_keys
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY outbox_migrator_all ON outbox
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY credit_ledger_migrator_all ON credit_ledger
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY audit_log_migrator_all ON audit_log
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);
        CREATE POLICY reconciler_events_migrator_all ON reconciler_events
            FOR ALL TO sas_migrator USING (true) WITH CHECK (true);

        -- Least-privilege grants & fail-closed RLS policies for sas_api
        GRANT SELECT ON users TO sas_api;
        CREATE POLICY users_api_select ON users FOR SELECT TO sas_api
            USING (
                id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            );

        GRANT SELECT, UPDATE (revoked_at, last_seen_at) ON sessions TO sas_api;
        CREATE POLICY sessions_api_owner ON sessions FOR SELECT TO sas_api
            USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);
        CREATE POLICY sessions_api_update_owner ON sessions FOR UPDATE TO sas_api
            USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
            WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

        GRANT SELECT, INSERT ON products TO sas_api;
        CREATE POLICY products_api_select ON products FOR SELECT TO sas_api
            USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);
        CREATE POLICY products_api_insert ON products FOR INSERT TO sas_api
            WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

        GRANT SELECT, UPDATE (available_balance, reserved_balance, updated_at)
            ON credit_accounts TO sas_api;
        CREATE POLICY credit_accounts_api_select ON credit_accounts FOR SELECT TO sas_api
            USING (
                user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            );
        CREATE POLICY credit_accounts_api_update ON credit_accounts FOR UPDATE TO sas_api
            USING (
                user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            )
            WITH CHECK (
                user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            );

        GRANT SELECT, INSERT,
            UPDATE (state, fencing_token, error_code, completed_at, updated_at)
            ON jobs TO sas_api;
        CREATE POLICY jobs_api_select ON jobs FOR SELECT TO sas_api
            USING (
                user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            );
        CREATE POLICY jobs_api_insert ON jobs FOR INSERT TO sas_api
            WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);
        CREATE POLICY jobs_api_update ON jobs FOR UPDATE TO sas_api
            USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
            WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

        GRANT SELECT, INSERT ON idempotency_keys TO sas_api;
        CREATE POLICY idempotency_api_select ON idempotency_keys FOR SELECT TO sas_api
            USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);
        CREATE POLICY idempotency_api_insert ON idempotency_keys FOR INSERT TO sas_api
            WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

        GRANT INSERT ON outbox TO sas_api;
        CREATE POLICY outbox_api_insert ON outbox FOR INSERT TO sas_api
            WITH CHECK (
                EXISTS (
                    SELECT 1 FROM jobs j
                    WHERE j.id = outbox.job_id
                      AND j.user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                )
            );

        GRANT SELECT, INSERT ON credit_ledger TO sas_api;
        CREATE POLICY credit_ledger_api_select ON credit_ledger FOR SELECT TO sas_api
            USING (
                user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            );
        CREATE POLICY credit_ledger_api_insert ON credit_ledger FOR INSERT TO sas_api
            WITH CHECK (
                user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
                OR current_setting('app.current_role', true) = 'admin'
            );

        GRANT SELECT, INSERT ON audit_log TO sas_api;
        CREATE POLICY audit_log_api_insert ON audit_log FOR INSERT TO sas_api WITH CHECK (true);
        CREATE POLICY audit_log_api_select_admin ON audit_log FOR SELECT TO sas_api
            USING (current_setting('app.current_role', true) = 'admin');

        GRANT SELECT ON reconciler_events TO sas_api;
        CREATE POLICY reconciler_events_api_select_admin ON reconciler_events FOR SELECT TO sas_api
            USING (current_setting('app.current_role', true) = 'admin');

        -- Least-privilege grants & policies for sas_worker (no users/sessions, no BYPASSRLS)
        GRANT SELECT, UPDATE (
            state, fencing_token, attempt, lease_owner, lease_expires_at,
            next_attempt_at, output_key, output_sha256, output_size_bytes,
            error_code, started_at, completed_at, updated_at
        ) ON jobs TO sas_worker;
        CREATE POLICY jobs_worker_rw ON jobs
            FOR ALL TO sas_worker USING (true) WITH CHECK (true);

        GRANT SELECT, UPDATE (available_balance, reserved_balance, updated_at)
            ON credit_accounts TO sas_worker;
        CREATE POLICY credit_accounts_worker_rw ON credit_accounts
            FOR ALL TO sas_worker USING (true) WITH CHECK (true);

        GRANT SELECT, INSERT ON credit_ledger TO sas_worker;
        CREATE POLICY credit_ledger_worker_select ON credit_ledger
            FOR SELECT TO sas_worker USING (true);
        CREATE POLICY credit_ledger_worker_insert ON credit_ledger
            FOR INSERT TO sas_worker WITH CHECK (true);

        GRANT INSERT ON outbox TO sas_worker;
        CREATE POLICY outbox_worker_insert ON outbox FOR INSERT TO sas_worker WITH CHECK (true);

        GRANT SELECT ON products TO sas_worker;
        CREATE POLICY products_worker_select ON products FOR SELECT TO sas_worker USING (true);

        GRANT INSERT ON audit_log TO sas_worker;
        CREATE POLICY audit_log_worker_insert ON audit_log
            FOR INSERT TO sas_worker WITH CHECK (true);

        -- Dedicated sas_dispatcher role (outbox ONLY, no BYPASSRLS, ADR-0004)
        GRANT SELECT, UPDATE (published_at, attempts, last_error) ON outbox TO sas_dispatcher;
        CREATE POLICY outbox_dispatcher_rw ON outbox
            FOR ALL TO sas_dispatcher USING (true) WITH CHECK (true);

        -- Dedicated sas_reconciler role (read-only RLS, SECURITY DEFINER writes, no BYPASSRLS)
        GRANT SELECT ON jobs, outbox, credit_accounts, credit_ledger, audit_log, reconciler_events
            TO sas_reconciler;
        CREATE POLICY jobs_reconciler_select ON jobs
            FOR SELECT TO sas_reconciler USING (true);
        CREATE POLICY outbox_reconciler_select ON outbox
            FOR SELECT TO sas_reconciler USING (true);
        CREATE POLICY credit_accounts_reconciler_select ON credit_accounts
            FOR SELECT TO sas_reconciler USING (true);
        CREATE POLICY credit_ledger_reconciler_select ON credit_ledger
            FOR SELECT TO sas_reconciler USING (true);
        CREATE POLICY audit_log_reconciler_select ON audit_log
            FOR SELECT TO sas_reconciler USING (true);
        CREATE POLICY reconciler_events_reconciler_select ON reconciler_events
            FOR SELECT TO sas_reconciler USING (true);

        -- Narrow SECURITY DEFINER functions for auth (granted strictly to sas_api)
        CREATE OR REPLACE FUNCTION auth_get_user_by_email(p_email text)
        RETURNS TABLE (
            id uuid,
            email text,
            password_hash text,
            role text,
            is_active boolean,
            is_fictional boolean
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            SELECT u.id, u.email, u.password_hash, u.role, u.is_active, u.is_fictional
            FROM public.users u
            WHERE u.email = lower(trim(p_email))
            LIMIT 1;
        $$;
        REVOKE ALL ON FUNCTION auth_get_user_by_email(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth_get_user_by_email(text) TO sas_api;

        CREATE OR REPLACE FUNCTION auth_register_user(
            p_id uuid,
            p_email text,
            p_password_hash text,
            p_initial_credits bigint,
            p_is_fictional boolean
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_email text := lower(trim(p_email));
        BEGIN
            IF EXISTS (SELECT 1 FROM public.users WHERE email = v_email) THEN
                RETURN false;
            END IF;
            INSERT INTO public.users (id, email, password_hash, role, is_fictional, is_active)
            VALUES (p_id, v_email, p_password_hash, 'user', p_is_fictional, true);

            INSERT INTO public.credit_accounts (user_id, available_balance, reserved_balance)
            VALUES (p_id, p_initial_credits, 0);

            IF p_initial_credits > 0 THEN
                INSERT INTO public.credit_ledger (
                    id, user_id, job_id, entry_type, available_delta, reserved_delta,
                    reason, actor_user_id, metadata
                )
                VALUES (
                    md5(p_id::text || ':register_grant')::uuid,
                    p_id, NULL, 'grant', p_initial_credits, 0,
                    'initial_registration_grant', p_id,
                    jsonb_build_object('fictional', p_is_fictional)
                );
            END IF;
            RETURN true;
        END;
        $$;
        REVOKE ALL ON FUNCTION auth_register_user(uuid, text, text, bigint, boolean) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth_register_user(uuid, text, text, bigint, boolean) TO sas_api;

        CREATE OR REPLACE FUNCTION auth_create_session(
            p_id uuid,
            p_user_id uuid,
            p_token_hash text,
            p_csrf_token text,
            p_expires_at timestamptz
        )
        RETURNS void
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
            INSERT INTO public.sessions (id, user_id, token_hash, csrf_token, expires_at)
            VALUES (p_id, p_user_id, p_token_hash, p_csrf_token, p_expires_at);
        $$;
        REVOKE ALL ON FUNCTION auth_create_session(uuid, uuid, text, text, timestamptz)
            FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth_create_session(uuid, uuid, text, text, timestamptz)
            TO sas_api;

        CREATE OR REPLACE FUNCTION auth_lookup_session(p_token_hash text)
        RETURNS TABLE (
            session_id uuid,
            user_id uuid,
            csrf_token text,
            email text,
            role text,
            is_fictional boolean
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RETURN QUERY
            WITH valid AS (
                SELECT s.id AS sid, s.user_id AS uid, s.csrf_token AS csrf,
                       u.email AS uemail, u.role AS urole, u.is_fictional AS ufic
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
            SELECT v.sid, v.uid, v.csrf, v.uemail, v.urole, v.ufic
            FROM valid v;
        END;
        $$;
        REVOKE ALL ON FUNCTION auth_lookup_session(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION auth_lookup_session(text) TO sas_api;

        -- Narrow SECURITY DEFINER mutation functions for sas_reconciler (fenced, audited)
        CREATE OR REPLACE FUNCTION reconciler_requeue_expired_job(
            p_job_id uuid,
            p_expected_fencing bigint
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_req_id text;
        BEGIN
            UPDATE public.jobs
            SET state = 'queued',
                fencing_token = fencing_token + 1,
                lease_owner = NULL,
                lease_expires_at = NULL,
                next_attempt_at = now(),
                error_code = 'lease_expired_requeued',
                updated_at = now()
            WHERE id = p_job_id
              AND state = 'running'
              AND fencing_token = p_expected_fencing
              AND lease_expires_at IS NOT NULL
              AND lease_expires_at < now()
            RETURNING request_id INTO v_req_id;

            IF NOT FOUND THEN
                RETURN false;
            END IF;

            INSERT INTO public.outbox (id, job_id, request_id, available_at)
            VALUES (
                md5(
                    p_job_id::text || ':requeue:' || p_expected_fencing::text
                    || ':' || clock_timestamp()::text
                )::uuid,
                p_job_id,
                v_req_id,
                now()
            );
            INSERT INTO public.reconciler_events (id, job_id, action, details)
            VALUES (
                md5(p_job_id::text || ':ev_req:' || clock_timestamp()::text)::uuid,
                p_job_id,
                'expired_lease_requeued',
                jsonb_build_object('previous_fencing_token', p_expected_fencing)
            );
            RETURN true;
        END;
        $$;
        REVOKE ALL ON FUNCTION reconciler_requeue_expired_job(uuid, bigint) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reconciler_requeue_expired_job(uuid, bigint) TO sas_reconciler;

        CREATE OR REPLACE FUNCTION reconciler_fail_expired_job(
            p_job_id uuid,
            p_expected_fencing bigint,
            p_error text
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_uid uuid;
            v_cost bigint;
        BEGIN
            UPDATE public.jobs
            SET state = 'failed',
                fencing_token = fencing_token + 1,
                lease_owner = NULL,
                lease_expires_at = NULL,
                error_code = p_error,
                completed_at = now(),
                updated_at = now()
            WHERE id = p_job_id
              AND state = 'running'
              AND fencing_token = p_expected_fencing
              AND lease_expires_at IS NOT NULL
              AND lease_expires_at < now()
            RETURNING user_id, credit_cost INTO v_uid, v_cost;

            IF NOT FOUND THEN
                RETURN false;
            END IF;

            IF NOT EXISTS (
                SELECT 1 FROM public.credit_ledger
                WHERE job_id = p_job_id AND entry_type IN ('capture', 'release')
            ) THEN
                INSERT INTO public.credit_ledger (
                    id, user_id, job_id, entry_type, available_delta, reserved_delta,
                    reason, actor_user_id, metadata
                )
                VALUES (
                    md5(p_job_id::text || ':reconciler_release')::uuid,
                    v_uid, p_job_id, 'release', v_cost, -v_cost,
                    p_error, NULL, jsonb_build_object('source', 'reconciler')
                );
                UPDATE public.credit_accounts
                SET available_balance = available_balance + v_cost,
                    reserved_balance = reserved_balance - v_cost,
                    updated_at = now()
                WHERE user_id = v_uid AND reserved_balance >= v_cost;
            END IF;

            INSERT INTO public.reconciler_events (id, job_id, action, details)
            VALUES (
                md5(p_job_id::text || ':ev_fail:' || clock_timestamp()::text)::uuid,
                p_job_id,
                'expired_lease_failed',
                jsonb_build_object('previous_fencing_token', p_expected_fencing, 'error', p_error)
            );
            RETURN true;
        END;
        $$;
        REVOKE ALL ON FUNCTION reconciler_fail_expired_job(uuid, bigint, text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reconciler_fail_expired_job(uuid, bigint, text) TO sas_reconciler;

        CREATE OR REPLACE FUNCTION reconciler_enqueue_stuck_job(p_job_id uuid)
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_req_id text;
        BEGIN
            SELECT request_id INTO v_req_id
            FROM public.jobs
            WHERE id = p_job_id AND state = 'queued';

            IF NOT FOUND THEN
                RETURN false;
            END IF;

            IF EXISTS (
                SELECT 1 FROM public.outbox
                WHERE job_id = p_job_id AND published_at IS NULL
            ) THEN
                RETURN false;
            END IF;

            INSERT INTO public.outbox (id, job_id, request_id, available_at)
            VALUES (
                md5(p_job_id::text || ':stuck:' || clock_timestamp()::text)::uuid,
                p_job_id,
                v_req_id,
                now()
            );
            INSERT INTO public.reconciler_events (id, job_id, action, details)
            VALUES (
                md5(p_job_id::text || ':ev_stuck:' || clock_timestamp()::text)::uuid,
                p_job_id,
                'stuck_job_reenqueued',
                '{}'::jsonb
            );
            RETURN true;
        END;
        $$;
        REVOKE ALL ON FUNCTION reconciler_enqueue_stuck_job(uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reconciler_enqueue_stuck_job(uuid) TO sas_reconciler;

        CREATE OR REPLACE FUNCTION reconciler_release_orphan_reservation(p_job_id uuid)
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_uid uuid;
            v_cost bigint;
        BEGIN
            SELECT user_id, credit_cost INTO v_uid, v_cost
            FROM public.jobs
            WHERE id = p_job_id AND state IN ('failed', 'cancelled');

            IF NOT FOUND THEN
                RETURN false;
            END IF;

            IF EXISTS (
                SELECT 1 FROM public.credit_ledger
                WHERE job_id = p_job_id AND entry_type IN ('capture', 'release')
            ) THEN
                RETURN false;
            END IF;

            INSERT INTO public.credit_ledger (
                id, user_id, job_id, entry_type, available_delta, reserved_delta,
                reason, actor_user_id, metadata
            )
            VALUES (
                md5(p_job_id::text || ':orphan_release')::uuid,
                v_uid, p_job_id, 'release', v_cost, -v_cost,
                'reconciler_orphan_release', NULL, jsonb_build_object('source', 'reconciler')
            );
            UPDATE public.credit_accounts
            SET available_balance = available_balance + v_cost,
                reserved_balance = reserved_balance - v_cost,
                updated_at = now()
            WHERE user_id = v_uid AND reserved_balance >= v_cost;

            INSERT INTO public.reconciler_events (id, job_id, action, details)
            VALUES (
                md5(p_job_id::text || ':ev_orphan:' || clock_timestamp()::text)::uuid,
                p_job_id,
                'orphan_reservation_released',
                jsonb_build_object('credit_cost', v_cost)
            );
            RETURN true;
        END;
        $$;
        REVOKE ALL ON FUNCTION reconciler_release_orphan_reservation(uuid) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION reconciler_release_orphan_reservation(uuid) TO sas_reconciler;
        """
    )


def downgrade() -> None:
    op.get_bind().exec_driver_sql(
        """
        DROP FUNCTION IF EXISTS reconciler_release_orphan_reservation(uuid);
        DROP FUNCTION IF EXISTS reconciler_enqueue_stuck_job(uuid);
        DROP FUNCTION IF EXISTS reconciler_fail_expired_job(uuid, bigint, text);
        DROP FUNCTION IF EXISTS reconciler_requeue_expired_job(uuid, bigint);
        DROP FUNCTION IF EXISTS auth_lookup_session(text);
        DROP FUNCTION IF EXISTS auth_create_session(uuid, uuid, text, text, timestamptz);
        DROP FUNCTION IF EXISTS auth_register_user(uuid, text, text, bigint, boolean);
        DROP FUNCTION IF EXISTS auth_get_user_by_email(text);
        DROP TABLE IF EXISTS reconciler_events;
        DROP TABLE IF EXISTS audit_log;
        DROP TABLE IF EXISTS credit_ledger;
        DROP TABLE IF EXISTS outbox;
        DROP TABLE IF EXISTS idempotency_keys;
        DROP TABLE IF EXISTS jobs;
        DROP TABLE IF EXISTS credit_accounts;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS sessions;
        DROP TABLE IF EXISTS users;
        DROP FUNCTION IF EXISTS deny_mutation();
        """
    )
