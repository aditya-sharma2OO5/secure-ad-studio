#!/usr/bin/env python3
"""Verify and save final M-3 baseline job states and ledger entries by direct SQL (P2a #1)."""

from __future__ import annotations

import datetime
import json
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import eval_runner  # noqa: E402

M3_WINDOW_START_UTC = "2026-12-31T00:30:20+00:00"
M3_WINDOW_END_UTC = "2026-12-31T07:00:30+00:00"


def _rows(env_path: pathlib.Path, env: dict[str, str], sql: str) -> list[list[str]]:
    raw = eval_runner._psql(env_path, env, sql)
    return [line.split("|") for line in raw.splitlines() if line.strip()]


def main() -> int:
    env_path = REPO_ROOT / ".env"
    env = eval_runner._load_env(env_path)

    idle = eval_runner._wait_for_queue_idle(env_path, env, max_wait_s=600, label="P2a-M3-final")

    # Static SQL constants (zero interpolation or runtime concatenation; avoids S608).
    m3_user_count_sql = """
        WITH m3_users AS (
          SELECT DISTINCT u.id FROM users u
          JOIN credit_ledger l ON l.user_id = u.id
          WHERE u.is_fictional = true
            AND u.email LIKE 'eval-%@fictional.invalid'
            AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
            AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
            AND l.entry_type = 'grant'
            AND l.available_delta = 100
        )
        SELECT count(*) FROM m3_users;
    """
    job_states_sql = """
        WITH m3_users AS (
          SELECT DISTINCT u.id FROM users u
          JOIN credit_ledger l ON l.user_id = u.id
          WHERE u.is_fictional = true
            AND u.email LIKE 'eval-%@fictional.invalid'
            AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
            AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
            AND l.entry_type = 'grant'
            AND l.available_delta = 100
        )
        SELECT j.state, count(*) FROM jobs j
        JOIN m3_users mu ON mu.id = j.user_id
        GROUP BY j.state ORDER BY j.state;
    """
    ledger_summary_sql = """
        WITH m3_users AS (
          SELECT DISTINCT u.id FROM users u
          JOIN credit_ledger l ON l.user_id = u.id
          WHERE u.is_fictional = true
            AND u.email LIKE 'eval-%@fictional.invalid'
            AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
            AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
            AND l.entry_type = 'grant'
            AND l.available_delta = 100
        )
        SELECT l.entry_type, count(*), COALESCE(SUM(l.available_delta),0),
          COALESCE(SUM(l.reserved_delta),0)
        FROM credit_ledger l JOIN m3_users mu ON mu.id = l.user_id
        GROUP BY l.entry_type ORDER BY l.entry_type;
    """
    acct_summary_sql = """
        WITH m3_users AS (
          SELECT DISTINCT u.id FROM users u
          JOIN credit_ledger l ON l.user_id = u.id
          WHERE u.is_fictional = true
            AND u.email LIKE 'eval-%@fictional.invalid'
            AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
            AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
            AND l.entry_type = 'grant'
            AND l.available_delta = 100
        )
        SELECT count(*), COALESCE(SUM(a.available_balance),0),
          COALESCE(SUM(a.reserved_balance),0),
          COALESCE(MIN(a.available_balance),0), COALESCE(MAX(a.available_balance),0),
          COALESCE(MIN(a.reserved_balance),0), COALESCE(MAX(a.reserved_balance),0)
        FROM credit_accounts a JOIN m3_users mu ON mu.id = a.user_id;
    """

    m3_user_count = int(eval_runner._psql(env_path, env, m3_user_count_sql))
    job_state_rows = _rows(env_path, env, job_states_sql)
    job_states = {r[0]: int(r[1]) for r in job_state_rows}
    total_m3_jobs = sum(job_states.values())

    ledger_rows = _rows(env_path, env, ledger_summary_sql)
    ledger_summary = {
        r[0]: {
            "count": int(r[1]),
            "sum_available_delta": int(r[2]),
            "sum_reserved_delta": int(r[3]),
        }
        for r in ledger_rows
    }

    acct_row = _rows(env_path, env, acct_summary_sql)[0]

    scoped_checks = {
        "dup_reserve": """
            WITH m3_users AS (
              SELECT DISTINCT u.id FROM users u
              JOIN credit_ledger l ON l.user_id = u.id
              WHERE u.is_fictional = true
                AND u.email LIKE 'eval-%@fictional.invalid'
                AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
                AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
                AND l.entry_type = 'grant'
                AND l.available_delta = 100
            )
            SELECT count(*) FROM (
              SELECT l.job_id FROM credit_ledger l JOIN m3_users mu ON mu.id = l.user_id
              WHERE l.entry_type='reserve' AND l.job_id IS NOT NULL
              GROUP BY l.job_id HAVING count(*) > 1
            ) t;
        """,
        "dup_settlement": """
            WITH m3_users AS (
              SELECT DISTINCT u.id FROM users u
              JOIN credit_ledger l ON l.user_id = u.id
              WHERE u.is_fictional = true
                AND u.email LIKE 'eval-%@fictional.invalid'
                AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
                AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
                AND l.entry_type = 'grant'
                AND l.available_delta = 100
            )
            SELECT count(*) FROM (
              SELECT l.job_id FROM credit_ledger l JOIN m3_users mu ON mu.id = l.user_id
              WHERE l.entry_type IN ('capture','release') AND l.job_id IS NOT NULL
              GROUP BY l.job_id HAVING count(*) > 1
            ) t;
        """,
        "capture_without_output": """
            WITH m3_users AS (
              SELECT DISTINCT u.id FROM users u
              JOIN credit_ledger l ON l.user_id = u.id
              WHERE u.is_fictional = true
                AND u.email LIKE 'eval-%@fictional.invalid'
                AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
                AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
                AND l.entry_type = 'grant'
                AND l.available_delta = 100
            )
            SELECT count(*) FROM credit_ledger l
            JOIN m3_users mu ON mu.id = l.user_id
            JOIN jobs j ON j.id = l.job_id
            WHERE l.entry_type='capture'
              AND (j.state <> 'succeeded' OR j.output_key IS NULL OR j.output_size_bytes IS NULL);
        """,
        "unsettled_terminal_jobs": """
            WITH m3_users AS (
              SELECT DISTINCT u.id FROM users u
              JOIN credit_ledger l ON l.user_id = u.id
              WHERE u.is_fictional = true
                AND u.email LIKE 'eval-%@fictional.invalid'
                AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
                AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
                AND l.entry_type = 'grant'
                AND l.available_delta = 100
            )
            SELECT count(*) FROM jobs j JOIN m3_users mu ON mu.id = j.user_id
            WHERE j.state IN ('succeeded','failed','cancelled')
              AND (SELECT count(*) FROM credit_ledger l
                   WHERE l.job_id = j.id AND l.entry_type IN ('capture','release')) <> 1;
        """,
        "non_terminal_jobs": """
            WITH m3_users AS (
              SELECT DISTINCT u.id FROM users u
              JOIN credit_ledger l ON l.user_id = u.id
              WHERE u.is_fictional = true
                AND u.email LIKE 'eval-%@fictional.invalid'
                AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
                AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
                AND l.entry_type = 'grant'
                AND l.available_delta = 100
            )
            SELECT count(*) FROM jobs j JOIN m3_users mu ON mu.id = j.user_id
            WHERE j.state NOT IN ('succeeded','failed','cancelled');
        """,
        "ledger_drift_or_negative": """
            WITH m3_users AS (
              SELECT DISTINCT u.id FROM users u
              JOIN credit_ledger l ON l.user_id = u.id
              WHERE u.is_fictional = true
                AND u.email LIKE 'eval-%@fictional.invalid'
                AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
                AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
                AND l.entry_type = 'grant'
                AND l.available_delta = 100
            )
            SELECT count(*) FROM credit_accounts a JOIN m3_users mu ON mu.id = a.user_id
            LEFT JOIN (SELECT user_id, COALESCE(SUM(available_delta),0) AS av,
              COALESCE(SUM(reserved_delta),0) AS rs FROM credit_ledger GROUP BY user_id) l
              ON l.user_id = a.user_id
            WHERE a.available_balance <> COALESCE(l.av,0)
              OR a.reserved_balance <> COALESCE(l.rs,0)
              OR a.available_balance < 0 OR a.reserved_balance < 0;
        """,
    }
    invariants = {
        name: int(eval_runner._psql(env_path, env, sql)) for name, sql in scoped_checks.items()
    }
    global_invariants = eval_runner._check_credit_invariants_sql(env_path, env)

    # Save detailed per-user/per-job snapshot to gitignored outputs/P2a/
    out_raw_dir = REPO_ROOT / "outputs" / "P2a"
    out_raw_dir.mkdir(parents=True, exist_ok=True)
    raw_jobs_sql = """
        WITH m3_users AS (
          SELECT DISTINCT u.id FROM users u
          JOIN credit_ledger l ON l.user_id = u.id
          WHERE u.is_fictional = true
            AND u.email LIKE 'eval-%@fictional.invalid'
            AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
            AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
            AND l.entry_type = 'grant'
            AND l.available_delta = 100
        )
        SELECT j.id, j.user_id, j.state, j.credit_cost, j.attempt,
          (j.output_key IS NOT NULL), j.output_size_bytes, j.created_at, j.completed_at
        FROM jobs j JOIN m3_users mu ON mu.id = j.user_id ORDER BY j.created_at, j.id;
    """
    raw_ledger_sql = """
        WITH m3_users AS (
          SELECT DISTINCT u.id FROM users u
          JOIN credit_ledger l ON l.user_id = u.id
          WHERE u.is_fictional = true
            AND u.email LIKE 'eval-%@fictional.invalid'
            AND u.created_at >= '2026-12-31T00:30:20+00:00'::timestamptz
            AND u.created_at <= '2026-12-31T07:00:30+00:00'::timestamptz
            AND l.entry_type = 'grant'
            AND l.available_delta = 100
        )
        SELECT l.id, l.user_id, l.job_id, l.entry_type, l.available_delta,
          l.reserved_delta, l.reason, l.created_at
        FROM credit_ledger l JOIN m3_users mu ON mu.id = l.user_id
        ORDER BY l.created_at, l.id;
    """
    raw_jobs = eval_runner._psql(env_path, env, raw_jobs_sql)
    raw_ledger = eval_runner._psql(env_path, env, raw_ledger_sql)
    (out_raw_dir / "m3_final_jobs.psv").write_text(raw_jobs + "\n", encoding="utf-8")
    (out_raw_dir / "m3_final_ledger.psv").write_text(raw_ledger + "\n", encoding="utf-8")

    payload = {
        "captured_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "baseline_commit": "2d325cac85d2764583d08c6ab69524ef7521c1ae",
        "window_start_utc": M3_WINDOW_START_UTC,
        "window_end_utc": M3_WINDOW_END_UTC,
        "pre_check_idle": idle,
        "m3_user_count": m3_user_count,
        "m3_total_jobs": total_m3_jobs,
        "m3_job_states": job_states,
        "m3_ledger_by_entry_type": ledger_summary,
        "m3_credit_accounts_summary": {
            "accounts": int(acct_row[0]),
            "sum_available_balance": int(acct_row[1]),
            "sum_reserved_balance": int(acct_row[2]),
            "min_available_balance": int(acct_row[3]),
            "max_available_balance": int(acct_row[4]),
            "min_reserved_balance": int(acct_row[5]),
            "max_reserved_balance": int(acct_row[6]),
        },
        "m3_invariants": invariants,
        "global_invariants": global_invariants,
    }
    print(json.dumps(payload, indent=2))
    failed = any(v != 0 for v in invariants.values()) or any(
        v != 0 for v in global_invariants.values()
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
