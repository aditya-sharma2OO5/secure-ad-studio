# Job and Credit Reconciliation Runbook (J-9)

Describes how failed, stuck, orphaned, and abandoned jobs are reconciled automatically by `app.reconciler` (role `sas_reconciler`, no `BYPASSRLS`).

## Automatic Reconciliation Loop (`RECONCILE_INTERVAL_SECONDS`)

| Condition | Detection Query | Action (`SECURITY DEFINER`, fenced) | Financial Effect |
|---|---|---|---|
| Expired `running` lease (`lease_expires_at < now()`), `attempt <= max_retries` | `jobs` policy `TO sas_reconciler` | `reconciler_requeue_expired_job(job_id, fencing_token)`: bumps `fencing_token`, resets `state='queued'`, clears lease, inserts new `outbox` row, logs `expired_lease_requeued` in `reconciler_events` | Reservation stays held; stale worker cannot capture due to bumped `fencing_token` |
| Expired `running` lease, `attempt > max_retries` | `jobs` policy `TO sas_reconciler` | `reconciler_fail_expired_job(job_id, fencing_token, reason)`: marks `state='failed'`, inserts single `release` row in `credit_ledger` if no settlement exists, restores `available_balance`, logs `expired_lease_failed` | Reserved credit released back to user |
| Stuck `queued` job (no pending `outbox` row after 10 s grace) | `jobs` left-anti-join `outbox` | `reconciler_enqueue_stuck_job(job_id)`: inserts `outbox` row, logs `stuck_job_reenqueued` | Reservation stays held; dispatcher republishes |
| Orphaned reservation (`state IN ('failed', 'cancelled')`, `reserve` exists, no `capture`/`release`) | `jobs` + `credit_ledger` | `reconciler_release_orphan_reservation(job_id)`: inserts single `release` row, restores `available_balance`, logs `orphan_reservation_released` | Reserved credit released back to user |
| Ledger drift (`credit_accounts` != `SUM(credit_ledger)` or negative balance) | Aggregate SQL check | Logs `CRITICAL ledger drift detected` with count (alerts wired in P2 `O-4`) | No silent auto-mutation; requires human investigation |

## Safety Properties
- Database partial unique index `uq_credit_ledger_settlement_per_job` enforces at most one `capture` or `release` per `job_id`, so concurrent worker completion and reconciler release cannot double-settle.
- `credit_ledger`, `audit_log`, and `reconciler_events` are append-only via triggers (`deny_mutation`).
- Manual incident bulk-refund CLI (dry-run default, idempotent, audited) is delivered in WS5 (`I-2`).
