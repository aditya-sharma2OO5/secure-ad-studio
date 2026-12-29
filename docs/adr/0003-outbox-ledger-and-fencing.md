# ADR-0003: Transactional Outbox, Append-Only Credit Ledger, and Fencing Tokens

- **Status:** Accepted (P0, 2026-12-29)
- **Requirements:** INV-1..INV-5, J-1..J-10, reference incident (§2)

## Context
In the reference incident, synchronous generation timed out and credits were deducted even when generation calls never arrived at the API (assumption A-01). Retries, duplicate submissions, worker crashes, Redis restarts, and database errors during capture can otherwise double-charge users, strand reservations, or lose accepted jobs.

## Decision
1. **Single transactional intake (`POST /api/generate`):** Validates input and required `Idempotency-Key` (unique per user, SHA-256 canonical body hash checked — J-3). Within **one PostgreSQL transaction**, atomically: checks/locks credit account balance, inserts `jobs` row (`state='queued'`, `fencing_token=0`), appends `reserve` entry to append-only `credit_ledger` (decrementing `available_balance` / incrementing `reserved_balance` with `CHECK (available_balance >= 0)`), and inserts `outbox` row (`published_at IS NULL`). Returns `202 Accepted` immediately (J-1, J-4). No standalone client credit-deduction endpoint exists.
2. **Append-only ledger constraints (J-5):** Ledger event types: `grant`, `reserve`, `capture`, `release`, `refund`, `adjustment`. Partial unique indexes enforce at most one `reserve`, at most one `capture`, and at most one `release` per `job_id` (plus DB trigger/privilege revoking `UPDATE`/`DELETE` on `credit_ledger`).
3. **Outbox dispatcher:** Polls unpublished `outbox` rows using `SELECT ... FOR UPDATE SKIP LOCKED`, publishes task ID to Celery/Redis, marks `published_at`. Redis loss/restart only delays dispatch; no accepted job is lost (INV-5).
4. **Lease, fencing token & state machine (J-6):** Allowed transitions: `queued -> running`, `running -> succeeded | failed | cancelled | queued` (requeue on retryable failure/expired lease), `queued -> cancelled`. Claiming increments `fencing_token` and sets `lease_expires_at`. Completion/capture/release requires conditional `WHERE id = :id AND state = 'running' AND fencing_token = :tok`. Stale workers cannot overwrite state or capture credits.
5. **Output-before-capture ordering (INV-2):** Worker writes output to deterministic storage key (J-8), verifies object exists (HEAD check + size/hash metadata), and only then commits state `succeeded` + ledger `capture` in one DB transaction.
6. **Celery durability settings (J-7):** `task_acks_late=True`, `task_reject_on_worker_loss=True`, `worker_prefetch_multiplier=1`, Redis AOF (`appendonly yes`, `appendfsync everysec`) with `maxmemory-policy noeviction`, `task_soft_time_limit` / `task_time_limit` sized for 5-minute jobs, and `visibility_timeout` strictly greater than hard time limit (e.g., soft 360 s, hard 420 s, visibility timeout 900 s — exact constants set in `.env.example` and config).
7. **Reconciler (J-9):** Periodic process re-queues expired leases (incrementing fencing token on re-claim), re-publishes stuck undispatched outbox rows, releases orphaned reservations for terminal failed/cancelled jobs, computes ledger drift (`SUM(ledger)` vs cached account balances), and logs/exports Prometheus counters for every action.

## Consequences & Trade-offs
- **Benefits:** Strong consistency between job state, queue dispatch, and credits; survives Redis flush/restart, duplicate submits, duplicate Celery deliveries, and mid-job worker kills.
- **Limitations:** Slight write amplification (outbox table + periodic polling). If PostgreSQL itself is unavailable, `POST /api/generate` fails closed with `503` (zero jobs accepted without DB persistence). Exact timing under load measured in P1/P3.
- **Cannot stop:** Bugs inside manual admin `adjustment` actions (mitigated by mandatory reason + audit log + O-5 admin alert).
