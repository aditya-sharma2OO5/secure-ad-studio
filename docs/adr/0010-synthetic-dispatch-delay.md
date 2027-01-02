# ADR-0010: Synthetic Outbox Dispatch Delay (60 s) and Server-Side Exclusion

- **Status:** Accepted (`P2c-FIX`, documented in `P2c-FIX2`)
- **Date:** 2027-01-02
- **Scope:** `backend/app/main.py`, `backend/alembic/versions/0003_synthetic_flag_and_active_sessions.py`, `infra/synthetic/monitor.py`

## Context

The outside-in synthetic browser journey (`O-4`, `O-7`) runs every `30 s` (`SYNTHETIC_INTERVAL_SECONDS=30`) to detect broken frontend deployments such as the reference incident where only `POST /api/generate` points at `http://localhost:8000/api/generate`.

Running full simulated generations (`30–90 s` each) every `30 s` against a worker pool with concurrency `2` would saturate the queue continuously, interfere with load measurements, and rapidly exhaust the synthetic account's credit balance. Conversely, mocking or stubbing `/api/generate` for the synthetic user would violate `HR-A4` and fail to verify the real database transaction, credit reservation, idempotency, and cancellation paths.

## Decision

1. Mark the seeded synthetic user row server-side with `users.is_synthetic = true` (`backend/app/seed.py`, Alembic revision `0003_synthetic_active_sessions`). No client-supplied header is trusted to claim synthetic status.
2. In `POST /api/generate` (`backend/app/main.py`), when `user.is_synthetic` is `true`, insert the transactional `outbox` row with `available_at = now() + make_interval(secs => 60)` (`outbox_delay_s = 60 if user.is_synthetic else 0`). Non-synthetic users use `0 s`.
3. In `POST /api/jobs/{job_id}/cancel`, call `api_cancel_outbox(job_id, user_id)` so unpublished `outbox` rows for cancelled jobs are marked `published_at = now()` with `last_error = 'cancelled_before_dispatch'` inside the cancellation transaction.
4. In `infra/synthetic/monitor.py`, execute the real UI flow: sign in -> ensure probe product -> cancel any leftover queued jobs -> check available credits against `Cost per job` -> click `Generate` (`202`) -> click `Cancel` (`200`) -> confirm `badge-cancelled` and credit release -> sign out. On post-accept failure, retry cancelling the created `job_id` once inside the same run.
5. Tag API metrics (`sas_http_requests_total`, `sas_jobs_created_total`) with `traffic_class="synthetic"` vs `"user"` and exclude `users.is_synthetic = true` from `reconciler_active_user_sessions_count(300)`.

## What the Synthetic Journey Does NOT Exercise

Because the synthetic job is cancelled within seconds during its `60 s` outbox delay, the synthetic journey does **not** verify:

- `dispatcher` polling `outbox` and publishing Celery tasks to Redis
- Redis broker health or Celery worker consumption, lease renewal, fencing tokens, or retry backoff
- `DeterministicSimulator` execution or failure-injection paths
- Garage output object upload or presigned `/storage-signed/` download path
- Ledger `capture` transition (it exercises `reserve` and `release`, not `capture`)
- User registration, password reset, Turnstile bot verification, or admin endpoints

Those paths remain covered by integration tests (`tests/test_p1a_integration.py`), `NoHealthyWorker`, `WorkerMetricsAbsent`, `QueueAgeHigh`, `JobFailureRatioHigh`, `CreditInvariantViolated`, and `M-1`/`M-3` evaluations.

## What Synthetic Exclusion Hides

Excluding `is_synthetic = true` from `ActiveSessionsNoJobsCreated`, `ApiTrafficAbsentWhileSessionsActive`, and `sas_active_sessions_count` prevents the probe from masking a real-user outage. The trade-off is that it hides:

- Regressions specific to `traffic_class="synthetic"` accounts or the `outbox_delay_s = 60` branch itself (covered only by `SyntheticJourneyFailing` / `SyntheticJourneyMissing`)
- Misclassification risk: if a real user account were erroneously flagged `users.is_synthetic = true`, its requests and sessions would be excluded from traffic-absence alerts
- Load impact if synthetic probes ever leaked past cancellation (for instance, during a prolonged `Cancel` outage exceeding `60 s`): delayed jobs would silently pile into `outbox` and burst into the worker pool `60 s` later

## Consequences & Mitigations

- **Positive:** Real `POST /api/generate`, RLS, idempotency, credit reservation, and cancellation paths are verified every `30 s` with zero steady-state worker usage and zero net credit drain.
- **Negative:** A broken `Cancel` endpoint combined with a `> 60 s` delay can let a synthetic job dispatch to the worker, consume `10` credits, and eventually exhaust the probe account.
- **Mitigation (`P2c-FIX2`):** `infra/synthetic/monitor.py` cancels leftover queued jobs before checking credits, retries cancelling the current run's job after post-`202` errors, and reports `credits_exhausted:available=...,required=...,reserved=...` as a dedicated failure reason instead of a generic HTTP `402`.
