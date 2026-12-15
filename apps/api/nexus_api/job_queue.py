"""A job queue inside PostgreSQL (decision D-18).

Two database roles are used on purpose:
- nexus_job_claim finds, leases and finishes jobs. It sees jobs of every tenant, but never a payload.
- nexus_app reads the payload, only after setting the tenant taken from the job's own record.

How a job moves:  queued -> running (leased) -> succeeded
                  running + lease expired -> queued again (retry) -> ... -> dead (after max_attempts)
No database transaction is held open while a job runs: the lease is just a timestamp.
"""
import json
import logging
import uuid
from dataclasses import dataclass
from typing import Callable, Optional

from psycopg_pool import ConnectionPool

log = logging.getLogger("nexus.jobs")


@dataclass(frozen=True)
class Job:
    id: uuid.UUID
    tenant_id: uuid.UUID
    kind: str
    attempts: int


class JobQueue:
    def __init__(self, app_conninfo: str, claim_conninfo: str,
                 on_dead: Optional[Callable[[Job], None]] = None, max_size: int = 8):
        kw = {"autocommit": True}
        self._app = ConnectionPool(app_conninfo, min_size=1, max_size=max_size, kwargs=kw, open=True)
        self._claim = ConnectionPool(claim_conninfo, min_size=1, max_size=max_size, kwargs=kw, open=True)
        self._on_dead = on_dead

    def close(self):
        self._app.close()
        self._claim.close()

    # ---- producer side (runtime role, with a tenant) ----
    def enqueue(self, tenant_id, kind: str, payload: dict, idempotency_key: Optional[str] = None,
                max_attempts: int = 3) -> uuid.UUID:
        tenant = str(uuid.UUID(str(tenant_id)))
        with self._app.connection() as c, c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            row = c.execute(
                "INSERT INTO jobs (tenant_id, kind, payload, idempotency_key, max_attempts) "
                "VALUES (%s, %s, %s::jsonb, %s, %s) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id",
                (tenant, kind, json.dumps(payload), idempotency_key, max_attempts),
            ).fetchone()
            if row is None:  # same idempotency key again: hand back the job that already exists
                row = c.execute("SELECT id FROM jobs WHERE idempotency_key = %s", (idempotency_key,)).fetchone()
            return row[0]

    # ---- worker side (claim role) ----
    def claim(self, worker_id: str, lease_seconds: float = 30, kinds: Optional[list[str]] = None) -> Optional[Job]:
        """Lease one job. `kinds` limits the claim to those job kinds (None: any kind)."""
        with self._claim.connection() as c, c.transaction():
            # Abandoned jobs that already used all their attempts go to the dead-letter state.
            dead = c.execute(
                "UPDATE jobs SET status = 'dead', locked_by = NULL "
                "WHERE status = 'running' AND lease_expires_at < now() AND attempts >= max_attempts "
                "RETURNING id, tenant_id, kind, attempts"
            ).fetchall()
            # SKIP LOCKED: if another worker is claiming a row right now, skip it instead of waiting.
            row = c.execute(
                "UPDATE jobs SET status = 'running', attempts = attempts + 1, locked_by = %s, "
                "lease_expires_at = now() + make_interval(secs => %s) "
                "WHERE id = (SELECT id FROM jobs "
                "            WHERE ((status = 'queued' AND run_after <= now()) "
                "               OR (status = 'running' AND lease_expires_at < now() AND attempts < max_attempts)) "
                "              AND (%s::text[] IS NULL OR kind = ANY(%s::text[])) "
                "            ORDER BY run_after, created_at FOR UPDATE SKIP LOCKED LIMIT 1) "
                "RETURNING id, tenant_id, kind, attempts",
                (worker_id, lease_seconds, kinds, kinds),
            ).fetchone()
        for d in dead:
            self._alert(Job(*d))
        return Job(*row) if row else None

    def complete(self, job: Job, worker_id: str) -> bool:
        """True if we still held the lease. False means the job was given to someone else: do not count it."""
        with self._claim.connection() as c:
            return c.execute(
                "UPDATE jobs SET status = 'succeeded', locked_by = NULL, lease_expires_at = NULL "
                "WHERE id = %s AND status = 'running' AND locked_by = %s", (job.id, worker_id)
            ).rowcount == 1

    def fail(self, job: Job, worker_id: str, error_code: str, retry_in_seconds: float = 5) -> str:
        """Retry later, or dead-letter when attempts are used up. Returns the new status."""
        with self._claim.connection() as c:
            row = c.execute(
                "UPDATE jobs SET last_error_code = %s, locked_by = NULL, lease_expires_at = NULL, "
                "  status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END, "
                "  run_after = now() + make_interval(secs => %s) "
                "WHERE id = %s AND status = 'running' AND locked_by = %s RETURNING status",
                (error_code, retry_in_seconds, job.id, worker_id),
            ).fetchone()
        if row and row[0] == "dead":
            self._alert(job)
        return row[0] if row else "lease_lost"

    def defer(self, job: Job, worker_id: str, retry_in_seconds: float, error_code: str) -> bool:
        """Put the job back without counting this attempt (a hold, not a failure: for example a paused action).
        True if we still held the lease."""
        with self._claim.connection() as c:
            return c.execute(
                "UPDATE jobs SET status = 'queued', attempts = greatest(attempts - 1, 0), locked_by = NULL, "
                "  lease_expires_at = NULL, last_error_code = %s, run_after = now() + make_interval(secs => %s) "
                "WHERE id = %s AND status = 'running' AND locked_by = %s",
                (error_code, retry_in_seconds, job.id, worker_id),
            ).rowcount == 1

    def dead_letter(self, job: Job, worker_id: str, error_code: str) -> bool:
        """Dead-letter now, whatever attempts are left (a job that must never run, such as a tenant mismatch)."""
        with self._claim.connection() as c:
            done = c.execute(
                "UPDATE jobs SET status = 'dead', last_error_code = %s, locked_by = NULL, lease_expires_at = NULL "
                "WHERE id = %s AND status = 'running' AND locked_by = %s",
                (error_code, job.id, worker_id),
            ).rowcount == 1
        if done:
            self._alert(job)
        return done

    # ---- reading the payload (runtime role, tenant taken from the job record) ----
    def load_payload(self, job: Job) -> Optional[dict]:
        with self._app.connection() as c, c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(job.tenant_id),))
            row = c.execute("SELECT payload FROM jobs WHERE id = %s", (job.id,)).fetchone()
        return row[0] if row else None

    def _alert(self, job: Job):
        log.error("job %s (%s, tenant %s) is dead after %s attempts", job.id, job.kind, job.tenant_id, job.attempts)
        if self._on_dead:
            self._on_dead(job)
