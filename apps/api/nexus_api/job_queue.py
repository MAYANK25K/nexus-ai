"""A job queue in a PostgreSQL table, so there is no second server to run (decision D-18 in docs/SECURITY_DECISIONS.md).

A worker does not own a job, it borrows it for some seconds (the lease). If the worker dies, the lease runs out and
somebody else gets the job. No transaction stays open meanwhile. The price: a job can be delivered twice, so whoever
handles it must cope with that.

The role nexus_job_claim hands out the jobs of all tenants but cannot read what is in them. The content is read as
nexus_app, after switching to the tenant of that job."""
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

    def enqueue(self, tenant_id, kind: str, payload: dict, idempotency_key: Optional[str] = None,
                max_attempts: int = 3) -> uuid.UUID:
        """Add a job. A second call with the same idempotency_key adds nothing and returns the first job."""
        tenant = str(uuid.UUID(str(tenant_id)))
        with self._app.connection() as c, c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            row = c.execute(
                "INSERT INTO jobs (tenant_id, kind, payload, idempotency_key, max_attempts) "
                "VALUES (%s, %s, %s::jsonb, %s, %s) ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING id",
                (tenant, kind, json.dumps(payload), idempotency_key, max_attempts),
            ).fetchone()
            if row is None:  # the key was used before
                row = c.execute("SELECT id FROM jobs WHERE idempotency_key = %s", (idempotency_key,)).fetchone()
            return row[0]

    def claim(self, worker_id: str, lease_seconds: float = 30, kinds: Optional[list[str]] = None) -> Optional[Job]:
        """Borrow the next job, or None if there is nothing to do."""
        with self._claim.connection() as c, c.transaction():
            # Their worker vanished on the last allowed try. Nobody gets them again, a person has to look.
            dead = c.execute(
                "UPDATE jobs SET status = 'dead', locked_by = NULL "
                "WHERE status = 'running' AND lease_expires_at < now() AND attempts >= max_attempts "
                "RETURNING id, tenant_id, kind, attempts"
            ).fetchall()
            # FOR UPDATE locks the row we pick. SKIP LOCKED makes other workers step over it to the next job. Without it
            # they would all queue up behind the same row.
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
        """False means our lease was over and somebody else has the job, so our result does not count."""
        with self._claim.connection() as c:
            return c.execute(
                "UPDATE jobs SET status = 'succeeded', locked_by = NULL, lease_expires_at = NULL "
                "WHERE id = %s AND status = 'running' AND locked_by = %s", (job.id, worker_id)
            ).rowcount == 1

    def fail(self, job: Job, worker_id: str, error_code: str, retry_in_seconds: float = 5) -> str:
        """Try again later, or give up after the last attempt. Returns "queued", "dead" or "lease_lost"."""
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
        """Put the job back without counting the attempt. For waiting, not for errors."""
        with self._claim.connection() as c:
            return c.execute(
                "UPDATE jobs SET status = 'queued', attempts = greatest(attempts - 1, 0), locked_by = NULL, "
                "  lease_expires_at = NULL, last_error_code = %s, run_after = now() + make_interval(secs => %s) "
                "WHERE id = %s AND status = 'running' AND locked_by = %s",
                (error_code, retry_in_seconds, job.id, worker_id),
            ).rowcount == 1

    def dead_letter(self, job: Job, worker_id: str, error_code: str) -> bool:
        """Give up at once. For a job that must never run, whatever attempts are left."""
        with self._claim.connection() as c:
            done = c.execute(
                "UPDATE jobs SET status = 'dead', last_error_code = %s, locked_by = NULL, lease_expires_at = NULL "
                "WHERE id = %s AND status = 'running' AND locked_by = %s",
                (error_code, job.id, worker_id),
            ).rowcount == 1
        if done:
            self._alert(job)
        return done

    def load_payload(self, job: Job) -> Optional[dict]:
        with self._app.connection() as c, c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(job.tenant_id),))
            row = c.execute("SELECT payload FROM jobs WHERE id = %s", (job.id,)).fetchone()
        return row[0] if row else None

    def _alert(self, job: Job):
        log.error("job %s (%s, tenant %s) is dead after %s attempts", job.id, job.kind, job.tenant_id, job.attempts)
        if self._on_dead:
            self._on_dead(job)
