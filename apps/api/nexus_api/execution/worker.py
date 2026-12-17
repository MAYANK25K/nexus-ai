"""The worker runs approved actions. The reconciler cleans up when nobody knows how one ended.

A queue can deliver the same job twice, and a worker can die at any line. So the worker writes "RUNNING" into the
database before it touches anything outside. Only one worker can win that write. Whoever finds RUNNING later never
starts the action again. It is marked UNKNOWN, and the reconciler looks at the real service to find out what happened.
In short: at most once, and honest when unsure. See decision D-27 in docs/SECURITY_DECISIONS.md."""
import logging
import os
import re
import uuid
from dataclasses import dataclass

from db.conn import connect
from nexus_api.approvals.service import ApprovalError, ApprovalService
from nexus_api.audit import chain as audit
from nexus_api.audit.anchor import high_risk_executions_paused
from nexus_api.execution.executor import ActionUnsupported, OutcomeUnknown
from nexus_api.execution.service import JOB_KIND, SELECT_EXECUTION, Execution, TenantStore
from nexus_api.job_queue import Job, JobQueue

log = logging.getLogger("nexus.execution")

HIGH_RISKS = frozenset({"HIGH", "CRITICAL"})
WORKER_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
DEFAULT_LEASE_SECONDS = 180
DEFAULT_PAUSE_RETRY_SECONDS = 300

# These UPDATEs carry the state they expect in their WHERE. If another worker was faster, they match no row and we know.
CLAIM = ("UPDATE executions SET status = 'RUNNING', attempts = attempts + 1, worker_id = %s, started_at = now(), "
         "lease_expires_at = now() + make_interval(secs => %s), observed_before = %s "
         "WHERE id = %s AND status = 'QUEUED' RETURNING attempts")
RECORD = ("UPDATE executions SET status = %s, outcome_code = %s, lease_expires_at = NULL, "
          "finished_at = CASE WHEN %s IN ('SUCCEEDED', 'FAILED') THEN now() END "
          "WHERE id = %s AND status = 'RUNNING' AND worker_id = %s RETURNING id")
FAIL_QUEUED = ("UPDATE executions SET status = 'FAILED', outcome_code = %s, finished_at = now() "
               "WHERE id = %s AND status = 'QUEUED' RETURNING id")
EXPIRE_RUNNING = ("UPDATE executions SET status = 'UNKNOWN', outcome_code = 'LEASE_EXPIRED', lease_expires_at = NULL "
                  "WHERE id = %s AND status = 'RUNNING' AND lease_expires_at < now() RETURNING id")
FAIL_ABANDONED = ("UPDATE executions e SET status = 'FAILED', outcome_code = 'JOB_DEAD', finished_at = now() FROM jobs j "
                  "WHERE e.id = %s AND e.status = 'QUEUED' AND j.id = e.job_id AND j.tenant_id = e.tenant_id "
                  "AND j.status = 'dead' RETURNING e.id")
RESOLVE_UNKNOWN = ("UPDATE executions SET status = %s, outcome_code = %s, finished_at = now() "
                   "WHERE id = %s AND status = 'UNKNOWN' RETURNING id")
READ_FOR_RECONCILE = ("SELECT e.status, e.observed_before, a.action FROM executions e "
                      "JOIN approval_requests a ON a.id = e.approval_id AND a.tenant_id = e.tenant_id WHERE e.id = %s")
LIST_EXPIRED = ("SELECT id, tenant_id FROM executions WHERE status = 'RUNNING' AND lease_expires_at < now() "
                "ORDER BY lease_expires_at LIMIT %s")
LIST_QUEUED = "SELECT id, tenant_id FROM executions WHERE status = 'QUEUED' ORDER BY updated_at LIMIT %s"
LIST_UNKNOWN = ("SELECT id, tenant_id FROM executions WHERE status = 'UNKNOWN' "
                "AND updated_at <= now() - make_interval(secs => %s) ORDER BY updated_at LIMIT %s")


@dataclass(frozen=True)
class RunResult:
    job_id: uuid.UUID
    execution_id: uuid.UUID | None
    outcome: str        # SUCCEEDED, FAILED, UNKNOWN, PAUSED, REJECTED, DUPLICATE, RETRY
    code: str | None


def _payload_ids(payload) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    if not isinstance(payload, dict) or set(payload) != {"execution_id", "approval_id"}:
        return None, None
    try:
        return uuid.UUID(str(payload["execution_id"])), uuid.UUID(str(payload["approval_id"]))
    except ValueError:
        return None, None


class ExecutionWorker(TenantStore):
    def __init__(self, queue: JobQueue, approvals: ApprovalService, executor, worker_id: str, *,
                 app_password: str | None = None, audit_keys: audit.AuditKeys | None = None,
                 lease_seconds: float = DEFAULT_LEASE_SECONDS,
                 pause_retry_seconds: float = DEFAULT_PAUSE_RETRY_SECONDS):
        super().__init__(app_password, audit_keys)
        if not WORKER_ID.fullmatch(worker_id or ""):
            raise ValueError("worker_id must be 1 to 64 of A-Z a-z 0-9 _ . : -")
        if lease_seconds <= 2 * executor.timeout_seconds:
            raise ValueError("lease_seconds must exceed dispatch plus verify timeouts")  # or a live run looks dead
        self._queue, self._approvals, self._executor = queue, approvals, executor
        self.worker_id = worker_id
        self._lease = float(lease_seconds)
        self._pause_retry = float(pause_retry_seconds)

    def run_once(self) -> RunResult | None:
        job = self._queue.claim(self.worker_id, self._lease, kinds=[JOB_KIND])
        return self.process(job) if job else None

    def process(self, job: Job) -> RunResult:
        if job.kind != JOB_KIND:
            return self._reject(job, None, "WRONG_KIND")
        eid, aid = _payload_ids(self._queue.load_payload(job))
        if eid is None:
            return self._reject(job, None, "PAYLOAD_INVALID")
        # The tenant comes from the job's own record, never from its payload. If the payload names an execution of
        # another tenant, row security hides it and we find nothing.
        with self._tenant_tx(job.tenant_id) as c:
            row = c.execute(SELECT_EXECUTION, (eid,)).fetchone()
        e = Execution(*row) if row else None
        if e is None:
            return self._reject(job, eid, "TENANT_MISMATCH")
        if e.approval_id != aid:
            return self._reject(job, eid, "APPROVAL_MISMATCH")
        if e.job_id != job.id:
            return self._reject(job, eid, "JOB_MISMATCH")
        if e.status != "QUEUED":
            return self._redelivered(job, e)
        # Ask about the approval once more, it may have expired in the queue. We run the action this call returns, so
        # what was checked and what runs are the same thing.
        try:
            approval = self._approvals.assert_dispatchable(job.tenant_id, e.approval_id)
        except ApprovalError as exc:
            return self._fail_queued(job, e, "APPROVAL_" + str(exc))
        action = approval.action
        # When the audit log can no longer be copied to a safe place, risky actions wait. If that takes
        # longer than the approval is valid, they never run.
        if approval.risk in HIGH_RISKS and self._paused():
            with self._tenant_tx(job.tenant_id) as c:
                self._audit(c, job.tenant_id, "EXECUTION_PAUSED", e.id, code="ANCHOR_PAUSED", risk=approval.risk)
            self._queue.defer(job, self.worker_id, self._pause_retry, "ANCHOR_PAUSED")
            return RunResult(job.id, e.id, "PAUSED", "ANCHOR_PAUSED")
        try:
            self._executor.check(action)
        except ActionUnsupported as exc:
            return self._fail_queued(job, e, exc.code)
        try:
            before = self._executor.observe(action)
        except Exception:  # nothing has been started yet, so trying again is safe
            with self._tenant_tx(job.tenant_id) as c:
                self._audit(c, job.tenant_id, "EXECUTION_RETRY", e.id, code="OBSERVE_FAILED")
            self._queue.fail(job, self.worker_id, "OBSERVE_FAILED", retry_in_seconds=30)
            return RunResult(job.id, e.id, "RETRY", "OBSERVE_FAILED")
        # The point of no return. From here the action counts as started, even if we crash on the next line.
        with self._tenant_tx(job.tenant_id) as c:
            won = c.execute(CLAIM, (self.worker_id, self._lease, before, e.id)).fetchone()
            if won:
                self._audit(c, job.tenant_id, "EXECUTION_STARTED", e.id, approval_id=e.approval_id,
                            attempt=won[0])
            else:
                self._audit(c, job.tenant_id, "EXECUTION_DUPLICATE", e.id, code="CLAIM_LOST")
        if not won:
            self._queue.complete(job, self.worker_id)
            return RunResult(job.id, e.id, "DUPLICATE", "CLAIM_LOST")
        status, code = self._dispatch_and_verify(action)
        return self._record(job, e, status, code)

    def _paused(self) -> bool:
        with connect("nexus_app", self._password) as c:
            c.autocommit = True
            return high_risk_executions_paused(c)

    def _dispatch_and_verify(self, action: dict) -> tuple[str, str]:
        try:
            result = self._executor.dispatch(action)
        except OutcomeUnknown as exc:
            return "UNKNOWN", exc.code
        except Exception:
            return "UNKNOWN", "DISPATCH_ERROR"
        if not result.accepted:
            return "FAILED", result.code
        try:
            healthy = self._executor.verify(action)
        except Exception:
            return "UNKNOWN", "VERIFY_UNKNOWN"
        return ("SUCCEEDED", "VERIFIED") if healthy else ("FAILED", "VERIFY_FAILED")

    def _record(self, job: Job, e: Execution, status: str, code: str) -> RunResult:
        with self._tenant_tx(job.tenant_id) as c:
            done = c.execute(RECORD, (status, code, status, e.id, self.worker_id)).fetchone()
            if done:
                self._audit(c, job.tenant_id, "EXECUTION_" + status, e.id, approval_id=e.approval_id, code=code)
            else:  # we were too slow and somebody marked it UNKNOWN. The reconciler decides then
                self._audit(c, job.tenant_id, "EXECUTION_RESULT_LATE", e.id, code=code, status=status)
        self._queue.complete(job, self.worker_id)  # the job is done even if the action failed
        return RunResult(job.id, e.id, status if done else "UNKNOWN", code)

    def _fail_queued(self, job: Job, e: Execution, code: str) -> RunResult:
        with self._tenant_tx(job.tenant_id) as c:
            done = c.execute(FAIL_QUEUED, (code, e.id)).fetchone()
            self._audit(c, job.tenant_id, "EXECUTION_FAILED" if done else "EXECUTION_DUPLICATE", e.id,
                        approval_id=e.approval_id, code=code)
        self._queue.complete(job, self.worker_id)
        return RunResult(job.id, e.id, "FAILED" if done else "DUPLICATE", code)

    def _redelivered(self, job: Job, e: Execution) -> RunResult:
        """This job was delivered before. Whatever happened the first time, we do not run it again."""
        with self._tenant_tx(job.tenant_id) as c:
            expired = c.execute(EXPIRE_RUNNING, (e.id,)).fetchone() if e.status == "RUNNING" else None
            if expired:  # the worker before us died, maybe after the call
                self._audit(c, job.tenant_id, "EXECUTION_UNKNOWN", e.id, approval_id=e.approval_id,
                            code="LEASE_EXPIRED")
            else:
                self._audit(c, job.tenant_id, "EXECUTION_DUPLICATE", e.id, code="STATUS_" + e.status)
        self._queue.complete(job, self.worker_id)
        return RunResult(job.id, e.id, "UNKNOWN" if expired else "DUPLICATE",
                         "LEASE_EXPIRED" if expired else "STATUS_" + e.status)

    def _reject(self, job: Job, execution_id: uuid.UUID | None, code: str) -> RunResult:
        """The job does not fit its execution, so it is broken or forged. The audit event goes to the tenant that owns
        the job. Nothing may appear in the log of the other tenant."""
        with self._tenant_tx(job.tenant_id) as c:
            self._audit(c, job.tenant_id, "EXECUTION_JOB_REJECTED", execution_id, code=code, job_id=job.id)
        self._queue.dead_letter(job, self.worker_id, code)
        log.error("execution job %s rejected: %s", job.id, code)
        return RunResult(job.id, execution_id, "REJECTED", code)


class Reconciler(TenantStore):
    """Settles executions that were left hanging. The scheduler runs it every 30 seconds. It never runs an action, it
    only looks at the result."""

    def __init__(self, executor, *, app_password: str | None = None, claim_password: str | None = None,
                 audit_keys: audit.AuditKeys | None = None, grace_seconds: float = 60, batch: int = 100):
        super().__init__(app_password, audit_keys)
        self._executor = executor
        self._claim_password = claim_password or os.environ["NEXUS_JOB_CLAIM_PASSWORD"]
        self._grace = float(grace_seconds)
        self._batch = int(batch)
        self._reported: set[uuid.UUID] = set()  # already written down as "cannot tell"

    def _list(self, sql: str, args: tuple) -> list[tuple[uuid.UUID, uuid.UUID]]:
        with connect("nexus_job_claim", self._claim_password) as c:
            c.autocommit = True
            return [(r[0], r[1]) for r in c.execute(sql, args).fetchall()]

    def sweep(self) -> list[uuid.UUID]:
        """A worker that died leaves RUNNING behind. Once its lease is over, that becomes UNKNOWN. Returns the ids."""
        moved = []
        for eid, tid in self._list(LIST_EXPIRED, (self._batch,)):
            with self._tenant_tx(tid) as c:
                if c.execute(EXPIRE_RUNNING, (eid,)).fetchone():
                    self._audit(c, tid, "EXECUTION_UNKNOWN", eid, code="LEASE_EXPIRED")
                    moved.append(eid)
        return moved

    def fail_abandoned(self) -> list[uuid.UUID]:
        """The queue gives up on a job after the last attempt. If its execution never started, nobody would ever touch it
        again and the incident would say "running" forever. Nothing has happened yet, so it becomes FAILED."""
        failed = []
        for eid, tid in self._list(LIST_QUEUED, (self._batch,)):
            with self._tenant_tx(tid) as c:
                if c.execute(FAIL_ABANDONED, (eid,)).fetchone():
                    self._audit(c, tid, "EXECUTION_FAILED", eid, code="JOB_DEAD")
                    failed.append(eid)
        return failed

    def reconcile(self) -> list[tuple[uuid.UUID, str]]:
        """Ask the real service how each UNKNOWN execution ended. Returns (id, status).

        The grace period is there because a call that timed out can still finish a moment later."""
        results = []
        for eid, tid in self._list(LIST_UNKNOWN, (self._grace, self._batch)):
            with self._tenant_tx(tid) as c:
                row = c.execute(READ_FOR_RECONCILE, (eid,)).fetchone()
            if row is None or row[0] != "UNKNOWN":
                continue
            try:
                verdict = self._executor.reconcile(row[2], row[1])  # slow, so no transaction is open here
            except Exception:
                verdict = None
            status, code = {"DONE": ("SUCCEEDED", "RECONCILED_DONE"),
                            "NOT_DONE": ("FAILED", "RECONCILED_NOT_DONE"),
                            "UNHEALTHY": ("FAILED", "RECONCILED_UNHEALTHY")}.get(verdict, ("UNKNOWN", "INCONCLUSIVE"))
            with self._tenant_tx(tid) as c:
                if status == "UNKNOWN":
                    # Only a person can settle this one. We keep looking every 30 seconds, but say so only once, or a
                    # single stuck execution would add 2880 events a day to the audit log.
                    if eid not in self._reported:
                        self._audit(c, tid, "EXECUTION_RECONCILE_INCONCLUSIVE", eid, code=code)
                        self._reported.add(eid)
                elif c.execute(RESOLVE_UNKNOWN, (status, code, eid)).fetchone():
                    self._audit(c, tid, "EXECUTION_RECONCILED", eid, code=code, status=status)
                else:
                    continue
            results.append((eid, status))
        return results

    def run(self) -> list[tuple[uuid.UUID, str]]:
        self.sweep()
        self.fail_abandoned()
        return self.reconcile()
