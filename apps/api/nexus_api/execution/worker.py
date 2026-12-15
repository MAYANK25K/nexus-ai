"""The execution worker and the reconciler (Phase 2b; APR-04, APR-09, APR-10, RLS-WORKER; decision D-27).

For one execution.run job the worker, in this order:
1. reads the payload (ids only) with the tenant taken from the job's own record, and re-checks that this tenant owns
   the execution, that the execution belongs to the approval named in the payload and to this job. Any mismatch:
   EXECUTION_JOB_REJECTED in the job tenant's chain, the job is dead-lettered, nothing runs (RLS-WORKER);
2. an execution that is no longer QUEUED was delivered twice: it is never run again. RUNNING with an expired lease
   means the previous worker died after it may have dispatched: the execution becomes UNKNOWN (APR-09);
3. re-checks the approval (assert_dispatchable: APPROVED, consumed, unexpired, stored action still hashes to the
   stored hash). A refusal makes the execution FAILED with APPROVAL_<code>;
4. HIGH and CRITICAL wait while high_risk_executions_paused() is True (D-16, D-25): EXECUTION_PAUSED is audited, the
   execution stays QUEUED and the job is put back without counting the attempt;
5. checks the action can be mapped (else FAILED), reads the real-state marker, then claims the execution with a
   conditional UPDATE QUEUED -> RUNNING. Exactly one claim can win (APR-04); a trigger and attempts <= 1 back it up;
6. dispatches with a timeout. A timeout or an error is UNKNOWN and is never retried (APR-10). Otherwise it verifies
   the real state and records SUCCEEDED or FAILED. The job is then completed, whatever the outcome.

The reconciler moves RUNNING executions whose lease expired to UNKNOWN, and resolves UNKNOWN by asking the real
state (executor.reconcile): DONE -> SUCCEEDED, NOT_DONE or UNHEALTHY -> FAILED, cannot tell -> stays UNKNOWN for a
person (EXECUTION_RECONCILE_INCONCLUSIVE). Every transition is audited in the tenant's chain.
"""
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
RESOLVE_UNKNOWN = ("UPDATE executions SET status = %s, outcome_code = %s, finished_at = now() "
                   "WHERE id = %s AND status = 'UNKNOWN' RETURNING id")
READ_FOR_RECONCILE = ("SELECT e.status, e.observed_before, a.action FROM executions e "
                      "JOIN approval_requests a ON a.id = e.approval_id AND a.tenant_id = e.tenant_id WHERE e.id = %s")
LIST_EXPIRED = ("SELECT id, tenant_id FROM executions WHERE status = 'RUNNING' AND lease_expires_at < now() "
                "ORDER BY lease_expires_at LIMIT %s")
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
        if not WORKER_ID.match(worker_id or ""):
            raise ValueError("worker_id must be 1 to 64 of A-Z a-z 0-9 _ . : -")
        if lease_seconds <= 2 * executor.timeout_seconds:
            raise ValueError("lease_seconds must exceed dispatch plus verify timeouts")  # else a live run looks dead
        self._queue, self._approvals, self._executor = queue, approvals, executor
        self.worker_id = worker_id
        self._lease = float(lease_seconds)
        self._pause_retry = float(pause_retry_seconds)

    # ---- entry points ------------------------------------------------------------------------------------------
    def run_once(self) -> RunResult | None:
        job = self._queue.claim(self.worker_id, self._lease, kinds=[JOB_KIND])
        return self.process(job) if job else None

    def process(self, job: Job) -> RunResult:
        if job.kind != JOB_KIND:
            return self._reject(job, None, "WRONG_KIND")
        eid, aid = _payload_ids(self._queue.load_payload(job))
        if eid is None:
            return self._reject(job, None, "PAYLOAD_INVALID")
        # 1. RLS-WORKER: the tenant comes from the job record; the execution must exist under it and match.
        with self._tenant_tx(job.tenant_id) as c:
            row = c.execute(SELECT_EXECUTION, (eid,)).fetchone()
        e = Execution(*row) if row else None
        if e is None:
            return self._reject(job, eid, "TENANT_MISMATCH")
        if e.approval_id != aid:
            return self._reject(job, eid, "APPROVAL_MISMATCH")
        if e.job_id != job.id:
            return self._reject(job, eid, "JOB_MISMATCH")
        # 2. delivered again: never run twice
        if e.status != "QUEUED":
            return self._redelivered(job, e)
        # 3. the approval, again, right before dispatch
        try:
            approval = self._approvals.assert_dispatchable(job.tenant_id, e.approval_id)
        except ApprovalError as exc:
            return self._fail_queued(job, e, "APPROVAL_" + str(exc))
        action = approval.action
        # 4. anchor pause (fail closed)
        if approval.risk in HIGH_RISKS and self._paused():
            with self._tenant_tx(job.tenant_id) as c:
                self._audit(c, job.tenant_id, "EXECUTION_PAUSED", e.id, code="ANCHOR_PAUSED", risk=approval.risk)
            self._queue.defer(job, self.worker_id, self._pause_retry, "ANCHOR_PAUSED")
            return RunResult(job.id, e.id, "PAUSED", "ANCHOR_PAUSED")
        # 5. map, observe, claim
        try:
            self._executor.check(action)
        except ActionUnsupported as exc:
            return self._fail_queued(job, e, exc.code)
        try:
            before = self._executor.observe(action)
        except Exception:  # nothing was dispatched: safe to retry later (bounded by the job's max_attempts)
            with self._tenant_tx(job.tenant_id) as c:
                self._audit(c, job.tenant_id, "EXECUTION_RETRY", e.id, code="OBSERVE_FAILED")
            self._queue.fail(job, self.worker_id, "OBSERVE_FAILED", retry_in_seconds=30)
            return RunResult(job.id, e.id, "RETRY", "OBSERVE_FAILED")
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
        # 6. dispatch once, verify, record
        status, code = self._dispatch_and_verify(action)
        return self._record(job, e, status, code)

    # ---- steps ---------------------------------------------------------------------------------------------------
    def _paused(self) -> bool:
        with connect("nexus_app", self._password) as c:
            c.autocommit = True
            return high_risk_executions_paused(c)

    def _dispatch_and_verify(self, action: dict) -> tuple[str, str]:
        try:
            result = self._executor.dispatch(action)
        except OutcomeUnknown as exc:
            return "UNKNOWN", exc.code  # APR-10: no automatic retry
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
            else:  # our lease ran out and the execution was marked UNKNOWN meanwhile: the reconciler decides
                self._audit(c, job.tenant_id, "EXECUTION_RESULT_LATE", e.id, code=code, status=status)
        self._queue.complete(job, self.worker_id)  # never re-queued, whatever the outcome
        return RunResult(job.id, e.id, status if done else "UNKNOWN", code)

    def _fail_queued(self, job: Job, e: Execution, code: str) -> RunResult:
        with self._tenant_tx(job.tenant_id) as c:
            done = c.execute(FAIL_QUEUED, (code, e.id)).fetchone()
            self._audit(c, job.tenant_id, "EXECUTION_FAILED" if done else "EXECUTION_DUPLICATE", e.id,
                        approval_id=e.approval_id, code=code)
        self._queue.complete(job, self.worker_id)
        return RunResult(job.id, e.id, "FAILED" if done else "DUPLICATE", code)

    def _redelivered(self, job: Job, e: Execution) -> RunResult:
        with self._tenant_tx(job.tenant_id) as c:
            expired = c.execute(EXPIRE_RUNNING, (e.id,)).fetchone() if e.status == "RUNNING" else None
            if expired:  # APR-09: the previous worker may have dispatched; never run it again
                self._audit(c, job.tenant_id, "EXECUTION_UNKNOWN", e.id, approval_id=e.approval_id,
                            code="LEASE_EXPIRED")
            else:
                self._audit(c, job.tenant_id, "EXECUTION_DUPLICATE", e.id, code="STATUS_" + e.status)
        self._queue.complete(job, self.worker_id)
        return RunResult(job.id, e.id, "UNKNOWN" if expired else "DUPLICATE",
                         "LEASE_EXPIRED" if expired else "STATUS_" + e.status)

    def _reject(self, job: Job, execution_id: uuid.UUID | None, code: str) -> RunResult:
        """RLS-WORKER: audited in the JOB's tenant chain (never the other tenant's), dead-lettered, nothing runs."""
        with self._tenant_tx(job.tenant_id) as c:
            self._audit(c, job.tenant_id, "EXECUTION_JOB_REJECTED", execution_id, code=code, job_id=job.id)
        self._queue.dead_letter(job, self.worker_id, code)
        log.error("execution job %s rejected: %s", job.id, code)
        return RunResult(job.id, execution_id, "REJECTED", code)


class Reconciler(TenantStore):
    """Run periodically (and after a worker crash). Lists work with the claim role, changes it as nexus_app."""

    def __init__(self, executor, *, app_password: str | None = None, claim_password: str | None = None,
                 audit_keys: audit.AuditKeys | None = None, grace_seconds: float = 60, batch: int = 100):
        super().__init__(app_password, audit_keys)
        self._executor = executor
        self._claim_password = claim_password or os.environ["NEXUS_JOB_CLAIM_PASSWORD"]
        self._grace = float(grace_seconds)
        self._batch = int(batch)

    def _list(self, sql: str, args: tuple) -> list[tuple[uuid.UUID, uuid.UUID]]:
        with connect("nexus_job_claim", self._claim_password) as c:
            c.autocommit = True
            return [(r[0], r[1]) for r in c.execute(sql, args).fetchall()]

    def sweep(self) -> list[uuid.UUID]:
        """RUNNING executions whose lease expired become UNKNOWN (APR-09). Returns their ids."""
        moved = []
        for eid, tid in self._list(LIST_EXPIRED, (self._batch,)):
            with self._tenant_tx(tid) as c:
                if c.execute(EXPIRE_RUNNING, (eid,)).fetchone():
                    self._audit(c, tid, "EXECUTION_UNKNOWN", eid, code="LEASE_EXPIRED")
                    moved.append(eid)
        return moved

    def reconcile(self) -> list[tuple[uuid.UUID, str]]:
        """Resolve UNKNOWN executions older than the grace period. Returns (id, new status or UNKNOWN)."""
        results = []
        for eid, tid in self._list(LIST_UNKNOWN, (self._grace, self._batch)):
            with self._tenant_tx(tid) as c:
                row = c.execute(READ_FOR_RECONCILE, (eid,)).fetchone()
            if row is None or row[0] != "UNKNOWN":
                continue
            try:
                verdict = self._executor.reconcile(row[2], row[1])  # outside any transaction
            except Exception:
                verdict = None
            status, code = {"DONE": ("SUCCEEDED", "RECONCILED_DONE"),
                            "NOT_DONE": ("FAILED", "RECONCILED_NOT_DONE"),
                            "UNHEALTHY": ("FAILED", "RECONCILED_UNHEALTHY")}.get(verdict, ("UNKNOWN", "INCONCLUSIVE"))
            with self._tenant_tx(tid) as c:
                if status == "UNKNOWN":  # a person decides (D-09)
                    self._audit(c, tid, "EXECUTION_RECONCILE_INCONCLUSIVE", eid, code=code)
                elif c.execute(RESOLVE_UNKNOWN, (status, code, eid)).fetchone():
                    self._audit(c, tid, "EXECUTION_RECONCILED", eid, code=code, status=status)
                else:
                    continue
            results.append((eid, status))
        return results

    def run(self) -> list[tuple[uuid.UUID, str]]:
        self.sweep()
        return self.reconcile()
