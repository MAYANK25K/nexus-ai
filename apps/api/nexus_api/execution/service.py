"""Puts an approved action in line to be run. The important part is submit().

Using up the approval, writing the execution and queueing its job is one transaction. A crash in the middle can
therefore never leave an approval that is spent but will not run, or a job that nobody approved. This pattern is called
a transactional outbox, see decision D-27 in docs/SECURITY_DECISIONS.md."""
import json
import os
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime

from db.conn import connect
from nexus_api.approvals.service import Approval, ApprovalService
from nexus_api.audit import chain as audit

JOB_KIND = "execution.run"
JOB_MAX_ATTEMPTS = 3  # for trouble before the action starts. Once it has started it is never run again
STATUSES = ("QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "UNKNOWN")
FINAL = frozenset({"SUCCEEDED", "FAILED"})
# The allowed moves, for the tests and for readers. What really enforces them is the trigger in 014_executions.sql.
# There is no way back from UNKNOWN to QUEUED: an action that may have happened must not happen twice.
TRANSITIONS = {"QUEUED": frozenset({"RUNNING", "FAILED"}),
               "RUNNING": frozenset({"SUCCEEDED", "FAILED", "UNKNOWN"}),
               "UNKNOWN": frozenset({"SUCCEEDED", "FAILED"}),
               "SUCCEEDED": frozenset(), "FAILED": frozenset()}

SELECT_EXECUTION = ("SELECT id, tenant_id, approval_id, job_id, status, attempts, worker_id, lease_expires_at, "
                    "observed_before, outcome_code, created_at, started_at, finished_at, updated_at "
                    "FROM executions WHERE id = %s")
SELECT_BY_APPROVAL = ("SELECT id, tenant_id, approval_id, job_id, status, attempts, worker_id, lease_expires_at, "
                      "observed_before, outcome_code, created_at, started_at, finished_at, updated_at "
                      "FROM executions WHERE approval_id = %s")
INSERT_JOB = ("INSERT INTO jobs (id, tenant_id, kind, payload, idempotency_key, max_attempts) "
              "VALUES (%s, %s, %s, %s::jsonb, %s, %s)")
INSERT_EXECUTION = ("INSERT INTO executions (id, tenant_id, approval_id, job_id) VALUES (%s, %s, %s, %s) "
                    "RETURNING id, tenant_id, approval_id, job_id, status, attempts, worker_id, lease_expires_at, "
                    "observed_before, outcome_code, created_at, started_at, finished_at, updated_at")


def can_move(old: str, new: str) -> bool:
    return new in TRANSITIONS.get(old, frozenset())


@dataclass(frozen=True)
class Execution:
    id: uuid.UUID
    tenant_id: uuid.UUID
    approval_id: uuid.UUID
    job_id: uuid.UUID
    status: str
    attempts: int
    worker_id: str | None
    lease_expires_at: datetime | None
    observed_before: int | None
    outcome_code: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime


class TenantStore:
    """What the service, the worker and the reconciler share: a transaction limited to one tenant, and the audit log."""

    def __init__(self, app_password: str | None = None, audit_keys: audit.AuditKeys | None = None):
        self._password = app_password or os.environ["NEXUS_APP_PASSWORD"]
        self._audit_keys = audit_keys

    @contextmanager
    def _tenant_tx(self, tenant_id: uuid.UUID):
        with connect("nexus_app", self._password) as c:
            c.autocommit = True
            with c.transaction():
                c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
                yield c

    def _audit(self, c, tenant_id: uuid.UUID, action: str, execution_id, **payload) -> None:
        if self._audit_keys is None:
            self._audit_keys = audit.AuditKeys.from_env()
        audit.append(c, self._audit_keys, tenant_id, action, target_type="execution", target_id=execution_id,
                     payload=payload)

    def get(self, tenant_id: uuid.UUID, execution_id: uuid.UUID) -> Execution | None:
        with self._tenant_tx(tenant_id) as c:
            row = c.execute(SELECT_EXECUTION, (execution_id,)).fetchone()
        return Execution(*row) if row else None

    def get_by_approval(self, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> Execution | None:
        with self._tenant_tx(tenant_id) as c:
            row = c.execute(SELECT_BY_APPROVAL, (approval_id,)).fetchone()
        return Execution(*row) if row else None


class ExecutionService(TenantStore):
    def __init__(self, approvals: ApprovalService, app_password: str | None = None,
                 audit_keys: audit.AuditKeys | None = None):
        super().__init__(app_password, audit_keys)
        self._approvals = approvals

    def submit(self, tenant_id: uuid.UUID, approval_id, action: dict, then=None) -> Execution:
        """Use up the approval and queue its one execution. If the approval is refused, an ApprovalError is raised and
        nothing is queued.

        `then` joins the same transaction. The workflow uses it to mark the incident as running."""
        created = {}

        def enqueue(c, approval: Approval) -> None:
            execution_id, job_id = uuid.uuid4(), uuid.uuid4()
            # Ids only. The worker loads the action itself from the approval and never trusts a copy in the queue.
            payload = {"execution_id": str(execution_id), "approval_id": str(approval.id)}
            c.execute(INSERT_JOB, (job_id, approval.tenant_id, JOB_KIND, json.dumps(payload),
                                   "execution:" + str(approval.id), JOB_MAX_ATTEMPTS))
            row = c.execute(INSERT_EXECUTION, (execution_id, approval.tenant_id, approval.id, job_id)).fetchone()
            self._audit(c, approval.tenant_id, "EXECUTION_QUEUED", execution_id, approval_id=approval.id,
                        job_id=job_id, risk=approval.risk, environment=approval.environment)
            created["execution"] = Execution(*row)
            if then is not None:
                then(c, created["execution"])

        self._approvals.consume(tenant_id, approval_id, action, then=enqueue)
        return created["execution"]
