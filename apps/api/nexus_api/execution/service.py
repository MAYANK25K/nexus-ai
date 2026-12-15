"""Executions of approved actions: the transactional outbox (Phase 2b; APR-04, 09, 10, RLS-WORKER; decision D-27).

submit() consumes the approval and, in the SAME transaction, writes the execution row (QUEUED) and its job (the
outbox row in app.jobs, kind execution.run, payload = ids only) plus an EXECUTION_QUEUED audit event. Either all of
it commits or none of it: there is never a consumed approval without its job, nor a job without its approval.

Everything is read and written as nexus_app under forced row-level security, with the tenant set inside the
transaction. Audit payloads hold ids, codes and integers only.
"""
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
JOB_MAX_ATTEMPTS = 3  # only pre-dispatch trouble is retried; a dispatched execution is never run again
STATUSES = ("QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "UNKNOWN")
FINAL = frozenset({"SUCCEEDED", "FAILED"})
# Mirrors the executions_guard trigger in 014_executions.sql.
TRANSITIONS = {"QUEUED": frozenset({"RUNNING", "FAILED"}),
               "RUNNING": frozenset({"SUCCEEDED", "FAILED", "UNKNOWN"}),
               "UNKNOWN": frozenset({"SUCCEEDED", "FAILED"}),
               "SUCCEEDED": frozenset(), "FAILED": frozenset()}

# Fixed statements only (no SQL is built from strings at run time).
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
    """Shared plumbing: nexus_app, one real transaction, tenant set for that transaction only; audit in it."""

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
        """Consume the approval for this exact action and queue its one execution, atomically.

        Raises ApprovalError (NOT_FOUND, NOT_APPROVED, ALREADY_CONSUMED, EXPIRED, HASH_MISMATCH): then nothing is
        written except the audited refusal. `then(conn, execution)` runs in the same transaction after the execution
        is queued (the workflow run moves to EXECUTING there): if it raises, everything is rolled back."""
        created = {}

        def enqueue(c, approval: Approval) -> None:
            execution_id, job_id = uuid.uuid4(), uuid.uuid4()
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
