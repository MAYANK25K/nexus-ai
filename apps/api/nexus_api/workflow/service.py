"""The benchmark workflow for the Phase 2b vertical slice (SLICE-01 to 03; decision D-29).

Employee reports an incident -> the router agent routes it -> the investigation agent calls service.status through the
tool gateway and searches the approved runbook -> a recommendation that cites the runbook chunk -> the IT Operator
requests the restart (the remediation agent turns it into an ActionProposal at the gateway, and approvals binds it in a
hash) -> a Manager decides -> the approval is consumed and the execution queued (outbox) -> the execution worker runs
the SIMULATED restart once and verifies it -> the run becomes VERIFIED, FAILED or UNKNOWN.

Rules:
- Routing, investigation and the remediation draft are the supervisor graph (supervisor.py, decision D-33) with the
  LLM chosen by NEXUS_LLM (the deterministic fake by default). The incident text reaches a model only as delimited,
  untrusted data; the target, the tool calls, the allowed routes and the evidence check stay in code, so the text
  cannot choose a tool, a target or a risk, and a RESTART needs evidence retrieved in the same run (AI-13).
- Every move of a run is a conditional UPDATE on its current state, audited in the same transaction as
  WORKFLOW_<NEW STATE>; the trigger in 016_workflow_runs.sql refuses any other move, even for the owner.
- Moving to AWAITING_APPROVAL happens inside the approval request's transaction, and moving to EXECUTING inside the
  consume-and-queue transaction (approvals `then`, execution `then`): there is never an approval without its run, nor
  an execution the run does not know about.
- After a decision or the worker, the run follows the approval and the execution (`sync`): REJECTED, EXPIRED,
  VERIFIED (execution SUCCEEDED, which the worker records only after a healthy check), FAILED or UNKNOWN. UNKNOWN is
  never retried automatically.
- Budgets (TOOL-04, decisions D-32, D-33): ONE RunBudget per run. Every agent step, gateway call and model attempt
  is charged, and what the run has spent is stored with it (spent_*, migration 020, never decreasing), so
  request_action and a retried investigate carry on the same budget. Passing any cap stops the run: REPORTED, ROUTED
  or INVESTIGATED -> STOPPED with a stop_code (BUDGET_ITERATIONS, BUDGET_TOOL_CALLS, BUDGET_TOKENS), audited as
  WORKFLOW_STOPPED, and no approval is ever requested for a stopped run.
- A model failure (MODEL_OUTPUT_INVALID after the bounded retry, MODEL_UNAVAILABLE) or a refused route
  (ROUTE_NOT_ALLOWED) refuses the request, audited, with nothing proposed; the run keeps its state and its spent budget,
  so retries are bounded by the budget.
- Refusals (wrong state, missing incident, tool refusal) are audited as WORKFLOW_REFUSED with a code and raised as
  WorkflowError. Approval refusals are audited by the approvals service itself.

Everything is read and written as nexus_app under forced row-level security, with the tenant set in the transaction.
Audit payloads hold ids, codes and integers only.
"""
import os
import re
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from db.conn import connect
from nexus_api.approvals import service as approvals_module
from nexus_api.approvals.service import Approval, ApprovalError, ApprovalService
from nexus_api.audit import chain as audit
from nexus_api.execution.service import ExecutionService
from nexus_api.identity import permissions
from nexus_api.identity.service import IdentityError
from nexus_api.identity.sessions import SessionInfo, SessionService
from nexus_api.knowledge.access import KnowledgeError
from nexus_api.knowledge.retrieval import Retriever, default_embedder
from nexus_api.observability.langsmith.runtime import Tracer, tracer_from_env
from nexus_api.tools.budget import BUDGET_CODES, BudgetExceeded, RunBudget, estimate_tokens
from nexus_api.tools.gateway import ActionProposal, ToolError, ToolGateway, ToolResult
from nexus_api.workflow import fake_model
from nexus_api.workflow.llm import LLM, llm_from_env
from nexus_api.workflow.supervisor import INVESTIGATION, ROUTER, RunContext, Supervisor, SupervisorError

INVESTIGATION_AGENT = "investigation"  # may call service.status only (AGENT_ALLOWLISTS)
REMEDIATION_AGENT = "remediation"      # may propose service.restart
STATUS_TOOL, RESTART_TOOL = "service.status", "service.restart"
FINAL = frozenset({"VERIFIED", "FAILED", "REJECTED", "EXPIRED", "STOPPED"})
TITLE_MAX, DESCRIPTION_MAX = 120, 4000
TITLE_BAD = re.compile(r"[\x00-\x1f\x7f]")
DESCRIPTION_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")  # tab, newline and carriage return are allowed


class WorkflowError(IdentityError):
    """A stable code only: NOT_FOUND, STATE_CONFLICT, NO_RECOMMENDATION, INPUT_INVALID, or a tool or approval code."""


@dataclass(frozen=True)
class RunView:
    incident_id: uuid.UUID
    run_id: uuid.UUID
    state: str
    incident_status: str
    reporter_id: uuid.UUID
    route: str | None
    service: str | None
    environment: str | None
    observed_state: str | None
    recommendation: str | None
    citations: tuple[uuid.UUID, ...]
    approval_id: uuid.UUID | None
    approval_status: str | None
    risk: str | None
    action_hash: str | None
    action: dict | None
    expires_at: datetime | None
    execution_id: uuid.UUID | None
    execution_status: str | None
    stop_code: str | None = None  # set only when the run STOPPED on a budget (BUDGET_*)


# Fixed statements only (no SQL is built from strings at run time).
SELECT_VIEW = (
    "SELECT i.id, r.id, r.state, i.status, i.reporter_id, r.route, r.service, r.environment, r.observed_state, "
    "r.recommendation, r.citations, r.approval_id, a.status, a.risk, a.action_hash, a.action, a.expires_at, "
    "r.execution_id, e.status, r.stop_code "
    "FROM workflow_runs r JOIN incidents i ON i.tenant_id = r.tenant_id AND i.id = r.incident_id "
    "LEFT JOIN approval_requests a ON a.tenant_id = r.tenant_id AND a.id = r.approval_id "
    "LEFT JOIN executions e ON e.tenant_id = r.tenant_id AND e.id = r.execution_id "
    "WHERE r.incident_id = %s")
SELECT_LOCKED = ("SELECT r.id, r.state, r.approval_id, r.execution_id, i.reporter_id, r.service, r.environment, "
                 "r.recommendation, r.spent_iterations, r.spent_tool_calls, r.spent_tokens FROM workflow_runs r "
                 "JOIN incidents i ON i.tenant_id = r.tenant_id AND i.id = r.incident_id "
                 "WHERE r.incident_id = %s FOR UPDATE OF r")
SELECT_START = ("SELECT r.id, r.state, r.spent_iterations, r.spent_tool_calls, r.spent_tokens, i.title, i.description "
                "FROM workflow_runs r JOIN incidents i ON i.tenant_id = r.tenant_id AND i.id = r.incident_id "
                "WHERE r.incident_id = %s")
SPEND = ("UPDATE workflow_runs SET spent_iterations = GREATEST(spent_iterations, %s), "
         "spent_tool_calls = GREATEST(spent_tool_calls, %s), spent_tokens = GREATEST(spent_tokens, %s) WHERE id = %s")
INSERT_INCIDENT = "INSERT INTO incidents (id, tenant_id, reporter_id, title, description) VALUES (%s, %s, %s, %s, %s)"
INSERT_RUN = "INSERT INTO workflow_runs (id, tenant_id, incident_id) VALUES (%s, %s, %s)"
STOP = ("UPDATE workflow_runs SET state = 'STOPPED', stop_code = %s "
        "WHERE id = %s AND state IN ('REPORTED', 'ROUTED', 'INVESTIGATED') RETURNING id")
MOVE = "UPDATE workflow_runs SET state = %s WHERE id = %s AND state = %s RETURNING id"
ROUTE = "UPDATE workflow_runs SET state = 'ROUTED', route = %s WHERE id = %s AND state = 'REPORTED' RETURNING id"
INVESTIGATED = ("UPDATE workflow_runs SET state = 'INVESTIGATED', service = %s, environment = %s, observed_state = %s, "
                "recommendation = %s, citations = %s WHERE id = %s AND state = 'ROUTED' RETURNING id")
ATTACH_APPROVAL = ("UPDATE workflow_runs SET state = 'AWAITING_APPROVAL', approval_id = %s "
                   "WHERE id = %s AND state = 'INVESTIGATED' AND recommendation = 'RESTART' RETURNING id")
ATTACH_EXECUTION = ("UPDATE workflow_runs SET state = 'EXECUTING', execution_id = %s "
                    "WHERE id = %s AND state = 'AWAITING_APPROVAL' AND approval_id = %s RETURNING id")
CLOSE_INCIDENT = "UPDATE incidents SET status = 'CLOSED' WHERE id = %s AND status = 'OPEN'"
APPROVAL_STATE = ("SELECT status, consumed_at IS NOT NULL, expires_at <= now() FROM approval_requests "
                  "WHERE id = %s FOR UPDATE SKIP LOCKED")
EXECUTION_STATE = "SELECT status FROM executions WHERE id = %s"


def _as_uuid(value) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


def action_from(proposal: ActionProposal) -> dict:
    """The approval's action, built only from the gateway's proposal (never from incident text)."""
    return {"tool": proposal.tool, "tool_version": str(proposal.tool_version), "args": dict(proposal.args),
            "environment": proposal.environment.value, "target_id": str(proposal.target_id),
            "risk": proposal.risk.value}


class WorkflowService:
    def __init__(self, sessions: SessionService, gateway: ToolGateway, approvals: ApprovalService,
                 executions: ExecutionService, *, app_password: str | None = None,
                 audit_keys: audit.AuditKeys | None = None, embedder=None,
                 budget_factory: Callable[[], RunBudget] = RunBudget, llm: LLM | None = None,
                 tracer: Tracer | None = None):
        self._sessions, self._gateway = sessions, gateway
        self._approvals, self._executions = approvals, executions
        self._password = app_password or os.environ["NEXUS_APP_PASSWORD"]
        self._audit_keys = audit_keys
        self._embedder = embedder
        self._budget_factory = budget_factory
        self._llm = llm if llm is not None else llm_from_env()
        self._tracer = tracer if tracer is not None else tracer_from_env()  # off unless opted in (D-37)

    # ---- plumbing --------------------------------------------------------------------------------------------
    @contextmanager
    def _tenant_tx(self, tenant_id: uuid.UUID):
        with connect("nexus_app", self._password) as c:
            c.autocommit = True
            with c.transaction():
                c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
                yield c

    def _audit(self, c, tenant_id: uuid.UUID, action: str, target_type: str, target_id, actor_id=None,
               **payload) -> None:
        if self._audit_keys is None:
            self._audit_keys = audit.AuditKeys.from_env()
        audit.append(c, self._audit_keys, tenant_id, action, actor_id=actor_id, target_type=target_type,
                     target_id=target_id, payload=payload)

    def _authorize(self, raw: str, permission: str) -> SessionInfo:
        try:
            return self._sessions.authorize(raw, permission)
        except WorkflowError:
            raise
        except IdentityError as exc:
            raise WorkflowError(str(exc)) from None

    def _refuse(self, info: SessionInfo, incident_id: uuid.UUID | None, op: str, code: str,
                run_id: uuid.UUID | None = None, budget: RunBudget | None = None) -> WorkflowError:
        with self._tenant_tx(info.tenant_id) as c:
            if run_id is not None and budget is not None:
                self._spend(c, run_id, budget)
            self._audit(c, info.tenant_id, "WORKFLOW_REFUSED", "incident", incident_id, info.user_id, op=op, code=code)
        return WorkflowError(code)

    def _move(self, c, tenant_id: uuid.UUID, run_id: uuid.UUID, incident_id: uuid.UUID, old: str, new: str,
              actor_id=None, sql: str = MOVE, args: tuple | None = None, **payload) -> bool:
        """One conditional move, audited in the caller's transaction. False if the run was no longer in `old`."""
        done = c.execute(sql, args if args is not None else (new, run_id, old)).fetchone()
        if not done:
            return False
        self._audit(c, tenant_id, "WORKFLOW_" + new, "workflow_run", run_id, actor_id, from_state=old, **payload)
        if new in FINAL:
            c.execute(CLOSE_INCIDENT, (incident_id,))
        return True

    @staticmethod
    def _spend(c, run_id: uuid.UUID, budget: RunBudget) -> None:
        """Store what the run has spent (only ever grows; the database refuses a decrease)."""
        spent = budget.snapshot()
        c.execute(SPEND, (spent["iterations"], spent["tool_calls"], spent["tokens"], run_id))

    def _stop(self, c, info: SessionInfo, run_id: uuid.UUID, incident_id: uuid.UUID, old: str, code: str,
              budget: RunBudget, op: str) -> None:
        """End the run on a budget (TOOL-04), in the caller's transaction. Nothing is proposed for a stopped run."""
        self._spend(c, run_id, budget)
        if not self._move(c, info.tenant_id, run_id, incident_id, old, "STOPPED", info.user_id, STOP, (code, run_id),
                          stop_code=code, op=op, **budget.snapshot()):
            raise WorkflowError("STATE_CONFLICT")

    def _stopped(self, info: SessionInfo, run_id: uuid.UUID, incident_id: uuid.UUID, old: str, code: str,
                 budget: RunBudget, op: str) -> WorkflowError:
        """Own transaction version of _stop. Returns the error to raise (the budget code, or STATE_CONFLICT)."""
        try:
            with self._tenant_tx(info.tenant_id) as c:
                self._stop(c, info, run_id, incident_id, old, code, budget, op)
        except WorkflowError as exc:
            return exc
        return WorkflowError(code)

    def _locked(self, c, incident_id: uuid.UUID | None):
        return c.execute(SELECT_LOCKED, (incident_id,)).fetchone() if incident_id else None

    @staticmethod
    def _may_see(info: SessionInfo, reporter_id: uuid.UUID) -> bool:
        return reporter_id == info.user_id or "incident.read" in permissions.ROLE_PERMISSIONS.get(info.role, ())

    def view(self, tenant_id: uuid.UUID, incident_id: uuid.UUID) -> RunView | None:
        with self._tenant_tx(tenant_id) as c:
            row = c.execute(SELECT_VIEW, (incident_id,)).fetchone()
        if row is None:
            return None
        row = list(row)
        row[10] = tuple(row[10] or ())
        return RunView(*row)

    # ---- report (Employee) -----------------------------------------------------------------------------------
    def report(self, raw: str, title: str, description: str) -> RunView:
        info = self._authorize(raw, "incident.report")
        if not isinstance(title, str) or not isinstance(description, str):
            raise WorkflowError("INPUT_INVALID")
        title = title.strip()
        if not 1 <= len(title) <= TITLE_MAX or len(description) > DESCRIPTION_MAX \
                or TITLE_BAD.search(title) or DESCRIPTION_BAD.search(description):
            raise WorkflowError("INPUT_INVALID")
        incident_id, run_id = uuid.uuid4(), uuid.uuid4()
        with self._tenant_tx(info.tenant_id) as c:
            c.execute(INSERT_INCIDENT, (incident_id, info.tenant_id, info.user_id, title, description))
            c.execute(INSERT_RUN, (run_id, info.tenant_id, incident_id))
            self._audit(c, info.tenant_id, "INCIDENT_REPORTED", "incident", incident_id, info.user_id, run_id=run_id)
        return self.view(info.tenant_id, incident_id)

    # ---- status (reporter, or anyone with incident.read) -----------------------------------------------------
    def status(self, raw: str, incident_id) -> RunView:
        info = self._authorize(raw, "incident.read_own")
        iid = _as_uuid(incident_id)
        found = self.view(info.tenant_id, iid) if iid else None
        if found is None or not self._may_see(info, found.reporter_id):
            raise WorkflowError("NOT_FOUND")  # another tenant's or another employee's incident: like a missing one
        self.sync(info.tenant_id, iid)
        return self.view(info.tenant_id, iid)

    # ---- investigate (IT Operator) ---------------------------------------------------------------------------
    def investigate(self, raw: str, incident_id, service, environment) -> RunView:
        info = self._authorize(raw, "incident.investigate")
        iid = _as_uuid(incident_id)
        with self._tenant_tx(info.tenant_id) as c:
            row = c.execute(SELECT_START, (iid,)).fetchone() if iid else None
        code = "NOT_FOUND" if row is None else "STATE_CONFLICT" if row[1] not in ("REPORTED", "ROUTED") else None
        if code:
            raise self._refuse(info, iid, "INVESTIGATE", code)
        run_id, first_state = row[0], row[1]
        budget = self._budget_factory().restore(row[2], row[3], row[4])  # one budget for the whole run

        def call_status():
            # The investigation agent's one READ tool, through the gateway (allowlist, permission, strict arguments
            # and output, limits, audit). The target is the IT Operator's, never a model's.
            result = self._gateway.call(info, INVESTIGATION_AGENT, STATUS_TOOL,
                                        {"service": service, "environment": environment}, correlation_id=run_id,
                                        budget=budget)
            if not isinstance(result, ToolResult):
                raise ToolError("TOOL_FAILED")
            return result

        def routed(route: str) -> None:
            with self._tenant_tx(info.tenant_id) as c:
                self._spend(c, run_id, budget)
                if not self._move(c, info.tenant_id, run_id, iid, "REPORTED", "ROUTED", info.user_id, ROUTE,
                                  (route, run_id), route=route):
                    raise WorkflowError("STATE_CONFLICT")

        ctx = RunContext(run_id=run_id, service=service if isinstance(service, str) else "",
                         environment=environment if isinstance(environment, str) else "",
                         incident_title=row[5], incident_text=row[6], budget=budget, call_status=call_status,
                         search=lambda query: self._search(info, query), on_routed=routed,
                         start=ROUTER if first_state == "REPORTED" else INVESTIGATION)
        state = lambda: "ROUTED" if first_state == "ROUTED" or ctx.route else "REPORTED"  # noqa: E731
        try:
            with self._tracer.run(info.tenant_id, "supervisor"):
                outcome = Supervisor(self._llm).run(ctx)
        except BudgetExceeded as exc:
            raise self._stopped(info, run_id, iid, state(), exc.code, budget, "INVESTIGATE") from None
        except ToolError as exc:
            if exc.code in BUDGET_CODES:
                raise self._stopped(info, run_id, iid, state(), exc.code, budget, "INVESTIGATE") from None
            raise self._refuse(info, iid, "INVESTIGATE", exc.code, run_id, budget) from None
        except (SupervisorError, WorkflowError) as exc:
            raise self._refuse(info, iid, "INVESTIGATE", str(exc), run_id, budget) from None
        status = ctx.status
        with self._tenant_tx(info.tenant_id) as c:
            self._spend(c, run_id, budget)
            moved = self._move(c, info.tenant_id, run_id, iid, "ROUTED", "INVESTIGATED", info.user_id, INVESTIGATED,
                               (status.service, status.environment, status.state, outcome.recommendation,
                                list(outcome.citations), run_id),
                               recommendation=outcome.recommendation, observed=status.state,
                               citations=len(outcome.citations), proposal_check=outcome.check,
                               llm=getattr(self._llm, "audit_code", "OTHER"), model_calls=ctx.model_calls,
                               **budget.snapshot())
        if not moved:
            raise self._refuse(info, iid, "INVESTIGATE", "STATE_CONFLICT")
        return self.view(info.tenant_id, iid)

    def _search(self, info: SessionInfo, query: str):
        """Approved runbook chunks this user may read. Any refusal means no evidence (so no proposal), never an error."""
        with connect("nexus_app", self._password) as c:
            c.autocommit = True
            try:
                return Retriever(c, self._embedder or default_embedder()).search(info.tenant_id, info.user_id, query)
            except KnowledgeError:
                return []

    # ---- request the action (IT Operator) --------------------------------------------------------------------
    def request_action(self, raw: str, incident_id) -> RunView:
        info = self._authorize(raw, "action.request")
        iid = _as_uuid(incident_id)
        with self._tenant_tx(info.tenant_id) as c:
            row = self._locked(c, iid)
        code = "NOT_FOUND" if row is None else "STATE_CONFLICT" if row[1] != "INVESTIGATED" \
            else "NO_RECOMMENDATION" if row[7] != fake_model.RESTART else None
        if code:
            raise self._refuse(info, iid, "REQUEST_ACTION", code)
        run_id, service, environment = row[0], row[5], row[6]
        # The remediation agent proposes the restart at the gateway: ACTION tools are never run there. Its step is
        # charged to the run's budget first (the same budget the investigation used, restored from the run): a run
        # over budget never gets as far as an approval request.
        budget = self._budget_factory().restore(row[8], row[9], row[10])
        try:
            budget.charge_iteration()
            budget.charge_tokens(estimate_tokens(RESTART_TOOL + service + environment))
        except BudgetExceeded as exc:
            raise self._stopped(info, run_id, iid, "INVESTIGATED", exc.code, budget, "REQUEST_ACTION") from None
        try:
            proposal = self._gateway.call(info, REMEDIATION_AGENT, RESTART_TOOL,
                                          {"service": service, "environment": environment}, correlation_id=run_id,
                                          budget=budget)
        except ToolError as exc:
            if exc.code in BUDGET_CODES:
                raise self._stopped(info, run_id, iid, "INVESTIGATED", exc.code, budget, "REQUEST_ACTION") from None
            raise self._refuse(info, iid, "REQUEST_ACTION", exc.code, run_id, budget) from None
        if not isinstance(proposal, ActionProposal):
            raise self._refuse(info, iid, "REQUEST_ACTION", "TOOL_FAILED", run_id, budget)

        def attach(c, approval: Approval) -> None:  # inside the approval request's transaction
            self._spend(c, run_id, budget)
            if not self._move(c, info.tenant_id, run_id, iid, "INVESTIGATED", "AWAITING_APPROVAL", info.user_id,
                              ATTACH_APPROVAL, (approval.id, run_id), approval_id=approval.id, risk=approval.risk):
                raise WorkflowError("STATE_CONFLICT")  # rolls the approval request back too

        try:
            self._approvals.request(raw, action_from(proposal), then=attach)
        except WorkflowError as exc:
            raise self._refuse(info, iid, "REQUEST_ACTION", str(exc)) from None
        return self.view(info.tenant_id, iid)

    # ---- decide (Manager for production, IT Operator for non-production; never the requester) ----------------
    def decide(self, raw: str, incident_id, approve: bool, presented_hash: str) -> RunView:
        info = self._authorize(raw, "incident.read")
        iid = _as_uuid(incident_id)
        with self._tenant_tx(info.tenant_id) as c:
            row = self._locked(c, iid)
        code = "NOT_FOUND" if row is None else "STATE_CONFLICT" if row[1] != "AWAITING_APPROVAL" else None
        if code:
            raise self._refuse(info, iid, "DECIDE", code)
        try:
            # APR-07 (permission by environment), APR-06 (never the requester), MFA-06 (fresh TOTP for HIGH),
            # APR-01 (the presented hash), APR-02 (expiry): all inside the approvals service, all audited there.
            approval = self._approvals.decide(raw, row[2], approve, presented_hash)
        except ApprovalError:
            self.sync(info.tenant_id, iid)  # an expired request ends the run as EXPIRED
            raise
        if approval.status == "APPROVED":
            self._start_execution(info.tenant_id, row[0], iid, approval)
        self.sync(info.tenant_id, iid)
        return self.view(info.tenant_id, iid)

    def _start_execution(self, tenant_id: uuid.UUID, run_id: uuid.UUID, incident_id: uuid.UUID,
                         approval: Approval) -> None:
        def attach(c, execution) -> None:  # inside the consume-and-queue transaction (outbox, D-27)
            if not self._move(c, tenant_id, run_id, incident_id, "AWAITING_APPROVAL", "EXECUTING", None,
                              ATTACH_EXECUTION, (execution.id, run_id, approval.id), execution_id=execution.id):
                raise WorkflowError("STATE_CONFLICT")  # rolls the consume and the job back too

        # The exact action the approver saw: the stored one, which consume re-hashes against the stored hash.
        self._executions.submit(tenant_id, approval.id, approval.action, then=attach)

    # ---- follow the approval and the execution ---------------------------------------------------------------
    def sync(self, tenant_id: uuid.UUID, incident_id: uuid.UUID) -> str | None:
        """Move the run to match its approval and execution. Returns the run's state after the move."""
        resume = None
        with self._tenant_tx(tenant_id) as c:
            row = self._locked(c, incident_id)
            if row is None:
                return None
            run_id, state, approval_id, execution_id = row[0], row[1], row[2], row[3]
            new = None
            if state == "AWAITING_APPROVAL":
                approval_row = c.execute(APPROVAL_STATE, (approval_id,)).fetchone()
                if approval_row is None:
                    # Somebody is deciding or queueing this approval right now, and that transaction needs the run we
                    # have locked. If we waited for it, both would wait forever. The next read sees the result.
                    return state
                status, consumed, expired = approval_row
                if status == "REJECTED":
                    new = "REJECTED"
                elif status == "EXPIRED" or (status in ("PENDING", "APPROVED") and expired and not consumed):
                    if status == "PENDING":  # the same move the approvals service makes on a late decision
                        c.execute(approvals_module.EXPIRE, (approval_id,))
                        self._audit(c, tenant_id, "APPROVAL_EXPIRED", "approval", approval_id)
                    new = "EXPIRED"
                elif status == "APPROVED" and not consumed:
                    resume = approval_id  # decided but not queued yet (for example a crash in between)
            elif state in ("EXECUTING", "UNKNOWN"):
                status = c.execute(EXECUTION_STATE, (execution_id,)).fetchone()[0]
                new = {"SUCCEEDED": "VERIFIED", "FAILED": "FAILED"}.get(status)
                if new is None and status == "UNKNOWN" and state == "EXECUTING":
                    new = "UNKNOWN"  # never retried automatically (APR-10); the reconciler or a person resolves it
                outcome = {"execution_status": status}
            if new and new != state:
                self._move(c, tenant_id, run_id, incident_id, state, new,
                           **(outcome if state in ("EXECUTING", "UNKNOWN") else {}))
                state = new
        if resume:
            approval = self._load_approval(tenant_id, resume)
            try:
                self._start_execution(tenant_id, run_id, incident_id, approval)
                state = "EXECUTING"
            except (ApprovalError, WorkflowError):
                pass  # refused and audited by the approvals service; the next sync sees the new state
        return state

    def _load_approval(self, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> Approval:
        with self._tenant_tx(tenant_id) as c:
            row = c.execute(approvals_module.SELECT_PLAIN, (approval_id,)).fetchone()
        return approvals_module._row(row)[0]
