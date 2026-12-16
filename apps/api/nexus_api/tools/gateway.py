"""The one door between the assistant and the tools. No agent calls a tool in any other way.

The gateway decides with its own lists and the user's role, never with what a model says. A tool that only reads is run
here. A tool that changes something is never run here: the call comes back as an ActionProposal, and a person has to
approve it. Every call leaves one tool_calls row and one audit event, also when it was refused.
"""
import json
import os
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol

from pydantic import BaseModel, ValidationError

from db.conn import connect, load_env
from nexus_api.audit import chain as audit
from nexus_api.identity import permissions
from nexus_api.identity.sessions import SessionInfo
from nexus_api.tools import limits as lim
from nexus_api.tools.budget import BudgetExceeded, RunBudget
from nexus_api.tools.registry import (AGENT_ALLOWLISTS, AGENT_NAME, MAX_OUTPUT_BYTES, Environment, Plan, Risk,
                                      StrictModel, Tool, ToolContext, ToolKind, ToolRegistry, agent_code)

# What ends up in tool_calls.outcome
OK, PROPOSED, DENIED, REJECTED = "OK", "PROPOSED", "DENIED", "REJECTED"
AUDIT_ACTION = {OK: "TOOL_CALLED", PROPOSED: "TOOL_CALLED", DENIED: "TOOL_DENIED", REJECTED: "TOOL_REJECTED"}


class ToolError(Exception):
    """Carries only a code like TOOL_ARGS_INVALID, never the bad value: that could be an attacker's text or a secret."""

    @property
    def code(self) -> str:
        return self.args[0]


@dataclass(frozen=True)
class ToolResult:
    tool: str
    output: StrictModel
    tool_call_id: uuid.UUID


@dataclass(frozen=True)
class ActionProposal:
    """A restart that somebody asked for. Nothing has run yet; a person has to approve it first."""
    tenant_id: uuid.UUID
    tool: str
    tool_version: int
    args: dict  # already checked, as plain JSON values
    environment: Environment
    risk: Risk
    target_id: uuid.UUID
    tool_call_id: uuid.UUID
    requested_by: uuid.UUID

    def canonical_args(self) -> bytes:
        return audit.canonical(self.args)


@dataclass(frozen=True)
class CallRecord:
    """What we keep about one call. Ids and codes, never the arguments or the answer of the tool."""
    id: uuid.UUID
    tenant_id: uuid.UUID
    actor_id: uuid.UUID
    session_id: uuid.UUID
    correlation_id: uuid.UUID | None
    agent: str | None   # None if nobody knows this agent; its name could be any text
    tool: str | None    # None if there is no such tool, same reason
    kind: str | None
    outcome: str
    code: str | None    # why, for DENIED and REJECTED
    target_id: uuid.UUID | None = None
    risk: str | None = None

    def audit_payload(self) -> dict:
        return {"agent": self.agent, "tool": self.tool, "kind": self.kind, "outcome": self.outcome,
                "reason": self.code, "risk": self.risk}


class Recorder(Protocol):
    def record(self, rec: CallRecord) -> None: ...

    def record_breaker(self, tenant_id: uuid.UUID, tool: str, state: str, actor_id: uuid.UUID,
                       correlation_id: uuid.UUID | None) -> None: ...


BREAKER_ACTION = {lim.OPEN: "BREAKER_OPENED", lim.HALF_OPEN: "BREAKER_HALF_OPEN", lim.CLOSED: "BREAKER_CLOSED"}


class PostgresRecorder:
    """Writes the row and its audit event in one transaction, so there is never a call without a trace."""

    def __init__(self, audit_keys: audit.AuditKeys | None = None, connect_fn: Callable | None = None):
        self._keys = audit_keys
        self._connect = connect_fn or _connect_app

    def record(self, rec: CallRecord) -> None:
        keys = self._keys or audit.AuditKeys.from_env()
        with self._connect() as c, c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(rec.tenant_id),))
            seq = audit.append(c, keys, rec.tenant_id, AUDIT_ACTION[rec.outcome], actor_id=rec.actor_id,
                               target_type="tool_call", target_id=rec.id, correlation_id=rec.correlation_id,
                               payload=rec.audit_payload())
            c.execute("INSERT INTO tool_calls (id, tenant_id, actor_id, session_id, correlation_id, agent, tool, kind, "
                      "outcome, code, risk, target_id, audit_seq) "
                      "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                      (rec.id, rec.tenant_id, rec.actor_id, rec.session_id, rec.correlation_id, rec.agent, rec.tool,
                       rec.kind, rec.outcome, rec.code, rec.risk, rec.target_id, seq))


    def record_breaker(self, tenant_id, tool, state, actor_id, correlation_id) -> None:
        keys = self._keys or audit.AuditKeys.from_env()
        with self._connect() as c, c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
            audit.append(c, keys, tenant_id, BREAKER_ACTION[state], actor_id=actor_id, target_type="tool",
                         correlation_id=correlation_id, payload={"tool": tool, "state": state})


def _connect_app():
    load_env()
    c = connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"])
    c.autocommit = True
    return c


def _validate(model: type[StrictModel], raw):
    """The checked value, or None. Returning None instead of raising keeps pydantic's message, which quotes the input,
    away from the error the caller sees."""
    if isinstance(raw, BaseModel):
        raw = raw.model_dump()  # check it again, model_construct() can build one without any check
    if not isinstance(raw, dict):
        return None
    try:
        return model.model_validate(raw, strict=True)
    except ValidationError:
        return None


def _size_ok(raw) -> bool:
    try:
        data = raw.model_dump(mode="json") if isinstance(raw, BaseModel) else raw
        return len(json.dumps(data, default=str).encode("utf-8")) <= MAX_OUTPUT_BYTES
    except (TypeError, ValueError, RecursionError):  # RecursionError: nested thousands of levels deep
        return False


class ToolGateway:
    def __init__(self, registry: ToolRegistry, recorder: Recorder | None = None,
                 allowlists: Mapping[str, frozenset[str]] = AGENT_ALLOWLISTS, clock: Callable[[], float] = time.monotonic):
        self._rate = lim.RateLimiter(clock)
        self._breaker = lim.CircuitBreaker(clock)
        self._registry = registry
        self._recorder = recorder if recorder is not None else PostgresRecorder()
        self._allowlists = allowlists

    def call(self, info: SessionInfo, agent: str, tool_name: str, args,
             correlation_id: uuid.UUID | None = None, budget: RunBudget | None = None) -> ToolResult | ActionProposal:
        """Raises ToolError when the call is refused. `info` has to come from the session check of this same request,
        because the gateway trusts the role in it."""
        if budget is not None and not isinstance(budget, RunBudget):
            raise ToolError("BUDGET_INVALID")
        if not isinstance(info, SessionInfo):
            raise ToolError("SESSION_INVALID")
        if correlation_id is not None and not isinstance(correlation_id, uuid.UUID):
            raise ToolError("CORRELATION_INVALID")
        known_agent = isinstance(agent, str) and AGENT_NAME.match(agent) and agent in self._allowlists
        tool = self._registry.get(tool_name)
        base = dict(tenant_id=info.tenant_id, actor_id=info.user_id, session_id=info.session_id,
                    correlation_id=correlation_id, agent=agent_code(agent) if known_agent else None,
                    tool=tool.code if tool else None, kind=tool.kind.value if tool else None)

        def finish(outcome, code=None, **extra):
            rec = CallRecord(id=uuid.uuid4(), outcome=outcome, code=code, **base, **extra)
            self._recorder.record(rec)
            return rec

        # The budget counts every call, also the refused ones. Otherwise a model could keep knocking for free.
        if budget is not None:
            try:
                budget.charge_tool_call()
            except BudgetExceeded as exc:
                code = exc.code
            else:
                code = None
            if code:
                finish(DENIED, code)
                raise ToolError(code)

        # Both must be allowed: the agent by its list, and the person it works for by their role.
        if tool is None:
            finish(DENIED, "TOOL_UNKNOWN")
            raise ToolError("TOOL_UNKNOWN")
        if not known_agent or tool.name not in self._allowlists[agent]:
            finish(DENIED, "TOOL_NOT_ALLOWED")
            raise ToolError("TOOL_NOT_ALLOWED")
        if tool.permission not in permissions.ROLE_PERMISSIONS.get(info.role, ()):
            finish(DENIED, "FORBIDDEN")
            raise ToolError("FORBIDDEN")
        if permissions.requires_mfa(tool.permission) and info.mfa_verified_at is None:
            finish(DENIED, "MFA_REQUIRED")
            raise ToolError("MFA_REQUIRED")

        # Unknown fields and wrong types are refused, not repaired.
        parsed = _validate(tool.args_model, args)
        if parsed is None:
            finish(REJECTED, "TOOL_ARGS_INVALID")
            raise ToolError("TOOL_ARGS_INVALID")
        ctx = ToolContext(info.tenant_id, info.user_id, correlation_id)

        # Counted per tenant and tool, so one customer cannot slow down another.
        key, limits = (info.tenant_id, tool.name), tool.limits
        if not self._rate.allow(key, limits.rate_limit, limits.rate_window_seconds):
            finish(DENIED, "TOOL_RATE_LIMITED")
            raise ToolError("TOOL_RATE_LIMITED")
        if tool.kind is ToolKind.READ:
            allowed, changes = self._breaker.before_call(key, limits.breaker_cooldown_seconds)
            self._audit_breaker(info, tool, changes, correlation_id)
            if not allowed:
                finish(DENIED, "TOOL_CIRCUIT_OPEN")
                raise ToolError("TOOL_CIRCUIT_OPEN")

        # A tool that changes something is never run here, it only becomes a proposal.
        if tool.kind is ToolKind.ACTION:
            plan = tool.plan(parsed, ctx)
            if not isinstance(plan, Plan):
                finish(REJECTED, "TARGET_UNKNOWN")
                raise ToolError("TARGET_UNKNOWN")
            rec = finish(PROPOSED, target_id=plan.target_id, risk=plan.risk.value)
            return ActionProposal(tenant_id=info.tenant_id, tool=tool.name, tool_version=tool.version,
                                  args=parsed.model_dump(mode="json"), environment=plan.environment, risk=plan.risk,
                                  target_id=plan.target_id, tool_call_id=rec.id, requested_by=info.user_id)

        # A tool that only reads is run. No database transaction is open meanwhile, so a slow tool blocks nobody.
        status, raw = lim.run_with_deadline(lambda: tool.handler(parsed, ctx), limits.timeout_seconds)
        output = _validate(tool.output_model, raw) if status == lim.OK and _size_ok(raw) else None
        code = {lim.TIMEOUT: "TOOL_TIMEOUT", lim.ERROR: "TOOL_FAILED"}.get(status) or (
            None if output is not None else "TOOL_OUTPUT_INVALID")
        if code:  # the tool's own message is dropped, it could hold anything
            finish(REJECTED, code)
            self._audit_breaker(info, tool, self._breaker.failure(key, limits.breaker_threshold), correlation_id)
            raise ToolError(code)
        rec = finish(OK)
        self._audit_breaker(info, tool, self._breaker.success(key), correlation_id)
        return ToolResult(tool=tool.name, output=output, tool_call_id=rec.id)

    def _audit_breaker(self, info: SessionInfo, tool: Tool, changes: list[str], correlation_id) -> None:
        for state in changes:
            self._recorder.record_breaker(info.tenant_id, tool.code, state, info.user_id, correlation_id)

    def breaker_state(self, tenant_id: uuid.UUID, tool_name: str) -> str:
        return self._breaker.state((tenant_id, tool_name))
