"""The tool gateway (TOOL-01, TOOL-03). The only way an agent calls a tool.

Order of checks for every call: registered tool; agent allowlist; user permission (and MFA where the permission needs
it); strict argument schema; then a READ tool runs and its output must pass the strict output schema and a size limit,
while an ACTION tool is NEVER run: it becomes an ActionProposal for the approval step.

Every call, allowed or not, writes one tool_calls row and one audit event in the tenant's chain, in one transaction:
TOOL_CALLED (outcome OK or PROPOSED), TOOL_DENIED (TOOL_UNKNOWN, TOOL_NOT_ALLOWED, FORBIDDEN, MFA_REQUIRED) or
TOOL_REJECTED (TOOL_ARGS_INVALID, TOOL_OUTPUT_INVALID, TOOL_FAILED, TARGET_UNKNOWN). Only ids and codes are recorded:
never argument values, tool output or validation messages, which may carry attacker text or secrets.
No transaction is open while a tool runs. Not yet here: rate limits, budgets, timeouts and circuit breaker (TOOL-02,
TOOL-04, Phase 4).
"""
import json
import os
import uuid
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol

from pydantic import BaseModel, ValidationError

from db.conn import connect, load_env
from nexus_api.audit import chain as audit
from nexus_api.identity import permissions
from nexus_api.identity.sessions import SessionInfo
from nexus_api.tools.registry import (AGENT_ALLOWLISTS, AGENT_NAME, MAX_OUTPUT_BYTES, Environment, Plan, Risk,
                                      StrictModel, Tool, ToolContext, ToolKind, ToolRegistry, agent_code)

# Outcomes stored in tool_calls.outcome
OK, PROPOSED, DENIED, REJECTED = "OK", "PROPOSED", "DENIED", "REJECTED"
AUDIT_ACTION = {OK: "TOOL_CALLED", PROPOSED: "TOOL_CALLED", DENIED: "TOOL_DENIED", REJECTED: "TOOL_REJECTED"}


class ToolError(Exception):
    """Carries a stable code only (for example TOOL_ARGS_INVALID). Never an argument value or a validation message."""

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
    """An ACTION tool call that has NOT been executed. Approvals bind it into a hash and execute it later."""
    tenant_id: uuid.UUID
    tool: str
    tool_version: int
    args: dict  # canonical: validated by the strict model, then dumped to JSON types
    environment: Environment
    risk: Risk
    target_id: uuid.UUID
    tool_call_id: uuid.UUID
    requested_by: uuid.UUID

    def canonical_args(self) -> bytes:
        return audit.canonical(self.args)


@dataclass(frozen=True)
class CallRecord:
    """What is written for one call. Fields are codes and ids only, by construction."""
    id: uuid.UUID
    tenant_id: uuid.UUID
    actor_id: uuid.UUID
    session_id: uuid.UUID
    correlation_id: uuid.UUID | None
    agent: str | None   # agent code, None if the agent is unknown
    tool: str | None    # tool code, None if the tool is unknown
    kind: str | None
    outcome: str        # OK, PROPOSED, DENIED, REJECTED
    code: str | None    # reason for DENIED / REJECTED
    target_id: uuid.UUID | None = None
    risk: str | None = None

    def audit_payload(self) -> dict:
        return {"agent": self.agent, "tool": self.tool, "kind": self.kind, "outcome": self.outcome,
                "reason": self.code, "risk": self.risk}


class Recorder(Protocol):
    def record(self, rec: CallRecord) -> None: ...


class PostgresRecorder:
    """Writes the tool_calls row and the audit event in ONE transaction, as nexus_app under the tenant's row security."""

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


def _connect_app():
    load_env()
    c = connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"])
    c.autocommit = True
    return c


def _validate(model: type[StrictModel], raw):
    """The model instance, or None. Kept outside any except block so no pydantic error (which quotes the input)
    is chained onto the ToolError the caller sees."""
    if isinstance(raw, BaseModel):
        raw = raw.model_dump()  # re-check: model_construct() skips validation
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
    except (TypeError, ValueError):
        return False


class ToolGateway:
    def __init__(self, registry: ToolRegistry, recorder: Recorder | None = None,
                 allowlists: Mapping[str, frozenset[str]] = AGENT_ALLOWLISTS):
        self._registry = registry
        self._recorder = recorder if recorder is not None else PostgresRecorder()
        self._allowlists = allowlists

    def call(self, info: SessionInfo, agent: str, tool_name: str, args,
             correlation_id: uuid.UUID | None = None) -> ToolResult | ActionProposal:
        """`info` must come from SessionService.validate or authorize in this request. Raises ToolError on refusal."""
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

        # 1. registered tool, 2. agent allowlist, 3. user permission (TOOL-03)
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

        # 4. strict arguments (TOOL-01)
        parsed = _validate(tool.args_model, args)
        if parsed is None:
            finish(REJECTED, "TOOL_ARGS_INVALID")
            raise ToolError("TOOL_ARGS_INVALID")
        ctx = ToolContext(info.tenant_id, info.user_id, correlation_id)

        # 5a. ACTION: never executed here
        if tool.kind is ToolKind.ACTION:
            plan = tool.plan(parsed, ctx)
            if not isinstance(plan, Plan):
                finish(REJECTED, "TARGET_UNKNOWN")
                raise ToolError("TARGET_UNKNOWN")
            rec = finish(PROPOSED, target_id=plan.target_id, risk=plan.risk.value)
            return ActionProposal(tenant_id=info.tenant_id, tool=tool.name, tool_version=tool.version,
                                  args=parsed.model_dump(mode="json"), environment=plan.environment, risk=plan.risk,
                                  target_id=plan.target_id, tool_call_id=rec.id, requested_by=info.user_id)

        # 5b. READ: run, then strict output and size (TOOL-01)
        raw, failed = None, False
        try:
            raw = tool.handler(parsed, ctx)
        except Exception:  # the tool's own failure: recorded as a code, the message is not kept
            failed = True
        if failed:
            finish(REJECTED, "TOOL_FAILED")
            raise ToolError("TOOL_FAILED")
        output = _validate(tool.output_model, raw) if _size_ok(raw) else None
        if output is None:
            finish(REJECTED, "TOOL_OUTPUT_INVALID")
            raise ToolError("TOOL_OUTPUT_INVALID")
        rec = finish(OK)
        return ToolResult(tool=tool.name, output=output, tool_call_id=rec.id)
