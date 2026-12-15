"""Phase 2b: tool gateway TOOL-01 and TOOL-03 at the unit level (no database: an in-memory recorder).

The database tests (tests/test_tool_gateway_db.py) prove the same records land in tool_calls and the audit chain.
"""
import uuid
from datetime import datetime, timezone
from typing import Annotated

import pytest
from pydantic import Field, ValidationError

from nexus_api.audit import chain
from nexus_api.identity.sessions import SessionInfo
from nexus_api.tools import simulated_mcp
from nexus_api.tools.gateway import ActionProposal, ToolError, ToolGateway, ToolResult
from nexus_api.tools.registry import (AGENT_ALLOWLISTS, Environment, Risk, StrictModel, Tool, ToolKind, ToolRegistry,
                                      freeze_allowlists)

CANARY = "CANARY-7f3a-secret-value"
GOOD = {"service": "payments-api", "environment": "PRODUCTION"}


class ListRecorder:
    def __init__(self):
        self.records = []
        self.breaker = []

    def record(self, rec):
        self.records.append(rec)

    def record_breaker(self, tenant_id, tool, state, actor_id, correlation_id):
        self.breaker.append((tenant_id, tool, state))


def session(role="IT_OPERATOR", mfa=False):
    return SessionInfo(session_id=uuid.uuid4(), user_id=uuid.uuid4(), tenant_id=uuid.uuid4(), role=role,
                       mfa_verified_at=datetime.now(timezone.utc) if mfa else None)


@pytest.fixture
def server():
    return simulated_mcp.SimulatedMcpServer()


@pytest.fixture
def rec():
    return ListRecorder()


@pytest.fixture
def gw(server, rec):
    return ToolGateway(simulated_mcp.default_registry(server), recorder=rec)


def refused(gw, code, *args, **kw):
    with pytest.raises(ToolError) as err:
        gw.call(*args, **kw)
    assert err.value.code == code
    return err.value


def no_canary(*things):
    for thing in things:
        assert CANARY not in repr(thing) and CANARY not in str(thing)


# ---- happy paths ---------------------------------------------------------------------------------------------------
def test_read_tool_runs_and_is_recorded(gw, rec):
    info = session()
    res = gw.call(info, "investigation", "service.status", GOOD)
    assert isinstance(res, ToolResult)
    assert res.output.state == "DEGRADED" and res.output.healthy is False
    [r] = rec.records
    assert (r.outcome, r.code, r.tool, r.agent, r.kind) == ("OK", None, "SERVICE_STATUS", "INVESTIGATION", "READ")
    assert (r.tenant_id, r.actor_id, r.session_id, r.id) == (info.tenant_id, info.user_id, info.session_id,
                                                             res.tool_call_id)


def test_action_tool_is_never_executed_only_proposed(gw, rec, server):
    info = session()
    prop = gw.call(info, "remediation", "service.restart", GOOD)
    assert isinstance(prop, ActionProposal)
    assert server.restart_count("payments-api", "PRODUCTION") == 0
    assert server.status("payments-api", "PRODUCTION")["state"] == "DEGRADED"
    assert prop.tool == "service.restart" and prop.tool_version == 1
    assert prop.args == GOOD and prop.canonical_args() == b'{"environment":"PRODUCTION","service":"payments-api"}'
    assert prop.environment is Environment.PRODUCTION and prop.risk is Risk.HIGH
    assert prop.target_id == simulated_mcp.target_id("payments-api", "PRODUCTION")
    assert prop.tenant_id == info.tenant_id and prop.requested_by == info.user_id
    [r] = rec.records
    assert (r.outcome, r.kind, r.risk, r.target_id, r.id) == ("PROPOSED", "ACTION", "HIGH", prop.target_id,
                                                              prop.tool_call_id)


def test_nonprod_restart_is_low_risk(gw):
    prop = gw.call(session(), "remediation", "service.restart", {"service": "orders-db", "environment": "NONPROD"})
    assert prop.risk is Risk.LOW and prop.environment is Environment.NONPROD


def test_action_tools_cannot_carry_a_handler():
    with pytest.raises(ValueError):
        Tool(name="x.run", version=1, description="d", kind=ToolKind.ACTION, permission="action.request",
             args_model=simulated_mcp.ServiceArgs, output_model=simulated_mcp.RestartOutput,
             handler=lambda a, c: {}, plan=lambda a, c: None)
    with pytest.raises(ValueError):
        Tool(name="x.read", version=1, description="d", kind=ToolKind.READ, permission="nope.unknown",
             args_model=simulated_mcp.ServiceArgs, output_model=simulated_mcp.StatusOutput, handler=lambda a, c: {})


def test_unknown_restart_target_is_rejected(gw, rec):
    refused(gw, "TARGET_UNKNOWN", session(), "remediation", "service.restart",
            {"service": "no-such-svc", "environment": "PRODUCTION"})
    assert rec.records[-1].outcome == "REJECTED"


# ---- TOOL-03: allowlist and permission -----------------------------------------------------------------------------
@pytest.mark.parametrize("agent", ["investigation", "router", "nobody", "REMEDIATION", "", None, 5])
def test_tool_outside_agent_allowlist_is_denied_and_recorded(gw, rec, server, agent):
    refused(gw, "TOOL_NOT_ALLOWED", session(), agent, "service.restart", GOOD)
    [r] = rec.records
    assert (r.outcome, r.code, r.tool) == ("DENIED", "TOOL_NOT_ALLOWED", "SERVICE_RESTART")
    assert r.agent == ("INVESTIGATION" if agent == "investigation" else "ROUTER" if agent == "router" else None)
    assert server.restart_count("payments-api", "PRODUCTION") == 0


@pytest.mark.parametrize("role", ["EMPLOYEE", "MANAGER", "AUDITOR", "ORG_ADMIN", "SUPERUSER"])
def test_tool_outside_user_permission_is_denied_and_recorded(gw, rec, role):
    refused(gw, "FORBIDDEN", session(role), "investigation", "service.status", GOOD)
    refused(gw, "FORBIDDEN", session(role), "remediation", "service.restart", GOOD)
    assert [(r.outcome, r.code) for r in rec.records] == [("DENIED", "FORBIDDEN")] * 2


def test_mfa_permission_needs_an_mfa_session(rec):
    class A(StrictModel):
        n: int = Field(ge=0, le=10)

    t = Tool(name="audit.peek", version=1, description="d", kind=ToolKind.READ, permission="audit.read",
             args_model=A, output_model=A, handler=lambda a, c: {"n": a.n})
    gw = ToolGateway(ToolRegistry([t]), recorder=rec, allowlists=freeze_allowlists({"auditor_bot": {"audit.peek"}}))
    refused(gw, "MFA_REQUIRED", session("AUDITOR"), "auditor_bot", "audit.peek", {"n": 1})
    assert gw.call(session("AUDITOR", mfa=True), "auditor_bot", "audit.peek", {"n": 1}).output.n == 1
    assert [r.outcome for r in rec.records] == ["DENIED", "OK"]


def test_unknown_tool_is_denied_and_recorded_without_its_name(gw, rec):
    refused(gw, "TOOL_UNKNOWN", session(), "remediation", "shell.exec", {"cmd": CANARY})
    [r] = rec.records
    assert (r.outcome, r.code, r.tool, r.kind) == ("DENIED", "TOOL_UNKNOWN", None, None)
    no_canary(r)


def test_allowlist_check_comes_before_permission(gw, rec):
    refused(gw, "TOOL_NOT_ALLOWED", session("EMPLOYEE"), "investigation", "service.restart", GOOD)


def test_allowlists_are_frozen():
    with pytest.raises(TypeError):
        AGENT_ALLOWLISTS["investigation"] = frozenset({"service.restart"})
    assert isinstance(AGENT_ALLOWLISTS["remediation"], frozenset)
    assert "service.restart" not in AGENT_ALLOWLISTS["investigation"]


def test_forged_session_object_is_refused(gw, rec):
    refused(gw, "SESSION_INVALID", {"role": "IT_OPERATOR"}, "investigation", "service.status", GOOD)
    assert rec.records == []


# ---- TOOL-01: strict arguments and output --------------------------------------------------------------------------
BAD_ARGS = [
    {"service": "payments-api", "environment": "PRODUCTION", "extra": CANARY},  # extra field
    {"service": CANARY, "environment": "PRODUCTION"},                            # pattern
    {"service": "a" * 41, "environment": "PRODUCTION"},                          # too long
    {"service": "payments-api", "environment": "prod"},                          # not in the enum
    {"service": "payments-api"},                                                  # missing field
    {"service": 7, "environment": "PRODUCTION"},                                  # wrong type, no coercion
    {"service": "payments-api; rm -rf /", "environment": "PRODUCTION"},
    [CANARY],
    CANARY,
    None,
]


@pytest.mark.parametrize("args", BAD_ARGS)
@pytest.mark.parametrize("agent,tool", [("investigation", "service.status"), ("remediation", "service.restart")])
def test_invalid_arguments_are_rejected_without_their_values(gw, rec, server, agent, tool, args):
    err = refused(gw, "TOOL_ARGS_INVALID", session(), agent, tool, args)
    assert err.args == ("TOOL_ARGS_INVALID",)
    assert err.__cause__ is None and err.__context__ is None  # no pydantic error (which quotes the input) attached
    [r] = rec.records
    assert (r.outcome, r.code) == ("REJECTED", "TOOL_ARGS_INVALID")
    no_canary(err, r)
    assert server.restart_count("payments-api", "PRODUCTION") == 0


class Num(StrictModel):
    n: int = Field(ge=0, le=100)


class Out(StrictModel):
    state: str = Field(max_length=10, pattern=r"^[A-Z]+$")
    count: int = Field(ge=0, le=100)


def bad_tool_gateway(rec, output):
    def handler(args, ctx):
        if isinstance(output, Exception):
            raise output
        return output

    t = Tool(name="test.bad", version=1, description="d", kind=ToolKind.READ, permission="incident.investigate",
             args_model=Num, output_model=Out, handler=handler)
    return ToolGateway(ToolRegistry([t]), recorder=rec, allowlists=freeze_allowlists({"tester": {"test.bad"}}))


BAD_OUTPUT = [
    {"state": "OK", "count": 1, "extra": CANARY},
    {"state": CANARY, "count": 1},
    {"state": "OK", "count": 101},
    {"state": "OK", "count": "1"},
    {"state": "OK", "count": True},
    {"state": "OK"},
    Out.model_construct(state=CANARY, count=1),   # skips validation; the gateway must re-check
    Num(n=1),                                     # the wrong model
    {"state": "OK", "count": 1, "pad": "x" * 10000},
    [CANARY],
    CANARY,
    None,
]


@pytest.mark.parametrize("output", BAD_OUTPUT)
def test_invalid_tool_output_is_rejected_without_its_values(rec, output):
    gw = bad_tool_gateway(rec, output)
    err = refused(gw, "TOOL_OUTPUT_INVALID", session(), "tester", "test.bad", {"n": 1})
    assert err.__cause__ is None and err.__context__ is None
    [r] = rec.records
    assert (r.outcome, r.code, r.tool) == ("REJECTED", "TOOL_OUTPUT_INVALID", "TEST_BAD")
    no_canary(err, r)


def test_valid_tool_output_passes(rec):
    res = bad_tool_gateway(rec, {"state": "OK", "count": 3}).call(session(), "tester", "test.bad", {"n": 1})
    assert res.output == Out(state="OK", count=3)
    res = bad_tool_gateway(rec, Out(state="OK", count=4)).call(session(), "tester", "test.bad", {"n": 1})
    assert res.output == Out(state="OK", count=4)  # a valid model instance is accepted after the re-check


def test_models_are_strict_on_their_own():
    """The gateway also validates with strict=True; the models must be strict even when used elsewhere."""
    for bad in ({"n": "1"}, {"n": 1.0}, {"n": True}, {"n": 1, "x": 1}):
        with pytest.raises(ValidationError):
            Num.model_validate(bad)
    with pytest.raises(ValidationError):
        simulated_mcp.ServiceArgs.model_validate({"service": b"payments-api", "environment": "PRODUCTION"})


class Many(StrictModel):
    items: list[Annotated[str, Field(max_length=100)]] = Field(max_length=200)


def test_output_over_the_size_limit_is_rejected_even_if_the_schema_allows_it(rec):
    big = {"items": ["x" * 90] * 150}  # valid for the model, about 14 KB
    Many.model_validate(big)
    t = Tool(name="test.big", version=1, description="d", kind=ToolKind.READ, permission="incident.investigate",
             args_model=Num, output_model=Many, handler=lambda a, c: big if a.n else {"items": ["x"] * 3})
    gw = ToolGateway(ToolRegistry([t]), recorder=rec, allowlists=freeze_allowlists({"tester": {"test.big"}}))
    refused(gw, "TOOL_OUTPUT_INVALID", session(), "tester", "test.big", {"n": 1})
    assert gw.call(session(), "tester", "test.big", {"n": 0}).output.items == ["x"] * 3


def test_tool_failure_is_recorded_as_a_code_only(rec):
    gw = bad_tool_gateway(rec, RuntimeError(CANARY))
    err = refused(gw, "TOOL_FAILED", session(), "tester", "test.bad", {"n": 1})
    assert err.__cause__ is None and err.__context__ is None
    no_canary(err, rec.records)


@pytest.mark.parametrize("case", ["ok", "denied", "args", "output"])
def test_audit_payload_holds_codes_only(rec, case):
    gw = bad_tool_gateway(rec, {"state": "OK", "count": 1} if case != "output" else {"state": CANARY, "count": 1})
    args = {"n": 1} if case != "args" else {"n": CANARY}
    agent = "tester" if case != "denied" else "router"
    try:
        gw.call(session(), agent, "test.bad", args)
    except ToolError:
        pass
    [r] = rec.records
    payload = r.audit_payload()
    assert chain.clean_payload(payload) == payload  # the audit chain accepts it: codes, ints, bools, null only
    assert set(payload) == {"agent", "tool", "kind", "outcome", "reason", "risk"}
    no_canary(payload)


def test_simulated_server_is_labelled_and_deterministic():
    assert simulated_mcp.SIMULATED is True and "SIMULATION" in simulated_mcp.__doc__
    a, b = simulated_mcp.SimulatedMcpServer(), simulated_mcp.SimulatedMcpServer()
    assert a.status("payments-api", "PRODUCTION") == b.status("payments-api", "PRODUCTION")
    assert simulated_mcp.target_id("payments-api", "PRODUCTION") == uuid.uuid5(
        uuid.UUID("6f1c1d1e-5a8b-4c39-9a52-6b3d0e0f2a10"), "payments-api/PRODUCTION")
    assert simulated_mcp.target_id("payments-api", "PRODUCTION") != simulated_mcp.target_id("payments-api", "NONPROD")
    assert a.restart("payments-api", "PRODUCTION")["accepted"] is True
    assert a.status("payments-api", "PRODUCTION")["state"] == "RUNNING"
    assert b.status("payments-api", "PRODUCTION")["state"] == "DEGRADED"  # instances share nothing
