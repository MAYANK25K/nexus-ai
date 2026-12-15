"""Phase 2b: tool gateway TOOL-01 and TOOL-03 against a real PostgreSQL: tool_calls rows, audit events in the tenant's
chain, codes only, and row security between tenants.

Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import os
import uuid

import psycopg
import pytest

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from nexus_api.audit import chain
from nexus_api.identity.sessions import SessionService
from nexus_api.tools import simulated_mcp
from nexus_api.tools.gateway import ActionProposal, PostgresRecorder, ToolError, ToolGateway
from nexus_api.tools.registry import StrictModel, Tool, ToolKind, ToolRegistry, freeze_allowlists

PASSWORD = "correct horse battery staple"
CANARY = "CANARY-91be-secret-value"
GOOD = {"service": "payments-api", "environment": "PRODUCTION"}


@pytest.fixture(scope="module")
def env():
    load_env()
    try:
        run_setup()
        with connect_admin():
            pass
    except Exception as exc:
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        pytest.skip(f"database not available: {exc}")


@pytest.fixture(scope="module")
def keys(env):
    return chain.AuditKeys.from_env()


@pytest.fixture(scope="module")
def svc(keys):
    return SessionService(audit_keys=keys)


@pytest.fixture
def server():
    return simulated_mcp.SimulatedMcpServer()


@pytest.fixture
def gw(keys, server):
    return ToolGateway(simulated_mcp.default_registry(server), recorder=PostgresRecorder(keys))


def member(svc, tenant, role):
    uid = svc.create_user(f"tool-{uuid.uuid4().hex[:10]}@example.test", PASSWORD)
    svc.add_member(tenant, uid, role)
    return svc.validate(svc.create_session(uid, tenant))


@pytest.fixture
def tenant(svc):
    return svc.create_tenant(f"tools-{uuid.uuid4().hex[:8]}")


def app_conn():
    c = connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"])
    c.autocommit = True
    return c


def app_rows(tenant_id, sql, *args):
    with app_conn() as c, c.transaction():
        if tenant_id is not None:
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
        return c.execute(sql, args).fetchall()


def call_row(call_id):
    with connect_admin() as a:
        return a.execute("SELECT tenant_id, actor_id, agent, tool, kind, outcome, code, risk, target_id, audit_seq, "
                         "row_to_json(t)::text FROM app.tool_calls t WHERE id = %s", (call_id,)).fetchone()


def audit_event(chain_id, seq):
    with connect_admin() as a:
        return a.execute("SELECT action, actor_id, target_type, target_id, payload, row_to_json(e)::text "
                         "FROM app.audit_events e WHERE chain_id = %s AND seq = %s", (chain_id, seq)).fetchone()


def last_call(tenant_id):
    with connect_admin() as a:
        return a.execute("SELECT id FROM app.tool_calls WHERE tenant_id = %s ORDER BY audit_seq DESC LIMIT 1",
                         (tenant_id,)).fetchone()[0]


def verify_chain(keys, chain_id):
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as c:
        return chain.verify(c, keys, chain_id)


def tenant_text(tenant_id):
    """Everything stored for this tenant's tool calls and audit chain, as text."""
    with connect_admin() as a:
        calls = a.execute("SELECT coalesce(string_agg(row_to_json(t)::text, ''), '') FROM app.tool_calls t "
                          "WHERE tenant_id = %s", (tenant_id,)).fetchone()[0]
        events = a.execute("SELECT coalesce(string_agg(row_to_json(e)::text, ''), '') FROM app.audit_events e "
                           "WHERE chain_id = %s", (tenant_id,)).fetchone()[0]
    return calls + events


# ---- allowed calls are recorded and audited ------------------------------------------------------------------------
def test_read_call_writes_row_and_audit_event(svc, gw, keys, tenant):
    info = member(svc, tenant, "IT_OPERATOR")
    corr = uuid.uuid4()
    res = gw.call(info, "investigation", "service.status", GOOD, correlation_id=corr)
    assert res.output.state == "DEGRADED"
    row = call_row(res.tool_call_id)
    assert row[:9] == (tenant, info.user_id, "INVESTIGATION", "SERVICE_STATUS", "READ", "OK", None, None, None)
    action, actor, ttype, tid, payload, _ = audit_event(tenant, row[9])
    assert (action, actor, ttype, tid) == ("TOOL_CALLED", info.user_id, "tool_call", res.tool_call_id)
    assert payload == {"agent": "INVESTIGATION", "tool": "SERVICE_STATUS", "kind": "READ", "outcome": "OK",
                       "reason": None, "risk": None}
    assert verify_chain(keys, tenant) == []


def test_action_call_is_proposed_not_executed_and_audited(svc, gw, keys, tenant, server):
    info = member(svc, tenant, "IT_OPERATOR")
    prop = gw.call(info, "remediation", "service.restart", GOOD)
    assert isinstance(prop, ActionProposal) and prop.risk.value == "HIGH"
    assert server.restart_count("payments-api", "PRODUCTION") == 0
    row = call_row(prop.tool_call_id)
    assert row[2:9] == ("REMEDIATION", "SERVICE_RESTART", "ACTION", "PROPOSED", None, "HIGH", prop.target_id)
    action, *_, payload, _ = audit_event(tenant, row[9])
    assert action == "TOOL_CALLED" and payload["outcome"] == "PROPOSED" and payload["risk"] == "HIGH"
    assert verify_chain(keys, tenant) == []


# ---- TOOL-03 -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("role,agent,tool,code", [
    ("IT_OPERATOR", "investigation", "service.restart", "TOOL_NOT_ALLOWED"),  # not on the agent's allowlist
    ("IT_OPERATOR", "ghost_agent", "service.status", "TOOL_NOT_ALLOWED"),     # unknown agent
    ("EMPLOYEE", "investigation", "service.status", "FORBIDDEN"),             # user lacks the permission
    ("MANAGER", "remediation", "service.restart", "FORBIDDEN"),
    ("IT_OPERATOR", "remediation", "db.query", "TOOL_UNKNOWN"),               # no such tool exists
])
def test_denied_call_is_audited_in_the_tenant_chain(svc, gw, keys, tenant, server, role, agent, tool, code):
    info = member(svc, tenant, role)
    with pytest.raises(ToolError) as err:
        gw.call(info, agent, tool, GOOD)
    assert err.value.code == code
    row = call_row(last_call(tenant))
    assert (row[0], row[1], row[5], row[6]) == (tenant, info.user_id, "DENIED", code)
    action, actor, ttype, _, payload, _ = audit_event(tenant, row[9])
    assert (action, actor, ttype, payload["outcome"], payload["reason"]) == (
        "TOOL_DENIED", info.user_id, "tool_call", "DENIED", code)
    assert server.restart_count("payments-api", "PRODUCTION") == 0
    assert verify_chain(keys, tenant) == []


# ---- TOOL-01 -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("args", [
    {"service": "payments-api", "environment": "PRODUCTION", "note": CANARY},
    {"service": CANARY, "environment": "PRODUCTION"},
    {"service": "payments-api", "environment": CANARY},
])
def test_invalid_arguments_rejected_and_never_stored(svc, gw, keys, tenant, args):
    info = member(svc, tenant, "IT_OPERATOR")
    for agent, tool in (("investigation", "service.status"), ("remediation", "service.restart")):
        with pytest.raises(ToolError) as err:
            gw.call(info, agent, tool, args)
        assert err.value.code == "TOOL_ARGS_INVALID"
        row = call_row(last_call(tenant))
        assert row[5:7] == ("REJECTED", "TOOL_ARGS_INVALID")
        assert audit_event(tenant, row[9])[0] == "TOOL_REJECTED"
    assert CANARY not in tenant_text(tenant)
    assert verify_chain(keys, tenant) == []


class NoArgs(StrictModel):
    pass


class Out(StrictModel):
    state: str


def test_invalid_output_rejected_and_never_stored(svc, keys, tenant):
    t = Tool(name="test.leaky", version=1, description="d", kind=ToolKind.READ, permission="incident.investigate",
             args_model=NoArgs, output_model=Out, handler=lambda a, c: {"state": "OK", "token": CANARY})
    gw = ToolGateway(ToolRegistry([t]), recorder=PostgresRecorder(keys),
                     allowlists=freeze_allowlists({"tester": {"test.leaky"}}))
    info = member(svc, tenant, "IT_OPERATOR")
    with pytest.raises(ToolError) as err:
        gw.call(info, "tester", "test.leaky", {})
    assert err.value.code == "TOOL_OUTPUT_INVALID"
    row = call_row(last_call(tenant))
    assert row[3:7] == ("TEST_LEAKY", "READ", "REJECTED", "TOOL_OUTPUT_INVALID")
    assert audit_event(tenant, row[9])[0] == "TOOL_REJECTED"
    assert CANARY not in tenant_text(tenant)


# ---- row security --------------------------------------------------------------------------------------------------
def test_tool_calls_are_invisible_across_tenants(svc, gw, tenant):
    other = svc.create_tenant(f"tools-{uuid.uuid4().hex[:8]}")
    a, b = member(svc, tenant, "IT_OPERATOR"), member(svc, other, "IT_OPERATOR")
    id_a = gw.call(a, "investigation", "service.status", GOOD).tool_call_id
    id_b = gw.call(b, "investigation", "service.status", GOOD).tool_call_id
    sql = "SELECT id FROM tool_calls WHERE id = ANY(%s)"
    assert app_rows(tenant, sql, [id_a, id_b]) == [(id_a,)]
    assert app_rows(other, sql, [id_a, id_b]) == [(id_b,)]
    assert app_rows(None, sql, [id_a, id_b]) == []  # no tenant set: nothing
    assert app_rows(other, "SELECT count(*) FROM tool_calls WHERE tenant_id = %s", tenant) == [(0,)]


def test_runtime_role_cannot_write_into_another_tenant_or_change_rows(svc, gw, tenant):
    other = svc.create_tenant(f"tools-{uuid.uuid4().hex[:8]}")
    info = member(svc, tenant, "IT_OPERATOR")
    call_id = gw.call(info, "investigation", "service.status", GOOD).tool_call_id
    forged = uuid.uuid4()
    with pytest.raises(psycopg.errors.InsufficientPrivilege):  # WITH CHECK: row for tenant A while set to B
        with app_conn() as c, c.transaction():  # no RETURNING, so only the WITH CHECK clause decides
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(other),))
            c.execute("INSERT INTO tool_calls (id, tenant_id, actor_id, session_id, outcome, audit_seq) "
                      "VALUES (%s, %s, %s, %s, 'OK', 1)", (forged, tenant, info.user_id, info.session_id))
    assert call_row(forged) is None
    for sql in ("UPDATE tool_calls SET outcome = 'OK', code = NULL WHERE id = %s RETURNING id",
                "DELETE FROM tool_calls WHERE id = %s RETURNING id"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app_rows(tenant, sql, call_id)
    assert call_row(call_id) is not None


def test_table_has_forced_row_security(env):
    with connect_admin() as a:
        assert a.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'app.tool_calls'::regclass"
                         ).fetchone() == (True, True)
