"""Phase 4 MVP: TOOL-02 and TOOL-04 against a real PostgreSQL: the audit trail of limits and breaker changes, and the
workflow run that STOPS on a budget (migration 019, decision D-32).

Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import uuid

import psycopg
import pytest

from nexus_api.tools.budget import RunBudget
from nexus_api.tools.gateway import PostgresRecorder, ToolError, ToolGateway
from nexus_api.tools.registry import StrictModel, Tool, ToolKind, ToolLimits, ToolRegistry, freeze_allowlists
from test_approvals_db import chain_ok
from test_mfa_db import admin_sql
from test_slice_db import BENIGN, Slice, chain_actions, investigate, report, s  # noqa: F401  (s is a fixture)
from test_tool_gateway_db import env, keys, member, svc, tenant  # noqa: F401  (fixtures)
from test_execution_db import anchor_healthy, queue  # noqa: F401  (fixtures used by s)


class NoArgs(StrictModel):
    pass


class Out(StrictModel):
    state: str


class Clock:
    def __init__(self):
        self.t = 5000.0

    def __call__(self):
        return self.t


def gateway(keys, handler, clock, **limits):
    tool = Tool(name="demo.read", version=1, description="d", kind=ToolKind.READ, permission="incident.investigate",
                args_model=NoArgs, output_model=Out, handler=handler, limits=ToolLimits(**limits))
    return ToolGateway(ToolRegistry([tool]), recorder=PostgresRecorder(keys),
                       allowlists=freeze_allowlists({"tester": {"demo.read"}}), clock=clock)


def calls(tenant_id):
    return [tuple(r) for r in admin_sql("SELECT outcome, code FROM app.tool_calls WHERE tenant_id = %s ORDER BY created_at",
                                        tenant_id).fetchall()]


def events(tenant_id, like):
    return [tuple(r) for r in admin_sql(
        "SELECT action, payload FROM app.audit_events WHERE chain_id = %s AND action LIKE %s ORDER BY seq",
        tenant_id, like).fetchall()]


# ---- TOOL-02 audit ---------------------------------------------------------------------------------------------
def test_timeout_rate_limit_and_breaker_changes_are_all_audited_and_the_chain_verifies(svc, keys, tenant):
    state, clock = {"fail": True}, Clock()

    def handler(args, ctx):
        if state["fail"]:
            raise RuntimeError("CANARY-never-stored")
        return {"state": "OK"}

    gw = gateway(keys, handler, clock, breaker_threshold=2, breaker_cooldown_seconds=30, rate_limit=4,
                 rate_window_seconds=60)
    info = member(svc, tenant, "IT_OPERATOR")

    def code_of():
        with pytest.raises(ToolError) as err:
            gw.call(info, "tester", "demo.read", {})
        return err.value.code

    assert [code_of(), code_of(), code_of()] == ["TOOL_FAILED", "TOOL_FAILED", "TOOL_CIRCUIT_OPEN"]
    clock.t += 30
    state["fail"] = False
    assert gw.call(info, "tester", "demo.read", {}).output.state == "OK"  # the half-open probe closes it
    assert code_of() == "TOOL_RATE_LIMITED"  # the 5th call in the window
    assert calls(tenant) == [("REJECTED", "TOOL_FAILED"), ("REJECTED", "TOOL_FAILED"), ("DENIED", "TOOL_CIRCUIT_OPEN"),
                             ("OK", None), ("DENIED", "TOOL_RATE_LIMITED")]
    changes = events(tenant, "BREAKER_%")
    assert [(a, p["state"], p["tool"]) for a, p in changes] == [
        ("BREAKER_OPENED", "OPEN", "DEMO_READ"), ("BREAKER_HALF_OPEN", "HALF_OPEN", "DEMO_READ"),
        ("BREAKER_CLOSED", "CLOSED", "DEMO_READ")]
    assert "CANARY" not in repr(events(tenant, "%"))
    assert chain_ok(tenant)


def test_a_timeout_is_audited_as_tool_rejected(svc, keys, tenant):
    import threading
    release = threading.Event()
    gw = gateway(keys, lambda a, c: release.wait(5) or {"state": "OK"}, Clock(), timeout_seconds=0.05)
    info = member(svc, tenant, "IT_OPERATOR")
    try:
        with pytest.raises(ToolError) as err:
            gw.call(info, "tester", "demo.read", {})
    finally:
        release.set()
    assert err.value.code == "TOOL_TIMEOUT"
    assert calls(tenant) == [("REJECTED", "TOOL_TIMEOUT")]
    assert events(tenant, "TOOL_REJECTED")[0][1]["reason"] == "TOOL_TIMEOUT"
    assert chain_ok(tenant)


def test_budget_refusal_is_audited_as_tool_denied(svc, keys, tenant):
    gw = gateway(keys, lambda a, c: {"state": "OK"}, Clock())
    info, budget = member(svc, tenant, "IT_OPERATOR"), RunBudget(max_tool_calls=1)
    gw.call(info, "tester", "demo.read", {}, budget=budget)
    with pytest.raises(ToolError) as err:
        gw.call(info, "tester", "demo.read", {}, budget=budget)
    assert err.value.code == "BUDGET_TOOL_CALLS"
    assert calls(tenant) == [("OK", None), ("DENIED", "BUDGET_TOOL_CALLS")]
    assert events(tenant, "TOOL_DENIED")[0][1]["reason"] == "BUDGET_TOOL_CALLS"


# ---- TOOL-04 workflow ------------------------------------------------------------------------------------------
def run_row(tenant_id, iid):
    return admin_sql("SELECT state, stop_code, approval_id, execution_id, recommendation FROM app.workflow_runs "
                     "WHERE incident_id = %s", iid).fetchone()


def set_budget(s, **kw):
    s.app.state.workflow._budget_factory = lambda: RunBudget(**kw)


def approvals(tenant_id):
    return admin_sql("SELECT count(*) FROM app.approval_requests WHERE tenant_id = %s", tenant_id).fetchone()[0]


@pytest.mark.parametrize("budget,code,from_state", [
    ({"max_iterations": 0}, "BUDGET_ITERATIONS", "REPORTED"),
    ({"max_iterations": 1}, "BUDGET_ITERATIONS", "ROUTED"),
    ({"max_tool_calls": 0}, "BUDGET_TOOL_CALLS", "ROUTED"),
    ({"max_tokens": 0}, "BUDGET_TOKENS", "REPORTED"),
    ({"max_tokens": 5}, "BUDGET_TOKENS", "REPORTED"),  # the router now sends a prompt (D-33); ROUTED: test_supervisor_db
])
def test_investigation_over_budget_stops_the_run_audited_with_no_proposal(s, budget, code, from_state):
    iid = report(s)
    set_budget(s, **budget)
    r = s.op.send("POST", f"/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    assert r.json() == {"code": code}
    state, stop_code, approval_id, execution_id, recommendation = run_row(s.tenant, iid)
    assert (state, stop_code, approval_id, execution_id, recommendation) == ("STOPPED", code, None, None, None)
    assert s.emp.send("GET", f"/incidents/{iid}").json()["state"] == "STOPPED"
    [(action, payload)] = events(s.tenant, "WORKFLOW_STOPPED")
    assert (payload["stop_code"], payload["from_state"]) == (code, from_state)
    assert set(payload) >= {"iterations", "tool_calls", "tokens"}
    assert admin_sql("SELECT status FROM app.incidents WHERE id = %s", iid).fetchone()[0] == "CLOSED"
    # nothing can be proposed or approved afterwards
    set_budget(s)
    assert s.op.send("POST", f"/incidents/{iid}/request-action").json() == {"code": "STATE_CONFLICT"}
    assert approvals(s.tenant) == 0
    assert admin_sql("SELECT count(*) FROM app.tool_calls WHERE tenant_id = %s AND outcome = 'PROPOSED'",
                     s.tenant).fetchone()[0] == 0
    assert chain_ok(s.tenant)


def test_the_gateway_call_that_passes_the_cap_is_recorded_as_denied(s):
    iid = report(s)
    set_budget(s, max_tool_calls=0)
    s.op.send("POST", f"/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    assert calls(s.tenant) == [("DENIED", "BUDGET_TOOL_CALLS")]


def test_request_action_over_budget_stops_before_any_approval(s):
    iid = report(s)
    investigate(s, iid)
    set_budget(s, max_iterations=0)
    r = s.op.send("POST", f"/incidents/{iid}/request-action")
    assert r.json() == {"code": "BUDGET_ITERATIONS"}
    state, stop_code, approval_id, *_ = run_row(s.tenant, iid)
    assert (state, stop_code, approval_id) == ("STOPPED", "BUDGET_ITERATIONS", None)
    assert approvals(s.tenant) == 0
    assert admin_sql("SELECT count(*) FROM app.tool_calls WHERE tenant_id = %s AND kind = 'ACTION'",
                     s.tenant).fetchone()[0] == 0
    [(action, payload)] = events(s.tenant, "WORKFLOW_STOPPED")
    assert payload["from_state"] == "INVESTIGATED" and payload["op"] == "REQUEST_ACTION"


def test_request_action_tool_call_cap_stops_the_run_and_the_proposal_is_never_made(s):
    iid = report(s)
    investigate(s, iid)
    set_budget(s, max_tool_calls=0)
    assert s.op.send("POST", f"/incidents/{iid}/request-action").json() == {"code": "BUDGET_TOOL_CALLS"}
    assert run_row(s.tenant, iid)[:2] == ("STOPPED", "BUDGET_TOOL_CALLS")
    assert approvals(s.tenant) == 0


def test_default_budget_lets_the_normal_slice_through(s):
    iid = report(s)
    assert investigate(s, iid)["state"] == "INVESTIGATED"
    assert s.op.send("POST", f"/incidents/{iid}/request-action").json()["state"] == "AWAITING_APPROVAL"
    assert events(s.tenant, "WORKFLOW_STOPPED") == []


def test_the_database_itself_refuses_a_bad_stop(s):
    iid = report(s)
    investigate(s, iid)
    for sql in ("UPDATE app.workflow_runs SET state = 'STOPPED' WHERE incident_id = %s",  # no stop_code
                "UPDATE app.workflow_runs SET state = 'STOPPED', stop_code = 'WHATEVER' WHERE incident_id = %s",
                "UPDATE app.workflow_runs SET stop_code = 'BUDGET_TOKENS' WHERE incident_id = %s"):  # not STOPPED
        with pytest.raises(psycopg.Error):
            admin_sql(sql, iid)
    admin_sql("UPDATE app.workflow_runs SET state = 'STOPPED', stop_code = 'BUDGET_TOKENS' WHERE incident_id = %s", iid)
    for new in ("INVESTIGATED", "EXECUTING", "REPORTED"):  # STOPPED is final
        with pytest.raises(psycopg.Error):
            admin_sql("UPDATE app.workflow_runs SET state = %s, stop_code = NULL WHERE incident_id = %s", new, iid)


def test_a_run_waiting_for_approval_cannot_be_stopped(s):
    iid = report(s)
    investigate(s, iid)
    assert s.op.send("POST", f"/incidents/{iid}/request-action").status_code == 200
    with pytest.raises(psycopg.Error):
        admin_sql("UPDATE app.workflow_runs SET state = 'STOPPED', stop_code = 'BUDGET_TOKENS' WHERE incident_id = %s",
                  iid)
