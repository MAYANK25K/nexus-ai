"""Time limit, calls per minute, circuit breaker and budgets, without a database. The clock is a fake one, so nothing
sleeps; only the time limit really waits 50 ms.
"""
import sys
import threading
import uuid

import pytest

from nexus_api.tools import limits as lim
from nexus_api.tools import simulated_mcp
from nexus_api.tools.budget import (BUDGET_ITERATIONS, BUDGET_TOKENS, BUDGET_TOOL_CALLS, BudgetExceeded, RunBudget,
                                    estimate_tokens)
from nexus_api.tools.gateway import ToolError, ToolGateway, ToolResult
from nexus_api.tools.registry import StrictModel, Tool, ToolKind, ToolLimits, ToolRegistry, freeze_allowlists
from test_tool_gateway import GOOD, ListRecorder, session


class NoArgs(StrictModel):
    pass


class Out(StrictModel):
    state: str


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Probe:
    """A tool that does what the test needs: answer, fail or hang. Counts its calls."""

    def __init__(self):
        self.calls, self.mode, self.release = 0, "ok", threading.Event()

    def __call__(self, args, ctx):
        self.calls += 1
        if self.mode == "raise":
            raise RuntimeError("CANARY-should-never-be-stored")
        if self.mode == "block":
            self.release.wait(5)
        if self.mode == "bad":
            return {"state": 1}
        if self.mode == "deep":
            nested = []
            for _ in range(100_000):
                nested = [nested]
            return {"state": nested}
        return {"state": "OK"}


def make(limits=None, **kw):
    probe, clock, rec = Probe(), Clock(), ListRecorder()
    tool = Tool(name="demo.read", version=1, description="d", kind=ToolKind.READ, permission="incident.investigate",
                args_model=NoArgs, output_model=Out, handler=probe, limits=limits or ToolLimits(**kw))
    gw = ToolGateway(ToolRegistry([tool]), recorder=rec, allowlists=freeze_allowlists({"tester": {"demo.read"}}),
                     clock=clock)
    return gw, probe, clock, rec


def call(gw, info, budget=None):
    return gw.call(info, "tester", "demo.read", {}, budget=budget)


def refused(gw, info, code, budget=None):
    with pytest.raises(ToolError) as err:
        call(gw, info, budget)
    assert err.value.code == code


# Time limit
def test_slow_handler_gives_tool_timeout_and_is_recorded():
    gw, probe, _, rec = make(timeout_seconds=0.05)
    probe.mode = "block"
    try:
        refused(gw, session(), "TOOL_TIMEOUT")
    finally:
        probe.release.set()
    [r] = rec.records
    assert (r.outcome, r.code, r.tool) == ("REJECTED", "TOOL_TIMEOUT", "DEMO_READ")


def test_fast_handler_inside_the_deadline_is_fine():
    gw, probe, _, rec = make(timeout_seconds=5)
    assert isinstance(call(gw, session()), ToolResult)
    assert rec.records[0].outcome == "OK"


def test_handler_error_and_bad_output_are_codes_only():
    gw, probe, _, rec = make()
    probe.mode = "raise"
    refused(gw, session(), "TOOL_FAILED")
    probe.mode = "bad"
    refused(gw, session(), "TOOL_OUTPUT_INVALID")
    probe.mode = "deep"
    refused(gw, session(), "TOOL_OUTPUT_INVALID")
    assert len(rec.records) == 3 and "CANARY" not in repr(rec.records)


# Calls per minute
def test_rate_limit_per_tenant_and_tool_then_window_resets():
    gw, probe, clock, rec = make(rate_limit=3, rate_window_seconds=60)
    a, b = session(), session()
    for _ in range(3):
        call(gw, a)
    refused(gw, a, "TOOL_RATE_LIMITED")
    assert probe.calls == 3, "a limited call never reaches the handler"
    assert (rec.records[-1].outcome, rec.records[-1].code) == ("DENIED", "TOOL_RATE_LIMITED")
    assert isinstance(call(gw, b), ToolResult), "another tenant has its own limit"
    clock.t += 59
    refused(gw, a, "TOOL_RATE_LIMITED")
    clock.t += 1
    assert isinstance(call(gw, a), ToolResult), "a new window starts"


def test_rate_limit_also_covers_action_proposals():
    server = simulated_mcp.SimulatedMcpServer()
    restart = [t for t in simulated_mcp.tools(server) if t.name == "service.restart"][0]
    limited = Tool(name=restart.name, version=1, description="d", kind=ToolKind.ACTION, permission=restart.permission,
                   args_model=restart.args_model, output_model=restart.output_model, plan=restart.plan,
                   limits=ToolLimits(rate_limit=2))
    gw = ToolGateway(ToolRegistry([limited]), recorder=ListRecorder(), clock=Clock())
    info = session()
    for _ in range(2):
        gw.call(info, "remediation", "service.restart", GOOD)
    with pytest.raises(ToolError) as err:
        gw.call(info, "remediation", "service.restart", GOOD)
    assert err.value.code == "TOOL_RATE_LIMITED"


def test_default_limits_apply_to_the_registered_tools():
    gw = ToolGateway(simulated_mcp.default_registry(simulated_mcp.SimulatedMcpServer()), recorder=ListRecorder(),
                     clock=Clock())
    info, default = session(), ToolLimits()
    for _ in range(default.rate_limit):
        gw.call(info, "investigation", "service.status", GOOD)
    with pytest.raises(ToolError) as err:
        gw.call(info, "investigation", "service.status", GOOD)
    assert err.value.code == "TOOL_RATE_LIMITED"


# Circuit breaker
def test_breaker_opens_after_n_consecutive_failures_and_rejects_fast():
    gw, probe, clock, rec = make(breaker_threshold=3, breaker_cooldown_seconds=30)
    info = session()
    probe.mode = "raise"
    for _ in range(3):
        refused(gw, info, "TOOL_FAILED")
    assert gw.breaker_state(info.tenant_id, "demo.read") == lim.OPEN
    assert [s for _, _, s in rec.breaker] == [lim.OPEN]
    seen = probe.calls
    refused(gw, info, "TOOL_CIRCUIT_OPEN")
    clock.t += 29
    refused(gw, info, "TOOL_CIRCUIT_OPEN")
    assert probe.calls == seen, "an open breaker never calls the tool"
    assert (rec.records[-1].outcome, rec.records[-1].code) == ("DENIED", "TOOL_CIRCUIT_OPEN")


def test_a_success_resets_the_consecutive_count():
    gw, probe, _, rec = make(breaker_threshold=3)
    info = session()
    for mode in ("raise", "raise", "ok", "raise", "raise"):
        probe.mode = mode
        try:
            call(gw, info)
        except ToolError:
            pass
    assert gw.breaker_state(info.tenant_id, "demo.read") == lim.CLOSED and rec.breaker == []


def test_timeouts_and_bad_output_count_as_failures():
    gw, probe, _, rec = make(breaker_threshold=2, timeout_seconds=0.05)
    info = session()
    probe.mode = "block"
    try:
        refused(gw, info, "TOOL_TIMEOUT")
        probe.mode = "bad"
        refused(gw, info, "TOOL_OUTPUT_INVALID")
    finally:
        probe.release.set()
    assert gw.breaker_state(info.tenant_id, "demo.read") == lim.OPEN


def test_half_open_probe_closes_the_breaker_on_success_and_audits_every_change():
    gw, probe, clock, rec = make(breaker_threshold=2, breaker_cooldown_seconds=30)
    info = session()
    probe.mode = "raise"
    for _ in range(2):
        refused(gw, info, "TOOL_FAILED")
    clock.t += 30
    probe.mode = "ok"
    assert isinstance(call(gw, info), ToolResult)  # the trial call
    assert [s for _, _, s in rec.breaker] == [lim.OPEN, lim.HALF_OPEN, lim.CLOSED]
    assert gw.breaker_state(info.tenant_id, "demo.read") == lim.CLOSED
    assert isinstance(call(gw, info), ToolResult)


def test_failed_probe_opens_again_for_a_new_cooldown():
    gw, probe, clock, rec = make(breaker_threshold=2, breaker_cooldown_seconds=30)
    info = session()
    probe.mode = "raise"
    for _ in range(2):
        refused(gw, info, "TOOL_FAILED")
    clock.t += 30
    refused(gw, info, "TOOL_FAILED")  # the trial call fails
    assert [s for _, _, s in rec.breaker] == [lim.OPEN, lim.HALF_OPEN, lim.OPEN]
    clock.t += 29
    refused(gw, info, "TOOL_CIRCUIT_OPEN")
    clock.t += 1
    probe.mode = "ok"
    assert isinstance(call(gw, info), ToolResult)


def test_only_one_probe_runs_at_a_time():
    clock = Clock()
    br, key = lim.CircuitBreaker(clock), ("t", "tool")
    br.failure(key, 1)
    clock.t += 10
    assert br.before_call(key, 10) == (True, [lim.HALF_OPEN])
    assert br.before_call(key, 10) == (False, []), "the second caller is rejected while the probe runs"


def test_a_trial_call_that_never_reports_back_does_not_block_the_tool_forever():
    gw, probe, clock, rec = make(breaker_threshold=1, breaker_cooldown_seconds=30)
    info, record = session(), rec.record
    probe.mode = "raise"
    refused(gw, info, "TOOL_FAILED")
    clock.t += 30
    probe.mode = "ok"

    def broken(r):
        raise RuntimeError("the database is away")
    rec.record = broken
    with pytest.raises(RuntimeError):  # the trial call works, but its record cannot be written
        call(gw, info)
    rec.record = record
    clock.t += 29
    refused(gw, info, "TOOL_CIRCUIT_OPEN")
    clock.t += 1
    assert isinstance(call(gw, info), ToolResult)
    assert gw.breaker_state(info.tenant_id, "demo.read") == lim.CLOSED
    assert [s for _, _, s in rec.breaker] == [lim.OPEN, lim.HALF_OPEN, lim.CLOSED]


def test_breaker_is_per_tenant():
    gw, probe, _, _ = make(breaker_threshold=2)
    a, b = session(), session()
    probe.mode = "raise"
    for _ in range(2):
        refused(gw, a, "TOOL_FAILED")
    refused(gw, a, "TOOL_CIRCUIT_OPEN")
    probe.mode = "ok"
    assert isinstance(call(gw, b), ToolResult), "tenant A's failures must not open tenant B's breaker"


def test_run_with_deadline_does_not_keep_the_exception():
    assert lim.run_with_deadline(lambda: 7, 1) == (lim.OK, 7)

    def boom():
        raise ValueError("CANARY")
    assert lim.run_with_deadline(boom, 1) == (lim.ERROR, None)
    assert lim.run_with_deadline(lambda: sys.exit(3), 1) == (lim.ERROR, None)


def test_limits_are_validated():
    for bad in ({"timeout_seconds": 0}, {"timeout_seconds": True}, {"rate_limit": 0}, {"rate_limit": 1.5},
                {"breaker_threshold": 0}, {"breaker_cooldown_seconds": -1}, {"rate_window_seconds": 99999}):
        with pytest.raises(ValueError):
            ToolLimits(**bad)
    with pytest.raises(ValueError):
        Tool(name="demo.read", version=1, description="d", kind=ToolKind.READ, permission="incident.investigate",
             args_model=NoArgs, output_model=Out, handler=Probe(), limits={"timeout_seconds": 1})


# Budgets
def test_iteration_cap():
    b = RunBudget(max_iterations=2)
    b.charge_iteration()
    b.charge_iteration()
    with pytest.raises(BudgetExceeded) as err:
        b.charge_iteration()
    assert err.value.code == BUDGET_ITERATIONS and b.iterations == 2


def test_tool_call_cap():
    b = RunBudget(max_tool_calls=1)
    b.charge_tool_call()
    with pytest.raises(BudgetExceeded) as err:
        b.charge_tool_call()
    assert err.value.code == BUDGET_TOOL_CALLS


def test_token_cap_counts_amounts_not_calls():
    b = RunBudget(max_tokens=10)
    b.charge_tokens(6)
    b.charge_tokens(4)  # exactly the limit is fine
    with pytest.raises(BudgetExceeded) as err:
        b.charge_tokens(1)
    assert err.value.code == BUDGET_TOKENS and b.tokens == 10


def test_a_stopped_budget_stays_stopped_for_every_kind_of_charge():
    b = RunBudget(max_tokens=1)
    with pytest.raises(BudgetExceeded):
        b.charge_tokens(5)
    for charge in (b.charge_iteration, b.charge_tool_call, lambda: b.charge_tokens(0)):
        with pytest.raises(BudgetExceeded) as err:
            charge()
        assert err.value.code == BUDGET_TOKENS


def test_budget_validation_and_snapshot():
    for bad in ({"max_iterations": -1}, {"max_tool_calls": True}, {"max_tokens": 1.5}, {"max_tokens": "9"}):
        with pytest.raises(ValueError):
            RunBudget(**bad)
    b = RunBudget()
    b.charge_iteration()
    b.charge_tokens(estimate_tokens("abcdefgh"))
    assert b.snapshot() == {"iterations": 1, "tool_calls": 0, "tokens": 2}
    for bad in (-1, True, 1.5):
        with pytest.raises(ValueError):
            b.charge_tokens(bad)
    assert estimate_tokens("") == 1 and estimate_tokens("a" * 9) == 3


def test_gateway_charges_every_call_and_refuses_over_budget_before_anything_runs():
    gw, probe, _, rec = make()
    info, budget = session(), RunBudget(max_tool_calls=2)
    call(gw, info, budget)
    with pytest.raises(ToolError):  # no such tool, but it counts
        gw.call(info, "tester", "nope.nope", {}, budget=budget)
    refused(gw, info, BUDGET_TOOL_CALLS, budget)
    assert probe.calls == 1
    assert (rec.records[-1].outcome, rec.records[-1].code) == ("DENIED", BUDGET_TOOL_CALLS)
    refused(gw, info, BUDGET_TOOL_CALLS, budget)  # and again
    assert call(gw, info) is not None, "a call with no budget is not affected"


def test_gateway_refuses_a_fake_budget_object():
    gw, *_ = make()
    refused(gw, session(), "BUDGET_INVALID", budget={"max_tool_calls": 99})
