"""The parts of an execution that need no database: turning an action into a call, what a timeout means, and how an
unknown result is settled. The rest is in test_execution_db.py."""
import re
import threading
import time
from pathlib import Path

import pytest

from nexus_api.execution import executor as ex
from nexus_api.execution import service, worker
from nexus_api.execution.executor import ActionUnsupported, OutcomeUnknown, SimulatedRestartExecutor
from nexus_api.tools.simulated_mcp import SimulatedMcpServer, target_id

ROOT = Path(__file__).resolve().parent.parent


def restart(service_="payments-api", env="PRODUCTION", risk="HIGH", **extra):
    action = {"tool": "service.restart", "args": {"service": service_, "environment": env}, "environment": env,
              "target_id": str(target_id(service_, env)), "risk": risk}
    action.update(extra)
    return action


class SlowServer(SimulatedMcpServer):
    def __init__(self, delay):
        super().__init__()
        self.delay = delay

    def restart(self, service_, env):
        time.sleep(self.delay)
        return super().restart(service_, env)


class BrokenServer(SimulatedMcpServer):
    def restart(self, service_, env):
        raise ConnectionError("simulated network failure")


def test_restart_maps_to_the_simulated_server_and_verifies():
    s = SimulatedMcpServer()
    e = SimulatedRestartExecutor(s, timeout_seconds=5)
    a = restart()
    assert e.observe(a) == 0 and e.verify(a) is False  # payments-api starts DEGRADED in production
    assert e.dispatch(a).accepted is True
    assert s.restart_count("payments-api", "PRODUCTION") == 1 and e.verify(a) is True
    assert e.reconcile(a, 0) == "DONE" and e.reconcile(a, 1) == "NOT_DONE"


@pytest.mark.parametrize("bad, code", [
    (restart(tool="service.stop"), "UNSUPPORTED_TOOL"),
    (restart(tool_version="2"), "UNSUPPORTED_VERSION"),
    (dict(restart(), args={"service": "payments-api"}), "ARGS_INVALID"),
    (dict(restart(), args={"service": "payments-api", "environment": "PRODUCTION", "force": True}), "ARGS_INVALID"),
    (dict(restart(), args={"service": "Payments; rm", "environment": "PRODUCTION"}), "ARGS_INVALID"),
    (dict(restart(), environment="NONPROD"), "ENVIRONMENT_MISMATCH"),
    (dict(restart(), target_id=str(target_id("orders-db", "PRODUCTION"))), "TARGET_MISMATCH"),
    (restart("no-such-svc"), "UNKNOWN_TARGET"),
    ("not-an-action", "UNSUPPORTED_TOOL"),
])
def test_unsupported_actions_are_refused_before_anything_is_called(bad, code):
    s = SimulatedMcpServer()
    e = SimulatedRestartExecutor(s, timeout_seconds=5)
    with pytest.raises(ActionUnsupported) as exc:
        e.check(bad)
    assert exc.value.code == code
    with pytest.raises(ActionUnsupported):
        e.dispatch(bad)
    assert all(s.restart_count(*k) == 0 for k in [("payments-api", "PRODUCTION"), ("orders-db", "PRODUCTION")])


def test_apr10_timeout_is_unknown_and_the_call_may_still_land_later():
    s = SlowServer(0.6)
    e = SimulatedRestartExecutor(s, timeout_seconds=0.1)
    with pytest.raises(OutcomeUnknown) as exc:
        e.dispatch(restart())
    assert exc.value.code == "TIMEOUT"
    deadline = time.time() + 5
    while s.restart_count("payments-api", "PRODUCTION") == 0 and time.time() < deadline:
        time.sleep(0.05)
    assert s.restart_count("payments-api", "PRODUCTION") == 1  # it worked, a retry would restart it twice


def test_apr10_error_during_dispatch_is_unknown():
    with pytest.raises(OutcomeUnknown) as exc:
        SimulatedRestartExecutor(BrokenServer(), timeout_seconds=1).dispatch(restart())
    assert exc.value.code == "DISPATCH_ERROR"


def test_rejected_by_target_is_a_failure_not_unknown():
    class Refusing(SimulatedMcpServer):
        def restart(self, service_, env):
            return {"service": service_, "environment": env, "accepted": False, "state": "UNKNOWN"}

    r = SimulatedRestartExecutor(Refusing(), timeout_seconds=1).dispatch(restart())
    assert (r.accepted, r.code) == (False, "REJECTED_BY_TARGET")


def test_reconcile_verdicts():
    s = SimulatedMcpServer()
    e = SimulatedRestartExecutor(s, timeout_seconds=1)
    a = restart("orders-db", "NONPROD", risk="LOW")  # STOPPED
    assert e.reconcile(a, 0) == "NOT_DONE"
    assert e.reconcile(a, None) is None                     # nothing to compare with
    s.restart("orders-db", "NONPROD")
    assert e.reconcile(a, 0) == "DONE"
    assert e.reconcile(a, 5) is None                        # the counter was reset
    with s._lock:
        s._state[("orders-db", "NONPROD")] = "DEGRADED"
    assert e.reconcile(a, 0) == "UNHEALTHY"
    assert e.reconcile(restart("no-such-svc"), 0) is None


def test_call_with_timeout_returns_value_and_wraps_errors():
    assert ex.call_with_timeout(lambda: 7, 1) == 7
    with pytest.raises(OutcomeUnknown):
        ex.call_with_timeout(lambda: 1 / 0, 1)
    gate = threading.Event()
    with pytest.raises(OutcomeUnknown, match="TIMEOUT"):
        ex.call_with_timeout(gate.wait, 0.05)
    gate.set()


def test_timeout_bounds_are_enforced():
    for bad in (0, -1, 601):
        with pytest.raises(ValueError):
            SimulatedRestartExecutor(SimulatedMcpServer(), timeout_seconds=bad)


def test_worker_refuses_a_lease_shorter_than_its_timeouts():
    e = SimulatedRestartExecutor(SimulatedMcpServer(), timeout_seconds=60)
    with pytest.raises(ValueError):
        worker.ExecutionWorker(None, None, e, "w1", app_password="x", lease_seconds=100)
    with pytest.raises(ValueError):
        worker.ExecutionWorker(None, None, e, "bad id!", app_password="x", lease_seconds=500)
    with pytest.raises(ValueError):
        worker.ExecutionWorker(None, None, e, "w1\n", app_password="x", lease_seconds=500)


def test_transition_table_matches_the_database_trigger():
    assert service.can_move("QUEUED", "RUNNING") and service.can_move("RUNNING", "UNKNOWN")
    assert service.can_move("UNKNOWN", "SUCCEEDED") and service.can_move("UNKNOWN", "FAILED")
    for final in service.FINAL:
        assert not any(service.can_move(final, s) for s in service.STATUSES)
    for s in service.STATUSES:  # nothing goes back in the queue
        assert not service.can_move(s, "QUEUED")
    assert not service.can_move("UNKNOWN", "RUNNING") and not service.can_move("RUNNING", "RUNNING")
    sql = (ROOT / "db/migrations/014_executions.sql").read_text(encoding="utf-8")
    for old, news in service.TRANSITIONS.items():
        if news:
            listed = ", ".join(f"'{n}'" for n in ("RUNNING", "SUCCEEDED", "FAILED", "UNKNOWN") if n in news)
            assert f"OLD.status = '{old}' AND NEW.status IN ({listed})" in sql, old


def test_payload_parsing_accepts_ids_only():
    good = {"execution_id": "6f1c1d1e-5a8b-4c39-9a52-6b3d0e0f2a10", "approval_id": "6f1c1d1e-5a8b-4c39-9a52-6b3d0e0f2a11"}
    assert all(worker._payload_ids(good))
    for bad in (None, {}, dict(good, extra=1), {"execution_id": "x", "approval_id": "y"}, []):
        assert worker._payload_ids(bad) == (None, None)


def test_sql_is_fixed_text_only():
    """SQL put together from strings is how SQL injection starts. Values go in through placeholders only."""
    for module in (service, worker):
        src = Path(module.__file__).read_text(encoding="utf-8")
        assert not re.search(r'execute\(\s*f["\']', src) and ".format(" not in src
