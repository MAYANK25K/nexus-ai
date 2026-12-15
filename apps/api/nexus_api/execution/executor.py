"""Maps an approved action to the SIMULATED MCP server (Phase 2b; decision D-27). No real service is touched.

The executor is the only place that knows how an action becomes an external call. It offers four steps, each of
which the worker calls at a fixed point:
- check(action):    is this an action we can run, and does its target id match its arguments? (before anything)
- observe(action):  a marker of the real state BEFORE dispatch (the restart counter), stored on the execution;
- dispatch(action): the external call, bounded by a wall-clock timeout. A timeout or any error means the outcome is
                    UNKNOWN (OutcomeUnknown): the call may or may not have taken effect;
- verify(action):   is the service healthy after the call?
- reconcile(action, observed_before): for an UNKNOWN execution, compare the real state with the marker:
                    DONE (it happened, healthy), UNHEALTHY (it happened, not healthy), NOT_DONE, or None (cannot tell).
"""
import threading
from dataclasses import dataclass

from nexus_api.tools.simulated_mcp import SimulatedMcpServer, ServiceArgs, target_id

RESTART_TOOL = "service.restart"
DEFAULT_TIMEOUT_SECONDS = 60.0  # SECURITY_ARCHITECTURE.md: 60 s action timeout


class ActionUnsupported(Exception):
    """Refused before dispatch. Carries a code only."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class OutcomeUnknown(Exception):
    """The external call timed out or failed: its effect is unknown. Carries a code only."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class DispatchResult:
    accepted: bool
    code: str


def call_with_timeout(fn, timeout: float):
    """Run fn() in a daemon thread and wait at most `timeout` seconds. A thread cannot be killed: on a timeout the call
    may still finish later, which is exactly why the outcome is then UNKNOWN and never retried."""
    box = {}

    def target():
        try:
            box["value"] = fn()
        except BaseException as exc:  # reported to the caller as an unknown outcome, never swallowed silently
            box["error"] = exc

    t = threading.Thread(target=target, daemon=True, name="nexus-executor-call")
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise OutcomeUnknown("TIMEOUT")
    if "error" in box:
        raise OutcomeUnknown("DISPATCH_ERROR")
    return box["value"]


class SimulatedRestartExecutor:
    """service.restart on the SIMULATED MCP server."""

    def __init__(self, server: SimulatedMcpServer, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS):
        if not 0 < timeout_seconds <= 600:
            raise ValueError("timeout_seconds must be between 0 and 600")
        self.server = server
        self.timeout_seconds = float(timeout_seconds)

    def check(self, action: dict) -> tuple[str, str]:
        """(service, environment), or ActionUnsupported with a code."""
        if not isinstance(action, dict) or action.get("tool") != RESTART_TOOL:
            raise ActionUnsupported("UNSUPPORTED_TOOL")
        if action.get("tool_version", "1") != "1":
            raise ActionUnsupported("UNSUPPORTED_VERSION")
        try:
            args = ServiceArgs.model_validate(action.get("args"))
        except ValueError:
            raise ActionUnsupported("ARGS_INVALID") from None
        if args.environment != action.get("environment"):
            raise ActionUnsupported("ENVIRONMENT_MISMATCH")
        if action.get("target_id") != str(target_id(args.service, args.environment)):
            raise ActionUnsupported("TARGET_MISMATCH")
        if not self.server.knows(args.service, args.environment):
            raise ActionUnsupported("UNKNOWN_TARGET")
        return args.service, args.environment

    def _status(self, action: dict) -> dict:
        service, env = self.check(action)
        return call_with_timeout(lambda: self.server.status(service, env), self.timeout_seconds)

    def observe(self, action: dict) -> int:
        return int(self._status(action)["restarts"])

    def dispatch(self, action: dict) -> DispatchResult:
        service, env = self.check(action)
        out = call_with_timeout(lambda: self.server.restart(service, env), self.timeout_seconds)
        if not isinstance(out, dict) or out.get("accepted") is not True:
            return DispatchResult(False, "REJECTED_BY_TARGET")
        return DispatchResult(True, "ACCEPTED")

    def verify(self, action: dict) -> bool:
        return self._status(action).get("healthy") is True

    def reconcile(self, action: dict, observed_before) -> str | None:
        if observed_before is None:
            return None
        try:
            status = self._status(action)
        except (OutcomeUnknown, ActionUnsupported):
            return None
        restarts = status.get("restarts")
        if not isinstance(restarts, int) or restarts < observed_before:
            return None  # the counter went backwards: we cannot tell, a person decides
        if restarts == observed_before:
            return "NOT_DONE"
        return "DONE" if status.get("healthy") is True else "UNHEALTHY"
