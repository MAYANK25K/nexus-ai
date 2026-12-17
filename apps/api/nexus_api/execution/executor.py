"""Turns an approved action into a real call. So far the only action is "restart a service", and the services are
simulated, so nothing outside this process is touched. A real integration would replace SimulatedRestartExecutor and
keep its methods."""
import threading
from dataclasses import dataclass

from nexus_api.tools.simulated_mcp import SimulatedMcpServer, ServiceArgs, target_id

RESTART_TOOL = "service.restart"
DEFAULT_TIMEOUT_SECONDS = 60.0


class ActionUnsupported(Exception):
    """We refuse to run this, and nothing has been called yet."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class OutcomeUnknown(Exception):
    """The call timed out or broke. It may have worked or not, we cannot know."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class DispatchResult:
    accepted: bool
    code: str


def call_with_timeout(fn, timeout: float):
    """Run fn(), but wait at most `timeout` seconds.

    Python cannot kill a thread. After a timeout the call is still running somewhere and may even succeed later. That is
    why a timeout means "unknown" here and not "failed", and why nobody may simply try again."""
    box = {}

    def target():
        try:
            box["value"] = fn()
        except BaseException as exc:  # becomes OutcomeUnknown below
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
    """The worker calls these in a fixed order: check, observe, dispatch, verify. reconcile comes later, and only when
    the result was unknown."""

    def __init__(self, server: SimulatedMcpServer, timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS):
        if not 0 < timeout_seconds <= 600:
            raise ValueError("timeout_seconds must be between 0 and 600")
        self.server = server
        self.timeout_seconds = float(timeout_seconds)

    def check(self, action: dict) -> tuple[str, str]:
        """Which service to restart. An action names its target twice, as an id and in its arguments. The approver may
        have looked at either one, so both must mean the same service."""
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
        """How often the service was restarted so far. Saved before we act, so that reconcile() can compare later."""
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
        """Did it happen after all? DONE, UNHEALTHY (it happened but did not help), NOT_DONE, or None if we cannot tell.

        The counter belongs to the service and not to our call. If somebody else restarted the same service in the
        meantime, their restart is taken for ours."""
        if observed_before is None:
            return None
        try:
            status = self._status(action)
        except (OutcomeUnknown, ActionUnsupported):
            return None
        restarts = status.get("restarts")
        if not isinstance(restarts, int) or restarts < observed_before:
            return None  # the counter started again from zero, so it tells us nothing
        if restarts == observed_before:
            return "NOT_DONE"
        return "DONE" if status.get("healthy") is True else "UNHEALTHY"
