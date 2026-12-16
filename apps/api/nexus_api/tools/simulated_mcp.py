"""SIMULATED MCP server for the Phase 2b vertical slice. THIS IS A SIMULATION, NOT A REAL INTEGRATION.

It stands in for a monitoring and service-control MCP server: deterministic, in-process, no network, no subprocess,
no real service is ever touched. It offers two tools:
- service.status (READ): the simulated state of one service in one environment.
- service.restart (ACTION): never run by the gateway. The gateway only turns it into a proposal (production restart =
  HIGH risk, non-production = LOW). After an approval, the executor (Phase 2b, later step) calls
  SimulatedMcpServer.restart directly.

Real integrations replace this module in Phase 4 behind the same tool names and models.
"""
import threading
import uuid
from typing import Literal

from pydantic import Field

from nexus_api.tools.registry import Environment, Plan, Risk, StrictModel, Tool, ToolContext, ToolKind, ToolRegistry

SIMULATED = True
SERVICE_PATTERN = r"^[a-z][a-z0-9-]{1,39}$"
# Fixed namespace so a service's target id is the same in every run (deterministic simulation).
_NAMESPACE = uuid.UUID("6f1c1d1e-5a8b-4c39-9a52-6b3d0e0f2a10")

# (service, environment) -> initial state. payments-api is degraded in production: the slice's benchmark incident.
INITIAL_STATE = {
    ("payments-api", "PRODUCTION"): "DEGRADED",
    ("payments-api", "NONPROD"): "RUNNING",
    ("web-frontend", "PRODUCTION"): "RUNNING",
    ("web-frontend", "NONPROD"): "RUNNING",
    ("orders-db", "PRODUCTION"): "RUNNING",
    ("orders-db", "NONPROD"): "STOPPED",
}

EnvName = Literal["NONPROD", "PRODUCTION"]
State = Literal["RUNNING", "DEGRADED", "STOPPED", "UNKNOWN"]


class ServiceArgs(StrictModel):
    service: str = Field(min_length=2, max_length=40, pattern=SERVICE_PATTERN)
    environment: EnvName


class StatusOutput(StrictModel):
    service: str = Field(min_length=2, max_length=40, pattern=SERVICE_PATTERN)
    environment: EnvName
    state: State
    healthy: bool
    restarts: int = Field(ge=0, le=1_000_000)


class RestartOutput(StrictModel):
    service: str = Field(min_length=2, max_length=40, pattern=SERVICE_PATTERN)
    environment: EnvName
    accepted: bool
    state: State


def target_id(service: str, environment: str) -> uuid.UUID:
    return uuid.uuid5(_NAMESPACE, f"{service}/{environment}")


class SimulatedMcpServer:
    """In-memory service states. Every instance starts from INITIAL_STATE."""

    def __init__(self):
        self._lock = threading.Lock()
        self._state = dict(INITIAL_STATE)
        self._restarts = {key: 0 for key in INITIAL_STATE}

    def knows(self, service: str, environment: str) -> bool:
        return (service, environment) in self._state

    def targets(self) -> list[tuple[str, str]]:
        """The (service, environment) pairs that exist, without their state."""
        return sorted(self._state)

    def status(self, service: str, environment: str) -> dict:
        with self._lock:
            key = (service, environment)
            state = self._state.get(key, "UNKNOWN")
            return {"service": service, "environment": environment, "state": state, "healthy": state == "RUNNING",
                    "restarts": self._restarts.get(key, 0)}

    def restart(self, service: str, environment: str) -> dict:
        """Simulated execution. Called only by the approved executor, never by the tool gateway."""
        with self._lock:
            key = (service, environment)
            if key not in self._state:
                return {"service": service, "environment": environment, "accepted": False, "state": "UNKNOWN"}
            self._state[key] = "RUNNING"
            self._restarts[key] += 1
            return {"service": service, "environment": environment, "accepted": True, "state": "RUNNING"}

    def restart_count(self, service: str, environment: str) -> int:
        with self._lock:
            return self._restarts.get((service, environment), 0)


def restart_risk(environment: str) -> Risk:
    return Risk.HIGH if environment == Environment.PRODUCTION.value else Risk.LOW


def tools(server: SimulatedMcpServer) -> list[Tool]:
    def status(args: ServiceArgs, ctx: ToolContext):
        return server.status(args.service, args.environment)

    def plan_restart(args: ServiceArgs, ctx: ToolContext) -> Plan | None:
        if not server.knows(args.service, args.environment):
            return None
        return Plan(Environment(args.environment), restart_risk(args.environment),
                    target_id(args.service, args.environment))

    return [
        Tool(name="service.status", version=1, description="SIMULATED: state of one service in one environment",
             kind=ToolKind.READ, permission="incident.investigate", args_model=ServiceArgs, output_model=StatusOutput,
             handler=status),
        Tool(name="service.restart", version=1, description="SIMULATED: restart one service (needs an approval)",
             kind=ToolKind.ACTION, permission="action.request", args_model=ServiceArgs, output_model=RestartOutput,
             plan=plan_restart),
    ]


def default_registry(server: SimulatedMcpServer) -> ToolRegistry:
    return ToolRegistry(tools(server))
