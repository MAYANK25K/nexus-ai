"""A pretend monitoring and control server. THIS IS A SIMULATION: no real service is ever read or restarted.

It keeps a few service states in memory, so the whole path from report to verified restart can run on one laptop. A real
integration would replace this file and keep the tool names and the models.
"""
import threading
import uuid
from typing import Literal

from pydantic import Field

from nexus_api.tools.registry import Environment, Plan, Risk, StrictModel, Tool, ToolContext, ToolKind, ToolRegistry

SIMULATED = True
SERVICE_PATTERN = r"^[a-z][a-z0-9-]{1,39}$"
# Fixed, so the same service gets the same target id after every restart of the program.
_NAMESPACE = uuid.UUID("6f1c1d1e-5a8b-4c39-9a52-6b3d0e0f2a10")

# How every service starts. payments-api in production is the broken one that the demo repairs.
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
    def __init__(self):
        self._lock = threading.Lock()
        self._state = dict(INITIAL_STATE)
        self._restarts = {key: 0 for key in INITIAL_STATE}

    def knows(self, service: str, environment: str) -> bool:
        return (service, environment) in self._state

    def targets(self) -> list[tuple[str, str]]:
        return sorted(self._state)

    def status(self, service: str, environment: str) -> dict:
        with self._lock:
            key = (service, environment)
            state = self._state.get(key, "UNKNOWN")
            return {"service": service, "environment": environment, "state": state, "healthy": state == "RUNNING",
                    "restarts": self._restarts.get(key, 0)}

    def restart(self, service: str, environment: str) -> dict:
        """Only the worker calls this, after an approval. The tool gateway never does."""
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
