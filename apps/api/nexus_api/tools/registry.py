"""The list of tools, and which agent may use which one.

There are two kinds. A READ tool has a handler that the gateway runs. An ACTION tool has no handler at all, only a plan
that says what it would do and how risky that is. So even a bug in the gateway could not run a restart from here.
"""
import re
import uuid
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Callable, Mapping

from pydantic import BaseModel, ConfigDict

from nexus_api.identity import permissions

TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,18}\.[a-z][a-z0-9_]{0,18}$")
AGENT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,38}$")
MAX_OUTPUT_BYTES = 8192


class ToolKind(str, Enum):
    READ = "READ"
    ACTION = "ACTION"


class Environment(str, Enum):
    NONPROD = "NONPROD"
    PRODUCTION = "PRODUCTION"


class Risk(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class StrictModel(BaseModel):
    """Base for every argument and output model: unknown fields are refused and no type is coerced."""
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


@dataclass(frozen=True)
class ToolContext:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    correlation_id: uuid.UUID | None = None


@dataclass(frozen=True)
class Plan:
    """What a changing tool would touch, and how risky that is."""
    environment: Environment
    risk: Risk
    target_id: uuid.UUID


@dataclass(frozen=True)
class ToolLimits:
    """How long, how often, and after how many failures in a row we leave a tool alone for a while. See limits.py."""
    timeout_seconds: float = 5.0
    rate_limit: int = 30
    rate_window_seconds: float = 60.0
    breaker_threshold: int = 5
    breaker_cooldown_seconds: float = 30.0

    def __post_init__(self):
        for name in ("timeout_seconds", "rate_window_seconds", "breaker_cooldown_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= 3600:
                raise ValueError("tool limit invalid: " + name)
        for name in ("rate_limit", "breaker_threshold"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 100000:
                raise ValueError("tool limit invalid: " + name)


@dataclass(frozen=True)
class Tool:
    name: str
    version: int
    description: str
    kind: ToolKind
    permission: str
    args_model: type[StrictModel]
    output_model: type[StrictModel]
    handler: Callable | None = None  # for READ: (args, context) -> output
    plan: Callable | None = None     # for ACTION: (args, context) -> Plan, or None for an unknown target
    limits: ToolLimits = ToolLimits()

    def __post_init__(self):
        if not TOOL_NAME.match(self.name) or not (1 <= self.version <= 1000):
            raise ValueError("tool name or version invalid")
        if self.permission not in permissions.PERMISSIONS:
            raise ValueError("tool permission unknown")
        if not isinstance(self.limits, ToolLimits):
            raise ValueError("tool limits invalid")
        for model in (self.args_model, self.output_model):
            if not (isinstance(model, type) and issubclass(model, StrictModel)):
                raise ValueError("tool models must be StrictModel subclasses")
        if self.kind is ToolKind.READ and (self.handler is None or self.plan is not None):
            raise ValueError("a READ tool has a handler and no plan")
        if self.kind is ToolKind.ACTION and (self.handler is not None or self.plan is None):
            raise ValueError("an ACTION tool has a plan and never a handler")

    @property
    def code(self) -> str:
        """service.status becomes SERVICE_STATUS, because the audit log takes only codes in capitals."""
        return self.name.replace(".", "_").upper()


class ToolRegistry:
    def __init__(self, tools=()):
        self._tools: dict[str, Tool] = {}
        for tool in tools:
            self.register(tool)

    def register(self, tool: Tool) -> None:
        if not isinstance(tool, Tool):
            raise ValueError("not a Tool")
        if tool.name in self._tools or any(t.code == tool.code for t in self._tools.values()):
            raise ValueError("tool already registered")
        self._tools[tool.name] = tool

    def get(self, name) -> Tool | None:
        return self._tools.get(name) if isinstance(name, str) else None

    def names(self) -> frozenset[str]:
        return frozenset(self._tools)


def freeze_allowlists(mapping: Mapping[str, object]) -> Mapping[str, frozenset[str]]:
    for agent in mapping:
        if not AGENT_NAME.match(agent):
            raise ValueError("agent name invalid")
    return MappingProxyType({agent: frozenset(tools) for agent, tools in mapping.items()})


# Which agent may use which tool. This is in the code and not in a setting, so nobody can widen it without a review.
AGENT_ALLOWLISTS: Mapping[str, frozenset[str]] = freeze_allowlists({
    "router": frozenset(),
    "investigation": frozenset({"service.status"}),
    "remediation": frozenset({"service.status", "service.restart"}),
})


def agent_code(agent: str) -> str:
    return agent.upper()
