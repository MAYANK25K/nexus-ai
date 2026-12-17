"""Switches tracing on for the running application, or leaves it off, which is the default.

NEXUS_LANGSMITH_POLICY (off, metadata_only or redacted_content) counts for all tenants of this process. Before real
customer data is traced, each tenant needs its own choice.
"""
import logging
import os

from nexus_api.observability.langsmith.client import build_client, trace_run
from nexus_api.observability.langsmith.config import LangSmithSettings, TenantPolicy
from nexus_api.observability.langsmith.gate import TRACEABLE_ENVIRONMENTS

log = logging.getLogger("nexus.tracing")


class Tracer:
    def __init__(self, settings: LangSmithSettings, policy: TenantPolicy):
        usable = (policy is not TenantPolicy.OFF and settings.environment in TRACEABLE_ENVIRONMENTS
                  and bool(settings.api_key) and settings.sampling_rate > 0)
        if usable and not settings.pseudonym_key:
            log.warning("tracing stays off: NEXUS_LANGSMITH_PSEUDONYM_KEY is not set")
            usable = False
        self.settings = settings
        self.policy = policy if usable else TenantPolicy.OFF
        self.client = build_client(settings, policy) if usable else None

    def run(self, tenant_id, agent: str):
        return trace_run(self.client, self.settings, self.policy, tenant_id=tenant_id, agent=agent)


def tracer_from_env() -> Tracer:
    try:
        policy = TenantPolicy(os.environ.get("NEXUS_LANGSMITH_POLICY", "off") or "off")
        settings = LangSmithSettings.from_env()
    except ValueError:  # a typo must not switch tracing on, and must not stop the program either
        log.warning("tracing stays off: a LangSmith setting is not valid")
        return Tracer(LangSmithSettings(), TenantPolicy.OFF)
    return Tracer(settings, policy)
