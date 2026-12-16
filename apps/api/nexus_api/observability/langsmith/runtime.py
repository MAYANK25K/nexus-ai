"""Tracing for the running application (decision D-37). Opt-in and off by default.

One setting for the whole process: NEXUS_LANGSMITH_POLICY = off (default) | metadata_only | redacted_content. It only
takes effect where the gate already allows tracing (NEXUS_ENV=staging or ci, a key and a sampling rate above 0), and
those environments hold synthetic data only (D-07). A per-tenant setting is needed before real customer data.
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
        """Trace the block if the gate says yes; otherwise tracing is forced OFF for it."""
        return trace_run(self.client, self.settings, self.policy, tenant_id=tenant_id, agent=agent)


def tracer_from_env() -> Tracer:
    try:
        policy = TenantPolicy(os.environ.get("NEXUS_LANGSMITH_POLICY", "off") or "off")
        settings = LangSmithSettings.from_env()
    except ValueError:  # a typo must never turn tracing on, or stop the application
        log.warning("tracing stays off: a LangSmith setting is not valid")
        return Tracer(LangSmithSettings(), TenantPolicy.OFF)
    return Tracer(settings, policy)
