"""May this run be traced? One "no" is enough."""
import random

from nexus_api.observability.langsmith.config import LangSmithSettings, TenantPolicy

# Production is missing on purpose: real customer data must not go to another company (decision D-07).
# In ci, point NEXUS_LANGSMITH_URL at a fake server. Nothing here checks that.
TRACEABLE_ENVIRONMENTS = {"ci", "staging"}


def tracing_allowed(settings: LangSmithSettings, policy: TenantPolicy, rng=random.random) -> bool:
    if policy is TenantPolicy.OFF:
        return False
    if settings.environment not in TRACEABLE_ENVIRONMENTS:
        return False
    if not settings.api_key:
        return False
    if settings.sampling_rate <= 0:
        return False
    return rng() < settings.sampling_rate
