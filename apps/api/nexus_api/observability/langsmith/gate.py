"""Decides whether a run may be traced at all. The answer is "no" unless everything allows it."""
import random

from nexus_api.observability.langsmith.config import LangSmithSettings, TenantPolicy

# Environments where tracing may ever be on. Production starts off (decision D-07).
TRACEABLE_ENVIRONMENTS = {"ci", "staging"}  # "ci" means the fake endpoint, never the real service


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
