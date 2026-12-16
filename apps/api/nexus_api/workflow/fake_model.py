"""The rules of the stand-in "AI". Plain if-statements, no language model.

It lets the whole system run and be tested for free, with the same result every time. The supervisor also uses the
search query and the runbook check below when a real model is switched on.
"""
import re
import uuid
from dataclasses import dataclass

FAKE_MODEL = True
MODEL_ID = "fake-deterministic-v1"
ROUTE_INVESTIGATION = "INVESTIGATION"
MAX_CITATIONS = 3

RESTART, NO_ACTION, NO_EVIDENCE = "RESTART", "NO_ACTION", "NO_EVIDENCE"


@dataclass(frozen=True)
class Recommendation:
    code: str  # RESTART, NO_ACTION (service is healthy) or NO_EVIDENCE (no runbook fits)
    citations: tuple[uuid.UUID, ...]  # the runbook chunks behind a RESTART


def route() -> str:
    return ROUTE_INVESTIGATION


def search_query(service: str, environment: str, state: str) -> str:
    """What we look for in the runbooks. The incident text is left out, so nobody can steer the search with it."""
    return f"restart {service} {environment} {state}"


def supports_restart(text: str, service: str) -> bool:
    """Does this runbook text talk about restarting this service? A word check, it does not understand the sentence:
    "never use service.restart on payments-api" would pass too. A person reads the text before approving."""
    lowered = text.lower()
    # The service has to stand alone: a runbook for "orders-db" says nothing about a service called "orders".
    named = re.search(rf"(?<![a-z0-9-]){re.escape(service)}(?![a-z0-9-])", lowered)
    return "service.restart" in lowered and named is not None


def recommend(status, hits, service: str) -> Recommendation:
    if status.healthy:
        return Recommendation(NO_ACTION, ())
    evidence = tuple(h.citation.chunk_id for h in hits if supports_restart(h.text, service))[:MAX_CITATIONS]
    if not evidence:
        return Recommendation(NO_EVIDENCE, ())
    return Recommendation(RESTART, evidence)
