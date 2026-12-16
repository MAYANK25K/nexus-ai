"""The rules of the stand-in "AI". Plain if-statements, no language model.

It lets the whole system run and be tested for free, with the same result every time. The supervisor also uses the
search query and the runbook check below when a real model is switched on.
"""
import re

MODEL_ID = "fake-deterministic-v1"
ROUTE_INVESTIGATION = "INVESTIGATION"
MAX_CITATIONS = 3

RESTART, NO_ACTION, NO_EVIDENCE = "RESTART", "NO_ACTION", "NO_EVIDENCE"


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
