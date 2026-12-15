"""FAKE, DETERMINISTIC MODEL for the Phase 2b vertical slice. THIS IS NOT AI AND NOT A LANGUAGE MODEL.

BUILD_PLAN.md, "stub the intelligence, never the controls": routing and investigation follow fixed rules here. Phase 4
puts them behind the supervisor graph (supervisor.py, D-33): llm.RuleBasedFakeLLM applies these rules as the default
model, and a real model (Ollama) can take its place behind the same controls.

Incident text is untrusted data, and NOTHING in this module reads it:
- the route is fixed (the investigation agent is the only route in 2b);
- the service and environment come from the IT Operator's request and are checked by the tool's strict argument model;
- the recommendation depends only on the status tool's output and on the approved runbook that retrieval returned.
So no incident text can choose a tool, a target, an environment or a risk.
"""
import uuid
from dataclasses import dataclass

FAKE_MODEL = True
MODEL_ID = "fake-deterministic-v1"
ROUTE_INVESTIGATION = "INVESTIGATION"  # the agent code the router sends every incident to in 2b
MAX_CITATIONS = 3

RESTART, NO_ACTION, NO_EVIDENCE = "RESTART", "NO_ACTION", "NO_EVIDENCE"


@dataclass(frozen=True)
class Recommendation:
    code: str                          # RESTART, NO_ACTION (the service is healthy) or NO_EVIDENCE (no runbook support)
    citations: tuple[uuid.UUID, ...]   # runbook chunk ids that support a RESTART; empty otherwise


def route() -> str:
    """The router agent's decision. Fixed: it does not look at the incident at all."""
    return ROUTE_INVESTIGATION


def search_query(service: str, environment: str, state: str) -> str:
    """Built from the tool output and the operator's target only, never from the incident text."""
    return f"restart {service} {environment} {state}"


def supports_restart(text: str, service: str) -> bool:
    lowered = text.lower()
    return "service.restart" in lowered and service in lowered


def recommend(status, hits, service: str) -> Recommendation:
    """status: the service.status output model; hits: Retriever hits (APPROVED runbook chunks the caller may read).

    A restart is recommended only when the service is not healthy AND an approved runbook chunk about restarting this
    service was found: the recommendation always cites its evidence."""
    if status.healthy:
        return Recommendation(NO_ACTION, ())
    evidence = tuple(h.citation.chunk_id for h in hits if supports_restart(h.text, service))[:MAX_CITATIONS]
    if not evidence:
        return Recommendation(NO_EVIDENCE, ())
    return Recommendation(RESTART, evidence)
