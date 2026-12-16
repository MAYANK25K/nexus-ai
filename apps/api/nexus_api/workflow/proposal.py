"""The check between "the model suggests a restart" and "NEXUS recommends a restart".

A model can invent a source or suggest a restart for a healthy service. So a restart only counts when the service is
really unhealthy, every cited runbook piece was found in this same run, and one of them is about restarting this
service. `evidence` must come from the search, never from a model reply.
"""
import uuid
from typing import Literal, Mapping

from pydantic import Field

from nexus_api.tools.registry import StrictModel
from nexus_api.workflow import fake_model

RESTART_ACTION = "service.restart"
OK = "OK"
REJECT_CODES = frozenset({"SERVICE_HEALTHY", "NO_EVIDENCE", "EVIDENCE_NOT_IN_RUN", "EVIDENCE_NOT_SUPPORTING"})


class ProposalDraft(StrictModel):
    action: Literal["service.restart", "none"]
    citations: list[uuid.UUID] = Field(default_factory=list, max_length=fake_model.MAX_CITATIONS)


class ProposalRejected(Exception):
    @property
    def code(self) -> str:
        return self.args[0]


def validate(draft: ProposalDraft, evidence: Mapping[uuid.UUID, str], service: str,
             healthy: bool) -> tuple[uuid.UUID, ...]:
    """The cited chunks of an accepted restart, without repeats. Raises ProposalRejected with the reason as a code."""
    if not isinstance(draft, ProposalDraft) or draft.action != RESTART_ACTION:
        raise ProposalRejected("NO_PROPOSAL")
    if healthy:
        raise ProposalRejected("SERVICE_HEALTHY")
    cited = tuple(dict.fromkeys(draft.citations))
    if not cited:
        raise ProposalRejected("NO_EVIDENCE")
    if any(c not in evidence for c in cited):
        raise ProposalRejected("EVIDENCE_NOT_IN_RUN")
    if not any(fake_model.supports_restart(evidence[c], service) for c in cited):
        raise ProposalRejected("EVIDENCE_NOT_SUPPORTING")
    return cited
