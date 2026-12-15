"""What the remediation agent may propose, and the evidence check every proposal must pass (AI-13, T14).

The model's reply is parsed into ProposalDraft, a strict schema: the action is `service.restart` or `none`, and the
citations are chunk ids. There is no field for a service, an environment, a risk, a user or an approval, so a model
cannot name any of them (unknown fields are refused). The target is always the one the IT Operator chose.

validate() is the gate between a draft and a RESTART recommendation. It rejects, with a stable code:
- SERVICE_HEALTHY: the status tool (through the gateway) said the service is healthy;
- NO_EVIDENCE: no citation at all;
- EVIDENCE_NOT_IN_RUN: a cited chunk was not retrieved in THIS run (by this user, under department isolation);
- EVIDENCE_NOT_SUPPORTING: no cited chunk names service.restart and the service.
`evidence` is filled by the code from the retriever's hits of this run, never from model output.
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
    """The citations of an accepted restart proposal, in order and without repeats. Raises ProposalRejected."""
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
