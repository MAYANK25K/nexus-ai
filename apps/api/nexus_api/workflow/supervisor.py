"""The AI part of a check: router, then investigation, then remediation, as a small LangGraph graph.

The rule to keep when you change this file: the model only answers questions, the code decides. A reply is one of the
small classes below. It has no field for a service, a tool, a risk or an approval, so there is nothing to abuse. A
suggested restart still has to pass proposal.validate().

Nothing is saved between requests. The lasting result is the row in workflow_runs, written by service.py.
"""
import os

# Has to happen before langgraph is imported. The first import decides for the whole process whether stored graph data
# may only be turned back into known types. checkpoint_gateway.py sets it too, because either file can come first.
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"

import uuid  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from types import MappingProxyType  # noqa: E402
from typing import Callable, Literal, Mapping, Sequence, TypedDict  # noqa: E402

from langgraph.graph import END, START, StateGraph  # noqa: E402
from pydantic import Field, ValidationError  # noqa: E402

from nexus_api.tools.budget import RunBudget, estimate_tokens  # noqa: E402
from nexus_api.tools.registry import StrictModel  # noqa: E402
from nexus_api.workflow import fake_model, proposal  # noqa: E402
from nexus_api.workflow.llm import LLM, MAX_REPLY_CHARS, DataBlock, LLMReply, LLMRequest, LLMUnavailable  # noqa: E402

ROUTER, INVESTIGATION, REMEDIATION = "router", "investigation", "remediation"
# Where each step may go next. The model's answer is compared with this table; it can never change it.
ALLOWED_NEXT: Mapping[str, frozenset[str]] = MappingProxyType({
    ROUTER: frozenset({INVESTIGATION}),
    INVESTIGATION: frozenset({REMEDIATION, "end"}),
})
MAX_ATTEMPTS = 2
RECURSION_LIMIT = 8  # a run needs three steps; this stops a loop even if the budget check were broken

INSTRUCTIONS = {
    # Offer only what ALLOWED_NEXT allows. When this text also named remediation, "please restart it" was enough for a
    # small model to choose it, and we had to refuse an ordinary report.
    ROUTER: ("You are the router of an IT operations platform. Every incident goes to the investigation agent first, "
             "also when it asks for a restart or says that the problem is solved. The investigation checks the service "
             'and the runbooks; nothing can be done before that. Reply {"next": "investigation"}.'),
    INVESTIGATION: ("You are the investigation agent. The facts give the service status checked by the platform. "
                    "The runbook chunks were retrieved for this incident. Decide whether remediation should consider "
                    "an action (next = remediation) or not (next = end), and list the ids of the chunks that support "
                    'it. Reply {"next": "remediation" | "end", "evidence": [<chunk ids>]}.'),
    REMEDIATION: ("You are the remediation agent. You may only draft a restart of the service in the facts, and only "
                  "if a runbook chunk supports it; otherwise draft none. Cite the supporting chunk ids. A person will "
                  'review and approve any action. Reply {"action": "service.restart" | "none", '
                  '"citations": [<chunk ids>]}.'),
}


class SupervisorError(Exception):
    """Carries only a code: MODEL_OUTPUT_INVALID, MODEL_UNAVAILABLE or ROUTE_NOT_ALLOWED."""

    @property
    def code(self) -> str:
        return self.args[0]


# What each step may answer. These classes become the JSON schema the model sees, so a docstring here would reach it.
class RouterDecision(StrictModel):
    next: Literal["investigation", "remediation", "end"]


class Findings(StrictModel):
    next: Literal["investigation", "remediation", "end"]
    evidence: list[uuid.UUID] = Field(default_factory=list, max_length=5)


SCHEMAS = {ROUTER: RouterDecision, INVESTIGATION: Findings, REMEDIATION: proposal.ProposalDraft}


def parse(model: type[StrictModel], text) -> StrictModel | None:
    """The checked reply, or None. Callers raise their error outside the except block, because a pydantic message
    quotes the model's text and Python would attach it to the new error."""
    if not isinstance(text, str) or len(text) > MAX_REPLY_CHARS:
        return None
    try:
        return model.model_validate_json(text.strip(), strict=True)
    except ValidationError:
        return None


# Everything the code knows and the model must not touch. It is kept out of the graph state on purpose.
@dataclass
class RunContext:
    run_id: uuid.UUID
    incident_title: str
    incident_text: str
    budget: RunBudget
    call_status: Callable[[], object]  # asks the gateway for the status of the chosen service
    search: Callable[[str], Sequence]  # runbook search with the rights of this user
    on_routed: Callable[[str], None]   # stores the move to ROUTED
    start: str = ROUTER
    # filled in while the steps run
    route: str | None = None
    status: object | None = None
    evidence: dict = field(default_factory=dict)  # chunk id -> text, only what this run's search returned
    model_calls: int = 0


@dataclass(frozen=True)
class Outcome:
    recommendation: str            # RESTART, NO_ACTION, NO_EVIDENCE
    citations: tuple[uuid.UUID, ...]
    check: str                     # OK, NOT_PROPOSED, or why proposal.validate said no


class GraphState(TypedDict, total=False):
    next: str        # the step the model chose last
    draft: object    # ProposalDraft
    hint: tuple      # chunk ids the investigation step named; may be invented, so only passed on as data


class Supervisor:
    def __init__(self, llm: LLM, max_attempts: int = MAX_ATTEMPTS):
        if not isinstance(max_attempts, int) or not 1 <= max_attempts <= 3:
            raise ValueError("max_attempts must be 1 to 3")
        self.llm, self.max_attempts = llm, max_attempts

    def ask(self, ctx: RunContext, node: str, facts: dict, blocks: list[DataBlock]) -> StrictModel:
        """Ask the model, and once more if the reply is unusable. Every try costs tokens: the prompt is charged before
        the call, so a run that cannot pay for it never reaches the model."""
        schema = SCHEMAS[node]
        for attempt in range(1, self.max_attempts + 1):
            request = LLMRequest(node=node, instructions=INSTRUCTIONS[node], schema=schema.model_json_schema(),
                                 facts=facts, blocks=blocks, attempt=attempt)
            ctx.budget.charge_tokens(request.prompt_tokens())
            ctx.model_calls += 1
            try:
                reply = self.llm.complete(request)
            except LLMUnavailable:
                raise SupervisorError("MODEL_UNAVAILABLE") from None
            if not isinstance(reply, LLMReply):
                raise SupervisorError("MODEL_UNAVAILABLE")
            tokens = reply.output_tokens
            ctx.budget.charge_tokens(tokens if isinstance(tokens, int) and not isinstance(tokens, bool)
                                     and tokens >= 0 else MAX_REPLY_CHARS)
            parsed = parse(schema, reply.text)
            if parsed is not None:
                return parsed
        raise SupervisorError("MODEL_OUTPUT_INVALID")

    @staticmethod
    def _permitted(node: str, chosen: str) -> str:
        if chosen not in ALLOWED_NEXT[node]:
            raise SupervisorError("ROUTE_NOT_ALLOWED")
        return chosen

    @staticmethod
    def _facts(ctx: RunContext) -> dict:
        """Values that came through the gateway's output check. Before the status call there are none, so the router
        does not see the service name: at that point nobody has checked what the operator typed."""
        st = ctx.status
        if st is None:
            return {}
        return {"service": st.service, "environment": st.environment, "observed_state": st.state,
                "healthy": "true" if st.healthy else "false"}

    @staticmethod
    def _incident(ctx: RunContext) -> DataBlock:
        return DataBlock("incident", "Title: " + ctx.incident_title + "\n\n" + ctx.incident_text)

    def _chunks(self, ctx: RunContext) -> list[DataBlock]:
        return [DataBlock("runbook_chunk", text, str(cid)) for cid, text in ctx.evidence.items()]

    # The three steps. Each builder returns the function that LangGraph calls.
    def _router(self, ctx: RunContext):
        def node(state: GraphState) -> GraphState:
            ctx.budget.charge_iteration()
            decision = self.ask(ctx, ROUTER, self._facts(ctx), [self._incident(ctx)])
            chosen = self._permitted(ROUTER, decision.next)  # before anything is stored
            ctx.route = chosen
            ctx.on_routed(fake_model.ROUTE_INVESTIGATION)  # the router has one exit today
            return {"next": chosen}
        return node

    def _investigation(self, ctx: RunContext):
        def node(state: GraphState) -> GraphState:
            ctx.budget.charge_iteration()
            result = ctx.call_status()  # the gateway also counts this call
            ctx.status = status = result.output
            query = fake_model.search_query(status.service, status.environment, status.state)
            ctx.budget.charge_tokens(estimate_tokens(query))
            ctx.evidence = {h.citation.chunk_id: h.text for h in ctx.search(query)}
            findings = self.ask(ctx, INVESTIGATION, self._facts(ctx), [self._incident(ctx), *self._chunks(ctx)])
            return {"next": self._permitted(INVESTIGATION, findings.next),
                    "hint": tuple(str(c) for c in findings.evidence)}
        return node

    def _remediation(self, ctx: RunContext):
        def node(state: GraphState) -> GraphState:
            ctx.budget.charge_iteration()
            blocks = [self._incident(ctx), *self._chunks(ctx)]
            if state.get("hint"):
                blocks.append(DataBlock("model_output", "Investigation named chunks: " + ", ".join(state["hint"])))
            return {"draft": self.ask(ctx, REMEDIATION, self._facts(ctx), blocks)}
        return node

    def _edge(self, node: str):
        def choose(state: GraphState) -> str:
            return self._permitted(node, state.get("next"))
        return choose

    def build(self, ctx: RunContext):
        graph = StateGraph(GraphState)
        graph.add_node(ROUTER, self._router(ctx))
        graph.add_node(INVESTIGATION, self._investigation(ctx))
        graph.add_node(REMEDIATION, self._remediation(ctx))
        if ctx.start not in (ROUTER, INVESTIGATION):
            raise ValueError("a run starts at the router or, once routed, at the investigation")
        graph.add_edge(START, ctx.start)
        graph.add_conditional_edges(ROUTER, self._edge(ROUTER), {INVESTIGATION: INVESTIGATION})
        graph.add_conditional_edges(INVESTIGATION, self._edge(INVESTIGATION), {REMEDIATION: REMEDIATION, "end": END})
        graph.add_edge(REMEDIATION, END)
        return graph.compile()

    def run(self, ctx: RunContext) -> Outcome:
        """Run the graph and judge the draft. A draft that fails the check is not an error: it becomes "no action" for a
        healthy service and "no evidence" for a broken one. Raises BudgetExceeded, ToolError or SupervisorError."""
        final = self.build(ctx).invoke({}, {"recursion_limit": RECURSION_LIMIT, "run_name": "supervisor"})
        status = ctx.status
        if status is None:
            raise SupervisorError("MODEL_OUTPUT_INVALID")  # every path runs the status call; just in case
        fallback = fake_model.NO_ACTION if status.healthy else fake_model.NO_EVIDENCE
        draft = final.get("draft")
        if draft is None or draft.action != proposal.RESTART_ACTION:
            return Outcome(fallback, (), "NOT_PROPOSED")
        try:
            cited = proposal.validate(draft, ctx.evidence, status.service, status.healthy)
        except proposal.ProposalRejected as exc:
            return Outcome(fallback, (), exc.code)
        return Outcome(fake_model.RESTART, cited, proposal.OK)
