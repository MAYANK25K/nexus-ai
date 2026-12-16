"""The supervisor (Phase 4 MVP, decision D-33): a LangGraph graph router -> investigation -> remediation behind the
controls of the slice. It replaces the fixed fake model; the default LLM is still the deterministic fake.

What the model decides, and what it never decides:
- The router picks the next node; the investigation agent says whether remediation should look at it and which
  chunks it thinks are relevant; the remediation agent drafts `service.restart` or `none` with citations.
- Identity, tenant, permissions, the target (service and environment), the tool arguments, the risk, the allowed next
  nodes and the evidence set are held by the CODE in RunContext, which is not part of the graph state and is never
  written from model output (AI-10, T19). The graph state holds only parsed, schema-checked model decisions.
- Routing is limited to known nodes (the reply schema) AND to the permitted edges of ALLOWED_NEXT (checked in the
  node before anything is written, and again by the edge with a path map of exactly the permitted nodes).
- Tools are called only through the ToolGateway (agent allowlist AND user permission, strict arguments and output,
  limits, audit). The model never names a tool call: the investigation node always makes the one status call with the
  IT Operator's target.
- Every model reply is parsed into a strict pydantic schema (unknown fields refused, no coercion, size cap). A bad
  reply gets ONE more attempt (MAX_ATTEMPTS = 2); then the run fails safe with MODEL_OUTPUT_INVALID (AI-12).
- ONE RunBudget for the whole run: one iteration per node, every gateway call, and the tokens of every attempt
  (the prompt estimate before the call, the reply after it). Over a cap, BudgetExceeded leaves the graph at once.
- A restart draft becomes a RESTART recommendation only through proposal.validate, with evidence retrieved in this run
  (AI-13). A rejected draft becomes NO_EVIDENCE (or NO_ACTION for a healthy service), with the rejection code audited.
- Untrusted text (incident, chunks, earlier model output) is passed only as delimited data blocks (llm.py).

Graph state is not persisted: the graph runs inside one request and its durable result is the workflow_runs row (with
the budget spent so far). No checkpointer is used, so nothing here touches the checkpoint store (D-01).
"""
import os

# Must be set BEFORE langgraph is imported (also done in checkpoint_gateway.py): whichever module imports langgraph
# first decides strict checkpoint deserialization for the whole process.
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
NODES = (ROUTER, INVESTIGATION, REMEDIATION)
# Permitted edges. Code, not configuration, and never read from state.
ALLOWED_NEXT: Mapping[str, frozenset[str]] = MappingProxyType({
    ROUTER: frozenset({INVESTIGATION}),
    INVESTIGATION: frozenset({REMEDIATION, "end"}),
})
MAX_ATTEMPTS = 2
RECURSION_LIMIT = 8  # the graph is a chain of three nodes; this is a second stop on top of the iteration budget

INSTRUCTIONS = {
    ROUTER: ("You are the router of an IT operations platform. Read the incident and choose the next agent. "
             "Known agents: investigation (checks the service and the runbooks), remediation. "
             'Reply {"next": "<agent>"}.'),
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
    """A stable code: MODEL_OUTPUT_INVALID, MODEL_UNAVAILABLE or ROUTE_NOT_ALLOWED."""

    @property
    def code(self) -> str:
        return self.args[0]


# ---- reply schemas (strict: unknown fields refused, nothing coerced) ---------------------------------------------
class RouterDecision(StrictModel):
    next: Literal["investigation", "remediation", "end"]


class Findings(StrictModel):
    next: Literal["investigation", "remediation", "end"]
    evidence: list[uuid.UUID] = Field(default_factory=list, max_length=5)


SCHEMAS = {ROUTER: RouterDecision, INVESTIGATION: Findings, REMEDIATION: proposal.ProposalDraft}


def parse(model: type[StrictModel], text) -> StrictModel | None:
    """The reply as `model`, or None. Outside any except block, so no pydantic message (which quotes the reply) is
    chained onto an error."""
    if not isinstance(text, str) or len(text) > MAX_REPLY_CHARS:
        return None
    try:
        return model.model_validate_json(text.strip(), strict=True)
    except ValidationError:
        return None


# ---- trusted run context (never model-writable) ----------------------------------------------------------------
@dataclass
class RunContext:
    run_id: uuid.UUID
    service: str                       # the IT Operator's choice, checked again by the tool's strict arguments
    environment: str
    incident_title: str
    incident_text: str
    budget: RunBudget
    call_status: Callable[[], object]  # one service.status call through the gateway (agent, user, target bound)
    search: Callable[[str], Sequence]  # retrieval as this user (department isolation, APPROVED only)
    on_routed: Callable[[str], None]   # persists REPORTED -> ROUTED (audited)
    start: str = ROUTER
    # filled by the code as the nodes run
    route: str | None = None
    status: object | None = None
    evidence: dict = field(default_factory=dict)  # chunk id -> text, from THIS run's retrieval only
    model_calls: int = 0


@dataclass(frozen=True)
class Outcome:
    recommendation: str            # RESTART, NO_ACTION, NO_EVIDENCE
    citations: tuple[uuid.UUID, ...]
    check: str                     # OK, or the proposal.validate code, or NOT_PROPOSED


class GraphState(TypedDict, total=False):
    next: str        # the last routing decision (schema-checked; permitted-edge-checked by the code)
    draft: object    # ProposalDraft
    hint: tuple      # chunk ids the investigation agent named (untrusted, passed on as data only)


# ---- the supervisor -----------------------------------------------------------------------------------------------
class Supervisor:
    def __init__(self, llm: LLM, max_attempts: int = MAX_ATTEMPTS):
        if not isinstance(max_attempts, int) or not 1 <= max_attempts <= 3:
            raise ValueError("max_attempts must be 1 to 3")
        self.llm, self.max_attempts = llm, max_attempts

    def ask(self, ctx: RunContext, node: str, facts: dict, blocks: list[DataBlock]) -> StrictModel:
        """One model step with bounded retry. Tokens are charged before (prompt) and after (reply) each attempt."""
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
        """Only values the gateway's strict output model has checked. Before the status call there are none (the
        operator's raw request is not shown to a model before the tool's strict arguments have checked it)."""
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

    # nodes ------------------------------------------------------------------------------------------------------
    def _router(self, ctx: RunContext):
        def node(state: GraphState) -> GraphState:
            ctx.budget.charge_iteration()
            decision = self.ask(ctx, ROUTER, self._facts(ctx), [self._incident(ctx)])
            chosen = self._permitted(ROUTER, decision.next)  # checked BEFORE the route is written
            ctx.route = chosen
            ctx.on_routed(fake_model.ROUTE_INVESTIGATION)  # the only permitted route from the router
            return {"next": chosen}
        return node

    def _investigation(self, ctx: RunContext):
        def node(state: GraphState) -> GraphState:
            ctx.budget.charge_iteration()
            result = ctx.call_status()  # through the gateway; the run's budget is charged there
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
        """Raises BudgetExceeded, ToolError (from the gateway) or SupervisorError; otherwise the checked outcome."""
        final = self.build(ctx).invoke({}, {"recursion_limit": RECURSION_LIMIT, "run_name": "supervisor"})
        status = ctx.status
        if status is None:
            raise SupervisorError("MODEL_OUTPUT_INVALID")  # cannot happen with the fixed edges; fail safe anyway
        fallback = fake_model.NO_ACTION if status.healthy else fake_model.NO_EVIDENCE
        draft = final.get("draft")
        if draft is None or draft.action != proposal.RESTART_ACTION:
            return Outcome(fallback, (), "NOT_PROPOSED")
        try:
            cited = proposal.validate(draft, ctx.evidence, status.service, status.healthy)
        except proposal.ProposalRejected as exc:
            return Outcome(fallback, (), exc.code)
        return Outcome(fake_model.RESTART, cited, proposal.OK)
