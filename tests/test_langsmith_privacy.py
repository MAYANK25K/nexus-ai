"""Step 6 checks: LS-01 to LS-04, the LangSmith privacy proof, against a fake endpoint (no account, no internet).

Every test searches the bytes that really left the application for "canary" strings: fake secrets,
personal data, incident text and document text that must never be sent.
"""
import pathlib
import re
import time
import uuid

import pytest
import langsmith
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.runnables import RunnableLambda
from langchain_core.tracers.langchain import LangChainTracer
from langsmith import traceable, tracing_context
from langsmith.schemas import Attachment

from fake_langsmith import FakeLangSmith
from nexus_api.observability.langsmith.client import (
    TracedFailure, build_client, scrub_run_ops, traced, trace_run,
)
from nexus_api.observability.langsmith.config import LangSmithSettings, TenantPolicy
from nexus_api.observability.langsmith.projection import project, safe_hook
from nexus_api.observability.langsmith.metadata import tenant_pseudonym

ROOT = pathlib.Path(__file__).resolve().parent.parent
CANARIES = [
    "CANARYSECRET-sk-live-0000111122223333",     # a fake secret
    "canary.person@example.com",                 # personal data
    "CANARYINCIDENT the VPN password of bob is hunter2",   # free incident text
    "CANARYDOCUMENT confidential salary table",  # document text
]
SETTINGS = dict(environment="ci", api_key="ls-fake-key", sampling_rate=1.0, pseudonym_key=b"test-pseudonym-key")


@pytest.fixture
def fake():
    server = FakeLangSmith()
    yield server
    server.close()


def settings_for(server, **over):
    return LangSmithSettings(api_url=server.url, **{**SETTINGS, **over})


def leaks(server):
    data = server.all_bytes()
    return [c for c in CANARIES + ["CANARYERROR", "CANARYTAG", "CANARYNAME", "CANARYATTACH", "CANARYMETA",
                                    "CANARYTOKEN"] if c.encode() in data]


def run_traced(server, fn, policy=TenantPolicy.REDACTED_CONTENT, tenant=None, **settings_over):
    s = settings_for(server, **settings_over)
    client = build_client(s, policy)
    try:
        with trace_run(client, s, policy, tenant_id=tenant, agent="triage"):
            result = fn()
        client.flush()
        server.wait_for_runs()
    finally:
        client.cleanup()
    return result


def test_ls_01_canaries_never_leave_through_the_normal_path(fake):
    tenant = uuid.uuid4()

    @traced("triage.step")
    def step(text, doc, secret):
        return {"answer": text + doc, "note": secret, "ticket_id": str(uuid.uuid4()), "status": "DONE"}

    run_traced(fake, lambda: step(CANARIES[2], CANARIES[3], CANARIES[0] + CANARIES[1]), tenant=tenant)
    assert fake.run_requests(), "nothing was sent, so this test proved nothing"
    assert leaks(fake) == []
    assert str(tenant).encode() not in fake.all_bytes(), "the raw tenant ID must not leave; only the pseudonym"
    assert tenant_pseudonym(tenant, SETTINGS["pseudonym_key"]).encode() in fake.all_bytes()


def test_ls_01_errors_are_sent_as_codes_but_the_caller_still_gets_the_real_exception(fake):
    @traced("triage.fail")
    def step(text):
        raise ValueError("CANARYERROR " + text)

    def attempt():
        with pytest.raises(ValueError, match="CANARYERROR"):  # the application sees the real error
            step(CANARIES[2])

    run_traced(fake, attempt)
    assert fake.run_requests()
    assert leaks(fake) == []
    assert b"VALUE_ERROR" in fake.all_bytes() or b'"ERROR"' in fake.all_bytes()


def test_ls_01_even_code_that_bypasses_our_decorator_is_cleaned_by_the_last_line_of_defence(fake):
    # Plain langsmith.traceable with tags, a bad name, an attachment, an error and metadata: the SDK hooks miss
    # tags, errors and attachments (the spike finding); scrub_run_ops must catch them.
    s = settings_for(fake)
    client = build_client(s, TenantPolicy.REDACTED_CONTENT)

    @traceable(client=client, name="CANARYNAME with spaces", tags=["CANARYTAG"], metadata={"note": "CANARYMETA"})
    def sloppy(text, attachment: Attachment):
        raise RuntimeError("CANARYERROR " + text)

    with tracing_context(enabled=True, client=client, tags=["CANARYTAG"], metadata={"x": "CANARYMETA"}):
        with pytest.raises(RuntimeError):
            sloppy(CANARIES[2], Attachment(mime_type="text/plain", data=b"CANARYATTACH bytes"))
    client.flush()
    fake.wait_for_runs()
    client.cleanup()
    assert fake.run_requests()
    assert leaks(fake) == []


def test_ls_01_langchain_path_errors_and_content_do_not_leak(fake):
    s = settings_for(fake)
    client = build_client(s, TenantPolicy.REDACTED_CONTENT)

    def boom(x):
        raise RuntimeError("CANARYERROR " + x)

    chain = RunnableLambda(boom)
    with pytest.raises(RuntimeError):
        chain.invoke(CANARIES[2], config={"callbacks": [LangChainTracer(client=client)], "tags": ["CANARYTAG"],
                                          "metadata": {"k": "CANARYMETA"}})
    client.flush()
    fake.wait_for_runs()
    client.cleanup()
    assert fake.run_requests()
    assert leaks(fake) == []


def test_ls_01_prompt_templates_and_model_settings_do_not_leak_through_the_serialized_field(fake):
    # LangChain adds a "serialized" description of every component (prompt text, settings). It must not be sent.
    s = settings_for(fake)
    client = build_client(s, TenantPolicy.REDACTED_CONTENT)
    prompt = ChatPromptTemplate.from_template("CANARYDOCUMENT internal instructions about {topic}")
    prompt.invoke({"topic": "x"}, config={"callbacks": [LangChainTracer(client=client)]})
    client.flush()
    fake.wait_for_runs()
    client.cleanup()
    assert fake.run_requests()
    assert leaks(fake) == []



def _trace_with_serialized_canary(client):
    """Drive the tracer the way LangChain does, with a canary INSIDE the serialized component description."""
    tracer = LangChainTracer(client=client)
    run_id = uuid.uuid4()
    serialized = {"lc": 1, "type": "constructor", "id": ["x", "Prompt"], "name": "prompt",
                  "kwargs": {"template": "CANARYSERIAL internal instructions", "api_key": "CANARYSERIAL-key"}}
    tracer.on_chain_start(serialized, {"topic": "x"}, run_id=run_id, name="prompt")
    tracer.on_chain_end({"out": "y"}, run_id=run_id)
    client.flush()


def test_ls_01_tripwire_the_pinned_sdk_does_not_send_serialized_at_all(fake):
    # Found in Phase 2b: with the pinned versions the tracer never puts "serialized" on the wire, so an end-to-end
    # canary cannot prove our filter. If an upgrade starts sending it, this fails: then re-check the scrub below.
    raw = langsmith.Client(api_url=fake.url, api_key="ls-fake-key")
    _trace_with_serialized_canary(raw)
    fake.wait_for_runs()
    raw.cleanup()
    assert fake.run_requests()
    assert b"CANARYSERIAL" not in fake.all_bytes(), "the SDK now sends serialized; check scrub_run_ops still drops it"


def test_ls_01_run_op_scrub_drops_serialized_and_invocation_params_with_their_content():
    import json
    from nexus_api.observability.langsmith.client import scrub_run_ops
    op = {"id": str(uuid.uuid4()), "trace_id": str(uuid.uuid4()), "dotted_order": "x", "run_type": "chain",
          "name": "prompt", "inputs": {"topic": "x"}, "outputs": None,
          "serialized": {"kwargs": {"template": "CANARYSERIAL internal instructions", "api_key": "CANARYSERIAL"}},
          "extra": {"invocation_params": {"system": "CANARYSERIAL"}, "metadata": {}}}
    sent = json.dumps(scrub_run_ops([op]), default=str)
    assert "CANARYSERIAL" not in sent
    assert '"serialized"' not in sent

def test_ls_01_metadata_only_level_sends_no_content_at_all(fake):
    @traced("triage.step")
    def step(text):
        return {"answer": text}

    run_traced(fake, lambda: step(CANARIES[2]), policy=TenantPolicy.METADATA_ONLY)
    assert fake.run_requests()
    assert leaks(fake) == []
    assert b"triage.step" in fake.all_bytes()  # timings and names still arrive


def test_ls_02_tracing_is_off_by_default_and_for_opted_out_tenants(fake):
    @traced("triage.step")
    def step(text):
        return text

    s = settings_for(fake)
    # opted-out tenant: not even a client exists, and nothing is sent
    with pytest.raises(ValueError):
        build_client(s, TenantPolicy.OFF)
    live = build_client(s, TenantPolicy.REDACTED_CONTENT)
    assert fake.requests == [], "an opted-out tenant has no client, so nothing at all is sent for it"
    cases = [
        (live, s, TenantPolicy.OFF),                                             # tenant policy off
        (live, settings_for(fake, environment="production"), TenantPolicy.REDACTED_CONTENT),
        (live, settings_for(fake, environment="local"), TenantPolicy.REDACTED_CONTENT),
        (live, settings_for(fake, api_key=""), TenantPolicy.REDACTED_CONTENT),   # no key
        (live, settings_for(fake, sampling_rate=0.0), TenantPolicy.REDACTED_CONTENT),
        (None, s, TenantPolicy.REDACTED_CONTENT),                                # no client
    ]
    for client, settings, policy in cases:
        with trace_run(client, settings, policy, agent="triage"):
            step(CANARIES[2])
    step(CANARIES[2])  # and outside any trace_run block
    live.flush()
    time.sleep(1.0)
    live.cleanup()
    # The SDK may ask the server for its settings (a bodiless GET /info) when a client exists. No run data may be sent.
    assert fake.run_requests() == [], "no run may be sent when tracing is off"
    assert all(r[0] == "GET" and r[3] == b"" for r in fake.requests), "only a bodiless handshake is allowed"
    assert LangSmithSettings.from_env().sampling_rate == 0.0


def test_ls_03_redaction_failure_drops_the_payload(fake):
    class Unprojectable:
        def __repr__(self):
            return CANARIES[3]

    assert safe_hook(project)({"doc": Unprojectable()}) == {"dropped": True}
    poisoned = {"id": "1", "name": "x", "inputs": {"a": Unprojectable()}, "outputs": {"b": CANARIES[1] + "?"}}
    scrubbed = scrub_run_ops([poisoned])[0]
    assert scrubbed["inputs"] == {"dropped": True} and scrubbed["outputs"] == {"dropped": True}

    @traced("triage.step")
    def step(thing):
        return "CANARYDOCUMENT"

    run_traced(fake, lambda: step(Unprojectable()))
    assert fake.run_requests()
    assert leaks(fake) == []
    assert b"dropped" in fake.all_bytes()


def test_ls_04_streamed_tokens_do_not_leak_including_run_events(fake):
    tokens = ["CANARYTOKEN-alpha ", "CANARYTOKEN-bravo ", "bob@example.com "]

    @traced("triage.stream")
    def stream():
        yield from tokens

    s = settings_for(fake)
    client = build_client(s, TenantPolicy.REDACTED_CONTENT)
    model = GenericFakeChatModel(messages=iter([AIMessage(content="CANARYTOKEN streamed through langchain")]))

    def work():
        assert list(stream()) == tokens  # the caller still gets every token
        list(model.stream(CANARIES[2], config={"callbacks": [LangChainTracer(client=client)]}))

    with trace_run(client, s, TenantPolicy.REDACTED_CONTENT, agent="triage"):
        work()
    client.flush()
    fake.wait_for_runs()
    client.cleanup()
    data = fake.all_bytes()
    assert fake.run_requests()
    assert leaks(fake) == []
    assert b"bob@example.com" not in data
    assert b"new_token" in data, "events should still show that tokens were produced, without their text"


def test_failed_sends_never_break_the_request():
    server = FakeLangSmith(runs_status=500)
    try:
        @traced("triage.step")
        def step(text):
            return "result"

        assert run_traced(server, lambda: step(CANARIES[2])) == "result"
    finally:
        server.close()


def test_attachments_are_refused_before_tracing():
    @traced("triage.step")
    def step(a):
        return "x"

    with pytest.raises(TypeError, match="attachments"):
        step(Attachment(mime_type="text/plain", data=b"CANARYATTACH"))


def test_trace_names_must_be_plain():
    with pytest.raises(ValueError):
        traced("Bad Name With Spaces")


def test_the_pinned_sdk_is_above_the_security_floor():
    # Floor from docs/LANGSMITH_INTEGRATION.md (CVE-2026-41182 and CVE-2026-45134 fixes).
    assert tuple(int(x) for x in langsmith.__version__.split(".")[:3]) >= (0, 8, 18)
    assert langsmith.__version__ == "0.16.12"  # moved from 0.16.8 for D-22 (orjson -> meteorjson); this file re-proves the spike


def test_only_the_observability_module_touches_the_langsmith_sdk():
    allowed = "apps/api/nexus_api/observability/langsmith/"
    offenders = []
    for path in ROOT.rglob("*.py"):
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith((".venv/", ".claude/", "evidence/", ".git/", "node_modules/", allowed, "tests/")):
            continue
        if re.search(r"^\s*(from|import)\s+langsmith\b", path.read_text(encoding="utf-8"), re.M):
            offenders.append(rel)
    assert not offenders, f"only {allowed} may import langsmith: {offenders}"
