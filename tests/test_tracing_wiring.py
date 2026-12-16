"""Tracing wired into the real supervisor (decision D-37): LS-01, LS-02 and LS-03 hold for a real run.

The supervisor graph runs with a fake LangSmith server that records every byte; no account and no internet.
"""
import time
import uuid

import pytest
from langchain_core.runnables import RunnableLambda
from langchain_core.tracers.langchain import wait_for_all_tracers
from langsmith import run_trees
from langsmith import utils as langsmith_utils

from fake_langsmith import FakeLangSmith
from nexus_api.observability.langsmith.config import LangSmithSettings, TenantPolicy
from nexus_api.observability.langsmith.runtime import Tracer, tracer_from_env
from nexus_api.workflow.llm import RuleBasedFakeLLM
from test_supervisor import SUPPORT, Run, hit

# assembled at run time so that secret scanners do not mistake this file for a leak
CANARIES = ["CANARYINCIDENT the VPN password of bob is " + "hunter2", "canary.person" + "@example.com",
            "CANARYDOCUMENT confidential salary table"]


@pytest.fixture
def fake():
    server = FakeLangSmith()
    yield server
    server.close()


def settings(server, **over):
    base = dict(environment="ci", api_url=server.url, api_key="ls-fake-key", sampling_rate=1.0,
                pseudonym_key=b"test-pseudonym-key")
    return LangSmithSettings(**{**base, **over})


def flush_everything():
    wait_for_all_tracers()
    run_trees.get_cached_client().flush()
    time.sleep(1.0)


def supervise(tracer, tenant):
    run = Run(text=CANARIES[0] + " " + CANARIES[1], hits=[hit(SUPPORT + " " + CANARIES[2])])
    with tracer.run(tenant, "supervisor"):
        outcome = run.run(RuleBasedFakeLLM())
    assert outcome.recommendation == "RESTART"  # tracing never changes what the run does
    if tracer.client is not None:
        tracer.client.flush()


def test_a_traced_supervisor_run_sends_its_steps_and_none_of_the_text(fake):
    tenant = uuid.uuid4()
    tracer = Tracer(settings(fake), TenantPolicy.REDACTED_CONTENT)
    supervise(tracer, tenant)
    fake.wait_for_runs()
    tracer.client.cleanup()
    sent = fake.all_bytes()
    for name in (b"supervisor", b"router", b"investigation", b"remediation"):
        assert name in sent, name
    for canary in CANARIES + ["payments-api is", str(tenant)]:
        assert canary.encode() not in sent, canary


@pytest.mark.parametrize("policy, over", [
    (TenantPolicy.OFF, {}), (TenantPolicy.REDACTED_CONTENT, {"environment": "local"}),
    (TenantPolicy.REDACTED_CONTENT, {"environment": "production"}), (TenantPolicy.REDACTED_CONTENT, {"api_key": ""}),
    (TenantPolicy.REDACTED_CONTENT, {"sampling_rate": 0.0}), (TenantPolicy.REDACTED_CONTENT, {"pseudonym_key": b""}),
])
def test_when_the_gate_says_no_nothing_is_sent_even_if_the_machine_has_tracing_switched_on(
        fake, monkeypatch, policy, over):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGSMITH_ENDPOINT", fake.url)
    monkeypatch.setenv("LANGSMITH_API_KEY", "ls-fake-key")
    langsmith_utils.get_env_var.cache_clear()
    monkeypatch.setattr(run_trees, "_CLIENT", None)  # the SDK keeps one global client; this test needs a fresh one
    try:
        supervise(Tracer(settings(fake, **over), policy), uuid.uuid4())
        flush_everything()  # sending happens in the background: wait before claiming that nothing was sent
        assert fake.run_requests() == []
        RunnableLambda(lambda x: x).invoke("control")  # outside our gate the global switch does send
        fake.wait_for_runs()
        assert fake.run_requests(), "control failed: the global switch sends nothing, so this test proves nothing"
    finally:
        monkeypatch.undo()
        langsmith_utils.get_env_var.cache_clear()


def test_tracing_is_off_unless_every_setting_asks_for_it_and_a_typo_keeps_it_off(monkeypatch):
    for name in ("NEXUS_LANGSMITH_POLICY", "NEXUS_LANGSMITH_SAMPLING", "NEXUS_LANGSMITH_API_KEY", "NEXUS_ENV"):
        monkeypatch.delenv(name, raising=False)
    assert tracer_from_env().client is None
    monkeypatch.setenv("NEXUS_ENV", "staging")
    monkeypatch.setenv("NEXUS_LANGSMITH_API_KEY", "ls-fake-key")
    monkeypatch.setenv("NEXUS_LANGSMITH_SAMPLING", "1.0")
    monkeypatch.setenv("NEXUS_LANGSMITH_PSEUDONYM_KEY", "p" * 32)
    assert tracer_from_env().client is None  # no policy chosen
    monkeypatch.setenv("NEXUS_LANGSMITH_POLICY", "everything")
    assert tracer_from_env().client is None
    monkeypatch.setenv("NEXUS_LANGSMITH_POLICY", "metadata_only")
    on = tracer_from_env()
    assert on.client is not None and on.policy is TenantPolicy.METADATA_ONLY
    on.client.cleanup()
    monkeypatch.setenv("NEXUS_LANGSMITH_SAMPLING", "a lot")
    assert tracer_from_env().client is None
