"""The only file that creates a LangSmith client. Everything that leaves goes through scrub_run_ops().

The hide_* options of the SDK cover inputs, outputs and metadata. They miss tags, error texts, attachments, run names
and streamed events, so we clean every run once more right before it is sent. tests/test_langsmith_privacy.py checks
this with the pinned SDK version; run it before you update langsmith.
"""
import functools
import inspect
import re
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Optional

from langsmith import Client, traceable, tracing_context
from langsmith.schemas import Attachment

from nexus_api.observability.langsmith.config import LangSmithSettings, TenantPolicy
from nexus_api.observability.langsmith.gate import tracing_allowed
from nexus_api.observability.langsmith.metadata import tenant_pseudonym
from nexus_api.observability.langsmith.projection import (
    CODE, ERROR_PLACEHOLDER, NAME, ProjectionError, check_backstop, project, project_metadata, safe_hook,
)

# Only these fields of a run may be sent. The SDK also adds others, for example "serialized", which can hold a model's
# settings and prompts. With a list of allowed fields, a new one in a later version cannot leak by surprise.
ALLOWED_OP_KEYS = {"id", "trace_id", "dotted_order", "parent_run_id", "run_type", "session_name", "session_id",
                   "start_time", "end_time", "name", "tags", "inputs", "outputs", "extra", "events", "attachments",
                   "error"}
_KEEP_ON_FAILURE = ("id", "trace_id", "dotted_order", "parent_run_id", "run_type", "session_name", "session_id",
                    "start_time", "end_time")


class TracedFailure(Exception):
    """The SDK sees this instead of the real exception, whose message could quote a prompt."""


def error_code(exc: BaseException) -> str:
    code = getattr(exc, "code", None)
    if isinstance(code, str) and CODE.match(code):
        return code
    return re.sub(r"(?<!^)(?=[A-Z])", "_", type(exc).__name__).upper()[:40] or ERROR_PLACEHOLDER


def _safe_events(op: dict) -> list:
    """Keep that something happened and when, for example a streamed word, but not what it was."""
    return [{"name": str(e.get("name", ""))[:40], "time": e.get("time")}
            for e in (op.get("events") or []) if isinstance(e, dict)]


def _scrub_op(op: dict) -> dict:
    op = {k: v for k, v in op.items() if k in ALLOWED_OP_KEYS}
    op["tags"] = []
    op["attachments"] = {}
    if op.get("error"):
        op["error"] = ERROR_PLACEHOLDER  # so in LangSmith every error is just "ERROR"
    name = op.get("name")
    op["name"] = name if isinstance(name, str) and NAME.match(name) else "unnamed"
    extra = op.get("extra") or {}
    op["extra"] = {"metadata": project_metadata(extra.get("metadata"))}  # drops the model's settings too
    op["events"] = _safe_events(op)
    for side in ("inputs", "outputs"):
        if op.get(side) is not None:
            op[side] = project(op[side])
    check_backstop({k: v for k, v in op.items() if k not in ("id", "trace_id", "parent_run_id", "dotted_order")})
    return op


def _minimal(op: dict) -> dict:
    kept = {k: op[k] for k in _KEEP_ON_FAILURE if k in op}
    kept.update({"name": "unnamed", "tags": [], "inputs": {"dropped": True}, "outputs": {"dropped": True},
                 "extra": {"metadata": {}}, "events": _safe_events(op), "attachments": {}})
    return kept


def scrub_run_ops(ops):
    """The SDK calls this right before sending. If cleaning one run fails, only its ids and times are sent."""
    out = []
    for op in ops:
        try:
            out.append(_scrub_op(op))
        except Exception:
            out.append(_minimal(op))
    return out


def build_client(settings: LangSmithSettings, policy: TenantPolicy) -> Client:
    if policy is TenantPolicy.OFF:
        raise ValueError("a tenant with tracing off never gets a client")
    if policy is TenantPolicy.METADATA_ONLY:
        hide_in = hide_out = (lambda data: {})  # the content stays here
    else:
        hide_in = hide_out = safe_hook(project)
    return Client(
        api_url=settings.api_url,
        api_key=settings.api_key,
        hide_inputs=hide_in,
        hide_outputs=hide_out,
        hide_metadata=safe_hook(project_metadata),
        omit_traced_runtime_info=True,
        process_buffered_run_ops=scrub_run_ops,
        run_ops_buffer_size=10,
        run_ops_buffer_timeout_ms=500,
    )


@contextmanager
def trace_run(client: Optional[Client], settings: LangSmithSettings, policy: TenantPolicy,
              tenant_id=None, agent: str = "unknown", rng=None):
    """Trace this block if the gate says yes. Otherwise nothing is sent at all."""
    allowed = client is not None and (tracing_allowed(settings, policy) if rng is None
                                      else tracing_allowed(settings, policy, rng))
    if not allowed:
        with tracing_context(enabled=False):  # wins over LANGSMITH_TRACING=true on this machine
            yield
        return
    meta = {"environment": settings.environment, "agent": agent}
    if tenant_id is not None:
        meta["tenant_pseudonym"] = tenant_pseudonym(tenant_id, settings.pseudonym_key)
    with tracing_context(enabled=True, client=client, metadata=meta):
        yield


def _reject_attachments(args, kwargs):
    for value in (*args, *kwargs.values()):
        if isinstance(value, Attachment):
            raise TypeError("attachments are never sent to LangSmith")


def traced(name: str):
    """Put this on a function to see it in LangSmith. The caller still gets the original exception, only LangSmith gets
    a replacement. A generator needs its own wrapper, because its errors only come while somebody reads it."""
    if not NAME.match(name):
        raise ValueError("trace names are lower-case words, digits, dots, dashes and underscores")

    def decorate(fn):
        if inspect.isgeneratorfunction(fn):
            @functools.wraps(fn)
            def stream_wrapper(*args, **kwargs):
                _reject_attachments(args, kwargs)
                holder = []

                def inner():
                    try:
                        yield from fn(*args, **kwargs)
                    except Exception as exc:
                        holder.append(exc)
                        raise TracedFailure(error_code(exc)) from None

                try:
                    yield from traceable(name=name)(inner)()
                except TracedFailure:
                    raise holder[0] from None
            return stream_wrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            _reject_attachments(args, kwargs)
            holder = []

            def inner(*a, **k):
                try:
                    return fn(*a, **k)
                except Exception as exc:
                    holder.append(exc)
                    raise TracedFailure(error_code(exc)) from None

            try:
                return traceable(name=name)(inner)(*args, **kwargs)
            except TracedFailure:
                raise holder[0] from None
        return wrapper
    return decorate
