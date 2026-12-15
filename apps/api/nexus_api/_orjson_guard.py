"""Keep orjson's vulnerable code from running in our processes (decision D-22).

orjson 3.13.0 has four advisories with no fixed release (PYSEC-2026-4403 to 4406: key hash collisions and a
use-after-free in loads, two heap overflows in dumps). We never import orjson ourselves, but our dependencies do:
- langsmith has its own standard-library json fallback, used when orjson cannot be imported. We load langsmith's
  json shim with orjson hidden, so tracing runs on the standard library.
- langgraph_sdk (the remote-graph client) and langgraph.store.postgres call orjson directly. We do not use either.
  Their calls are replaced by a function that raises, so a future use fails loudly instead of running the bug.

Installed by nexus_api/__init__.py, so it runs before any of our modules. tests/test_orjson_guard.py proves it.
Remove this module (and any pip-audit exception for these IDs) once a fixed orjson is in requirements.lock.
"""
import importlib
import sys

ADVISORIES = ("PYSEC-2026-4403", "PYSEC-2026-4404", "PYSEC-2026-4405", "PYSEC-2026-4406")
VULNERABLE_VERSION = "3.13.0"
REFUSED = ("dumps", "loads")


class OrjsonDisabled(RuntimeError):
    pass


def _refuse(*args, **kwargs):
    raise OrjsonDisabled("orjson is disabled: " + ", ".join(ADVISORIES) + " have no fixed release (decision D-22)")


def _load_langsmith_shim_without_orjson() -> None:
    real = sys.modules.get("orjson")
    sys.modules["orjson"] = None  # makes "import orjson" raise ImportError, so langsmith takes its json fallback
    try:
        shim = sys.modules.get("langsmith._internal._orjson")
        if shim is None:
            importlib.import_module("langsmith._internal._orjson")
        else:
            importlib.reload(shim)  # already loaded with orjson: same module object, so every user sees the fallback
    finally:
        if real is None:
            del sys.modules["orjson"]
        else:
            sys.modules["orjson"] = real


def install() -> None:
    _load_langsmith_shim_without_orjson()
    try:
        import orjson
    except ImportError:
        return  # nothing to disarm
    for name in REFUSED:
        setattr(orjson, name, _refuse)
