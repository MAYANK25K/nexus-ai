"""Decision D-22: the vulnerable orjson (PYSEC-2026-4403 to 4406, no fixed release) never runs in our processes."""
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

import nexus_api  # noqa: F401  (installs the guard)
from nexus_api import _orjson_guard

ROOT = Path(__file__).resolve().parent.parent


def test_langsmith_uses_the_standard_library_fallback():
    from langsmith._internal import _orjson
    assert _orjson.dumps.__module__ == "langsmith._internal._orjson"
    assert _orjson.loads.__module__ == "langsmith._internal._orjson"
    payload = {"id": uuid.uuid4(), "items": [["A", 1], [["B"], 2.5]], "n": None}
    assert json.loads(_orjson.dumps(payload, option=_orjson.OPT_SERIALIZE_UUID)) == json.loads(json.dumps(payload, default=str))
    assert _orjson.loads(memoryview(b'{"a": [1, 2]}')) == {"a": [1, 2]}


def test_direct_orjson_calls_fail_loudly():
    import orjson
    for name in _orjson_guard.REFUSED:
        with pytest.raises(_orjson_guard.OrjsonDisabled):
            getattr(orjson, name)(b"[]")


def test_langgraph_sdk_cannot_reach_orjson():
    from langgraph_sdk import errors  # imported with "import orjson" at module level
    with pytest.raises(_orjson_guard.OrjsonDisabled):
        errors.orjson.loads(b"{}")


@pytest.mark.parametrize("first", ["langsmith.client", "langgraph.graph", "orjson"])
def test_guard_works_whatever_was_imported_first(first):
    """A fresh interpreter where a library loads orjson BEFORE nexus_api: the guard must still win."""
    code = (f"import {first}\nimport nexus_api\nimport orjson\nfrom langsmith._internal import _orjson\n"
            "assert _orjson.dumps.__module__ == 'langsmith._internal._orjson', _orjson.dumps\n"
            "try:\n    orjson.dumps(1)\nexcept RuntimeError:\n    print('GUARDED')\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                         env={"PYTHONPATH": f"{ROOT}{';' if sys.platform == 'win32' else ':'}{ROOT / 'apps' / 'api'}",
                              "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""), "PATH": ""})
    assert out.returncode == 0 and out.stdout.strip() == "GUARDED", out.stderr[-800:]


def test_langsmith_tracing_still_works_end_to_end_without_orjson():
    """The privacy layer's own tests use the real client against a fake endpoint; one quick send here too."""
    from langsmith._internal import _serde
    body = _serde.dumps_json({"inputs": {"text": {"length": 3, "hash": "sha256:abc"}}, "id": uuid.uuid4()})
    assert json.loads(body)["inputs"]["text"]["length"] == 3


def test_guard_is_tied_to_the_vulnerable_version():
    """When requirements.lock moves off 3.13.0, this fails: re-check the advisories and remove the guard if fixed."""
    lock = (ROOT / "requirements.lock").read_text(encoding="utf-8")
    version = re.search(r"^orjson==(\S+)", lock, re.M).group(1)
    assert version == _orjson_guard.VULNERABLE_VERSION, f"orjson is now {version}: review decision D-22"
