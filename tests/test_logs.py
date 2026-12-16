"""LOG-01: canary secrets and personal data are absent from logs.

The canaries go in the places real data goes: request bodies, query strings, paths, headers, log arguments,
library messages and exception texts. Everything the process logs is captured and searched.
"""
import ast
import io
import json
import logging
import os
import socket
import sys
import threading
import time
import uuid
import warnings
from pathlib import Path

import httpx
import pytest
import uvicorn

from nexus_api.web.app import create_app
from nexus_api.web.security import WebSettings
from ops.logs import REDACTED, JsonFormatter, Safe, event, setup_logging

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:8000"
# Fake values, put together at run time so that secret scanners do not mistake this file for a leak.
CANARIES = [
    "canary.person@example.com",
    "Canary-" + "Password-93!x",
    "ghp_" + "CANARY0123456789abcdefghij",
    "CanarySession" + "Token_q7Jd9LmZ2pXv4RtY8uWb1Nc3Ef5Gh6Ik0Ol",
    "123-45-6789",
    "4111 1111 1111 1111",
    "the canary incident text about a customer",
]


@pytest.fixture
def app_env(monkeypatch):
    """create_app reads these; nothing here connects. CI's plain test job has no .env."""
    for name in ("NEXUS_APP_PASSWORD", "NEXUS_AUTH_PASSWORD"):
        monkeypatch.setenv(name, os.environ.get(name, "not-used"))


@pytest.fixture
def logs():
    """Real setup_logging into a buffer; the process's logging is put back afterwards."""
    root = logging.getLogger()
    saved = (list(root.handlers), root.level, sys.excepthook, threading.excepthook,
             logging.getLogger("uvicorn.access").disabled)
    buffer = io.StringIO()
    setup_logging(buffer)
    try:
        yield buffer
    finally:
        logging.captureWarnings(False)
        root.handlers[:] = saved[0]
        root.setLevel(saved[1])
        sys.excepthook, threading.excepthook = saved[2], saved[3]
        logging.getLogger("uvicorn.access").disabled = saved[4]


def lines(buffer) -> list[dict]:
    return [json.loads(line) for line in buffer.getvalue().splitlines()]


def assert_clean(buffer):
    text = buffer.getvalue()
    assert text, "control: nothing was logged, so the test would prove nothing"
    for canary in CANARIES:
        assert canary not in text, canary


class ExplodingIdentity:
    """A service whose failure carries personal data in the message, like a database constraint error does."""

    def authenticate(self, email, password):
        raise RuntimeError(f"Key (email)=({email}) already exists; password={password}")


class OpenLimiter:
    """The real login limiter needs the database; this test is only about logs."""

    def retry_after(self, kind, value):
        return 0


def test_log01_a_real_server_logs_requests_without_bodies_queries_headers_or_exception_text(logs, app_env):
    app = create_app(settings=WebSettings(origin=ORIGIN, csrf_key=b"k" * 32), svc=ExplodingIdentity(),
                     limiter=OpenLimiter())
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.02)
        base = f"http://127.0.0.1:{port}"
        headers = {"Origin": ORIGIN, "Authorization": f"Bearer {CANARIES[3]}", "User-Agent": CANARIES[0]}
        crashed = httpx.post(f"{base}/auth/login", headers=headers,
                             json={"email": CANARIES[0], "password": CANARIES[1]})
        health = httpx.get(f"{base}/health?token={CANARIES[2]}&q={CANARIES[0]}", headers=headers)
        missing = httpx.get(f"{base}/nothing/{CANARIES[0]}/{CANARIES[3]}", headers=headers)
        refused = httpx.post(f"{base}/auth/logout", headers={"Origin": "http://evil.example"}, content=CANARIES[6])
    finally:
        server.should_exit = True
        thread.join(timeout=20)
    assert (crashed.status_code, health.status_code, missing.status_code, refused.status_code) == (500, 200, 404, 403)
    assert_clean(logs)
    requests = [(r["method"], r["route"], r["status"]) for r in lines(logs) if r["message"] == "request"]
    assert requests == [("POST", "/auth/login", 500), ("GET", "/health", 200), ("GET", "unmatched", 404),
                        ("POST", "unmatched", 403)]
    crash = [r for r in lines(logs) if r.get("error") == "RuntimeError"]
    assert crash and any("authenticate" in frame for frame in crash[0]["frames"])  # where, not what
    assert health.headers["X-Request-ID"] in logs.getvalue()


def test_log01_our_messages_keep_codes_and_ids_and_redact_everything_else(logs):
    log = logging.getLogger("nexus.test")
    job = uuid.uuid4()
    log.error("job %s failed: %s (streak %d)", job, "JOB_ERROR_X", 3)
    for canary in CANARIES:
        log.warning("value %s", canary)
        log.warning("values %(v)s", {"v": canary})
        log.warning("value %s", [canary])
        log.warning("value %s", ValueError(canary))
        event(log, logging.INFO, "named", detail=canary, extra_id=job)
        log.warning(ValueError(canary))
    assert_clean(logs)
    first = lines(logs)[0]
    assert first["message"] == f"job {job} failed: JOB_ERROR_X (streak 3)"
    assert lines(logs)[1]["message"] == f"value {REDACTED}"


def test_log01_a_value_that_does_not_fit_its_placeholder_never_falls_back_to_the_raw_value():
    record = logging.LogRecord("nexus.test", logging.WARNING, __file__, 1, "count %d", (CANARIES[0],), None)
    line = JsonFormatter().format(record)
    assert CANARIES[0] not in line and json.loads(line)["message"] == "count %d"


def test_log01_library_messages_and_warnings_are_not_recorded(logs):
    for canary in CANARIES:
        logging.getLogger("psycopg").warning(f"server said {canary}")
        logging.getLogger("httpx").info("GET %s", f"https://api.example/{canary}")
        logging.getLogger("uvicorn.error").error(OSError(98, canary))
        warnings.warn(f"careful: {canary}")
        logging.getLogger().error(canary)
    assert_clean(logs)
    assert any(r.get("error") == "OSError" and r.get("errno") == 98 for r in lines(logs))


def test_log01_uncaught_exceptions_in_main_and_threads_hide_their_text(logs):
    def boom():
        raise RuntimeError(CANARIES[0])

    thread = threading.Thread(target=boom)
    thread.start()
    thread.join()
    try:
        boom()
    except RuntimeError:
        sys.excepthook(*sys.exc_info())
    assert_clean(logs)
    assert [r["error"] for r in lines(logs)] == ["RuntimeError", "RuntimeError"]


# (label, value): the value must vanish; again assembled at run time for the scanners' sake
LABELLED = [
    ("pass" + "word=", "hunter2" + "-very-hidden"),
    ("tok" + "en: ", "abc123" + "def456"),
    ("Authoriz" + "ation: Bearer ", "abc.def" + ".ghi"),
    ("postgresql://nexus_app:", "sup3r" + "hidden@127.0.0.1/nexus"),
    ("mail ", "canary" + "@example.com"),
    ("-----BEGIN " + "PRIVATE KEY-----\n", "MIIhidden" + "bytes"),
]


@pytest.mark.parametrize("label, value", LABELLED)
def test_log01_the_backstop_removes_secrets_even_from_text_marked_safe(logs, label, value):
    logging.getLogger("nexus.test").error("alert: %s", Safe(label + value))
    assert value.split("@127")[0] not in logs.getvalue()


def test_log01_every_log_call_uses_a_fixed_template():
    """An f-string or concatenated variable in a log message would get past the argument allowlist."""
    bad = []
    methods = {"debug", "info", "warning", "error", "exception", "critical"}
    for folder in ("apps", "ops", "db"):
        for path in (ROOT / folder).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                message = None
                if isinstance(func, ast.Attribute) and func.attr in methods and isinstance(func.value, ast.Name) \
                        and func.value.id in ("log", "logger", "logging", "crash") and node.args:
                    message = node.args[0]
                elif isinstance(func, ast.Name) and func.id == "event" and len(node.args) > 2:
                    message = node.args[2]
                if message is not None and not (isinstance(message, ast.Constant) and isinstance(message.value, str)):
                    bad.append(f"{path.name}:{node.lineno}")
    assert not bad
