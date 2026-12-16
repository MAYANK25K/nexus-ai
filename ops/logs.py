"""Structured logs (LOG-01): one JSON object per line, with no secrets and no personal data.

Allowlist first, like the LangSmith projection:
- The message of OUR loggers ("nexus.*") is a constant template written in this code. Its arguments are kept only
  when they are numbers, booleans, UUIDs, UPPER_CASE codes, short lower-case names, or marked Safe by the caller.
  Everything else becomes "<redacted>".
- Messages of libraries are dropped entirely, because they can be built from data. Level, logger and place stay.
- Exceptions are reduced to their type and file:line:function frames. The exception text is never written.
A pattern backstop runs over every text value that is left.
"""
import json
import logging
import re
import sys
import threading
import time
import traceback
import uuid
from pathlib import PurePath

REDACTED = "<redacted>"
CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")
NAME = re.compile(r"^[a-z][a-z0-9_.\-]{0,39}$")
# Backstop: the whole secret or personal value is replaced, not only its label.
BACKSTOP = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*", re.S),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),               # email address
    re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|authorization)\b\s*[:=]\s*(?:bearer\s+)?\S+"),
    re.compile(r"(?i)\bbearer\s+\S+"),
    re.compile(r"\b(?:sk|ls|ghp|xox[bp])[-_][A-Za-z0-9_-]{16,}"),                 # common key shapes
    re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@"),                # password inside a URL
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),                                         # SSN-like
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),                                        # card-like number
]
MAX_FRAMES = 20


class Safe(str):
    """Marks a string that the CODE wrote (a route template, an alert title). Never wrap user or model text."""


def scrub(text: str) -> str:
    for pattern in BACKSTOP:
        text = pattern.sub(REDACTED, text)
    return text


def safe_value(value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Safe):
        return scrub(str(value))
    if isinstance(value, BaseException):
        return type(value).__name__
    if isinstance(value, str) and (CODE.match(value) or NAME.match(value)):
        return scrub(value)
    return REDACTED


def _ours(name: str) -> bool:
    return name == "nexus" or name.startswith("nexus.")


def _message(record: logging.LogRecord) -> str:
    if not isinstance(record.msg, str):
        return REDACTED
    args = record.args
    if not args:
        return scrub(record.msg)
    if isinstance(args, dict):
        args = {k: safe_value(v) for k, v in args.items()}
    else:
        args = tuple(safe_value(a) for a in args)
    try:
        return scrub(record.msg % args)
    except (TypeError, ValueError, KeyError):  # e.g. %d of a redacted value: keep the template, not the values
        return scrub(record.msg)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        try:
            return json.dumps(self._build(record), ensure_ascii=True)
        except Exception:  # fail closed: never fall back to the raw record
            return json.dumps({"level": record.levelname, "message": "log record could not be formatted"})

    def _build(self, record: logging.LogRecord) -> dict:
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
        out = {"ts": f"{stamp}.{int(record.msecs):03d}Z", "level": record.levelname, "logger": record.name}
        if _ours(record.name):
            out["message"] = _message(record)
            for key, value in getattr(record, "nexus_fields", {}).items():
                out.setdefault(key, safe_value(value))
        else:
            out["message"] = "library log (text not recorded)"
            out["at"] = f"{record.filename}:{record.lineno}"
            if isinstance(record.msg, BaseException):
                out["error"] = type(record.msg).__name__
                if isinstance(record.msg, OSError):
                    out["errno"] = record.msg.errno
        if record.exc_info and record.exc_info[1] is not None:
            out["error"] = type(record.exc_info[1]).__name__
            out["frames"] = [f"{PurePath(f.filename).name}:{f.lineno}:{f.name}"
                             for f in traceback.extract_tb(record.exc_info[2])][-MAX_FRAMES:]
        return out


def event(logger: logging.Logger, level: int, message: str, **fields) -> None:
    """Log one event with named fields. Field values go through the same allowlist as message arguments."""
    logger.log(level, message, extra={"nexus_fields": fields})


def setup_logging(stream=None, level: int = logging.INFO) -> logging.Handler:
    """Send every log of this process through JsonFormatter, including warnings and uncaught exceptions."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    for old in list(root.handlers):
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "nexus"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = True
    logging.getLogger("uvicorn.access").disabled = True  # it prints raw paths and queries; we log route templates
    logging.captureWarnings(True)
    crash = logging.getLogger("nexus.crash")
    sys.excepthook = lambda kind, exc, tb: crash.critical("uncaught exception", exc_info=(kind, exc, tb))
    threading.excepthook = lambda a: crash.critical("uncaught exception in a thread",
                                                    exc_info=(a.exc_type, a.exc_value, a.exc_traceback))
    return handler
