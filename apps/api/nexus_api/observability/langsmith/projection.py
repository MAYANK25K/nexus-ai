"""Cleans data before it may leave for LangSmith.

First we keep only ids, numbers and short codes, and replace every other text by its length and a hash. Then a few
patterns look for emails, keys and card numbers in what is left. The patterns alone would miss things; they are only the
second net.
"""
import hashlib
import re
import uuid

from nexus_api.observability.langsmith.metadata import ALLOWED_KEYS

CODE = re.compile(r"^[A-Z0-9_]{1,40}$")
NAME = re.compile(r"^[a-z0-9_.\-]{1,60}$")
HASH = re.compile(r"^sha256:[0-9a-f]{12}$")  # made by digest() below, no need to hash it again
# Things that must not appear anywhere, not even in a field that is allowed.
BACKSTOP = [
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),  # email address
    re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\b\s*[:=]"),  # password=...
    re.compile(r"\b(?:sk|ls|ghp|xox[bp])[-_][A-Za-z0-9_-]{16,}"),  # API keys of common services
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),  # US social security number
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),  # card number
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
ERROR_PLACEHOLDER = "ERROR"


class ProjectionError(Exception):
    pass


def digest(text: str) -> str:
    """A short hash. It shows whether two texts were the same without showing either. It is no protection for very short
    texts, because somebody could hash all the likely ones and compare."""
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:12]


def describe_text(text: str) -> dict:
    return {"length": len(text), "hash": digest(text)}


def _safe_scalar(value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, str):
        try:
            uuid.UUID(value)
            return value
        except ValueError:
            pass
        if CODE.match(value) or HASH.match(value):
            return value
        return describe_text(value)
    raise ProjectionError(f"cannot project {type(value).__name__}")


def project(value, depth: int = 0):
    """Keep the shape, the ids, the numbers and short codes; turn every other text into length and hash.

    Two things to know: the keys of a dict are kept as text (up to 60 characters), and a short text in capitals looks
    like a code and is kept too. Do not use user text as a key."""
    if depth > 6:
        raise ProjectionError("too deep")
    if isinstance(value, dict):
        return {str(k)[:60]: project(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [project(v, depth + 1) for v in value[:50]]
    return _safe_scalar(value)


META_VALUE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")  # one word, so a sentence does not fit


def project_metadata(meta) -> dict:
    """Known keys with a number, a yes/no or one word. The rest is left out."""
    clean = {}
    for key, value in (meta or {}).items():
        if key not in ALLOWED_KEYS:
            continue
        if isinstance(value, (bool, int, float)) or (isinstance(value, str) and META_VALUE.match(value)):
            clean[key] = value
    return clean


def backstop_ok(text: str) -> bool:
    return not any(p.search(text) for p in BACKSTOP)


def check_backstop(obj) -> None:
    """Raises if a text inside obj looks like a secret or like personal data."""
    if isinstance(obj, str):
        if not backstop_ok(obj):
            raise ProjectionError("pattern backstop matched")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            check_backstop(str(k))
            check_backstop(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            check_backstop(v)


def safe_hook(fn):
    """If cleaning fails for any reason, send {"dropped": true} and not the original."""
    def hook(data):
        try:
            result = fn(data)
            check_backstop(result)
            return result
        except Exception:
            return {"dropped": True}
    return hook
