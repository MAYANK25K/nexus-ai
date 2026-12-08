"""What may leave the application (layers 3, 5 and 6 of docs/LANGSMITH_INTEGRATION.md).

Allowlist first: only named fields survive, and only IDs, numbers, booleans and short codes.
Then a pattern backstop looks for secrets and personal data in whatever is left.
If anything raises, the caller drops the payload completely (fail closed).
"""
import hashlib
import re
import uuid

from nexus_api.observability.langsmith.metadata import ALLOWED_KEYS

CODE = re.compile(r"^[A-Z0-9_]{1,40}$")
NAME = re.compile(r"^[a-z0-9_.\-]{1,60}$")
HASH = re.compile(r"^sha256:[0-9a-f]{12}$")  # our own fingerprints pass through unchanged
# Backstop patterns: things that must never appear, even inside an allowed field.
BACKSTOP = [
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),            # email address
    re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\b\s*[:=]"),  # key=value secrets
    re.compile(r"\b(?:sk|ls|ghp|xox[bp])[-_][A-Za-z0-9_-]{16,}"),              # common key shapes
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),                                      # SSN-like
    re.compile(r"\b(?:\d[ -]?){13,19}\b"),                                     # card-like number
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
ERROR_PLACEHOLDER = "ERROR"


class ProjectionError(Exception):
    pass


def digest(text: str) -> str:
    """A short fingerprint: lets us tell two texts apart without revealing either."""
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()[:12]


def describe_text(text: str) -> dict:
    """Replace free text by its length and fingerprint."""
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
        return describe_text(value)  # free text never leaves
    raise ProjectionError(f"cannot project {type(value).__name__}")


def project(value, depth: int = 0):
    """Allowlist projection of inputs and outputs: structure and IDs and codes stay, free text becomes length+hash."""
    if depth > 6:
        raise ProjectionError("too deep")
    if isinstance(value, dict):
        return {str(k)[:60]: project(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [project(v, depth + 1) for v in value[:50]]
    return _safe_scalar(value)


META_VALUE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")  # a word, a version or a pseudonym, never a sentence


def project_metadata(meta) -> dict:
    """Only allowlisted keys; values must be numbers, booleans or one short token. Anything else is left out."""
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
    """Raise if any string inside obj matches a secret or personal-data pattern."""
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
    """Wrap a projection so that ANY failure drops the payload instead of sending it (LS-03)."""
    def hook(data):
        try:
            result = fn(data)
            check_backstop(result)
            return result
        except Exception:
            return {"dropped": True}
    return hook
