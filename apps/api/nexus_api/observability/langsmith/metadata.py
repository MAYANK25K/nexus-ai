"""The few facts about a run that may be sent, and a label that stands for the tenant."""
import hashlib
import hmac
import uuid

ALLOWED_KEYS = {"environment", "agent", "prompt_version", "tenant_pseudonym", "status", "duration_ms", "token_count"}


def tenant_pseudonym(tenant_id, key: bytes) -> str:
    """The same label for the same tenant every time. Without our key nobody can find out which tenant it is, not even
    by trying a list of known ids."""
    if not key:
        raise ValueError("pseudonym key is not configured")
    digest = hmac.new(key, str(uuid.UUID(str(tenant_id))).encode(), hashlib.sha256).hexdigest()
    return "t_" + digest[:16]
