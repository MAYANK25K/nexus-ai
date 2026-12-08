"""The only metadata that may leave: a fixed set of keys, with a tenant pseudonym instead of the tenant ID."""
import hashlib
import hmac
import uuid

ALLOWED_KEYS = {"environment", "agent", "prompt_version", "tenant_pseudonym", "status", "duration_ms", "token_count"}


def tenant_pseudonym(tenant_id, key: bytes) -> str:
    """Stable label for a tenant that cannot be reversed without our secret key."""
    if not key:
        raise ValueError("pseudonym key is not configured")
    digest = hmac.new(key, str(uuid.UUID(str(tenant_id))).encode(), hashlib.sha256).hexdigest()
    return "t_" + digest[:16]
