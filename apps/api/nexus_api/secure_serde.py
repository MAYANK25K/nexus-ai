"""Rules for what may be stored in a checkpoint (decisions D-01 and D-21).

Two protections, both needed:
1. RequireEncryption: the stock encrypted serializer happily loads data that is NOT encrypted,
   so someone who can write to the table could plant a forged value. This wrapper refuses it.
2. validate_state: encryption does not hide plain strings, numbers or metadata (the saver stores
   those as readable JSON). So the state may hold only IDs and short codes, never free text.
"""
import re
import uuid

from langgraph.checkpoint.serde.encrypted import EncryptedSerializer

CODE = re.compile(r"^[A-Z0-9_]{1,40}$")


class StateRejected(ValueError):
    """The state contains something other than IDs and codes."""


class RequireEncryption(EncryptedSerializer):
    def loads_typed(self, data):
        # Encrypted values carry a "+" marker in their type name (for example "msgpack+aes").
        if "+" not in data[0]:
            raise ValueError("unencrypted checkpoint data rejected")
        return super().loads_typed(data)


def build_serializer(key: bytes) -> RequireEncryption:
    base = EncryptedSerializer.from_pycryptodome_aes(key=key)
    return RequireEncryption(base.cipher, base.serde)


def _is_id(value: str) -> bool:
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


def validate_state(values: dict) -> None:
    """Allow only: None, bool, int, UUID strings, short UPPER_CASE codes, and lists/dicts of those."""
    def check(v, path):
        if v is None or isinstance(v, (bool, int)):
            return
        if isinstance(v, str) and (_is_id(v) or CODE.match(v)):
            return
        if isinstance(v, (list, tuple)):
            for i, item in enumerate(v):
                check(item, f"{path}[{i}]")
            return
        if isinstance(v, dict):
            for k, item in v.items():
                if not isinstance(k, str) or not CODE.match(k.upper()):
                    raise StateRejected(f"{path}: bad key {k!r}")
                check(item, f"{path}.{k}")
            return
        raise StateRejected(f"{path}: only IDs and codes may be saved, got {type(v).__name__}")

    for name, value in values.items():
        check(value, name)
