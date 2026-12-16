"""Sign the hourly copies of the audit record, and check those signatures.

The signature (Ed25519) covers the whole record. Whoever checks it needs the list of trusted public keys from the owner
directly, never from the folder with the copies: a forger would simply put their own key next to the forged copy.
tools/anchor_signing_key.py makes the key pair and the trust list, which looks like this:

    {"version": 1, "keys": [{"fingerprint": "<64 hex>", "public_key": "<base64 of the 32 raw bytes>"}]}
"""
import base64
import binascii
import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# The B413 marks: bandit confuses pycryptodome, which is maintained, with the dead pyCrypto.
from Crypto.PublicKey import ECC  # nosec B413
from Crypto.Signature import eddsa  # nosec B413

from nexus_api.audit.chain import canonical

ALG = "ed25519"
FINGERPRINT = re.compile(r"^[0-9a-f]{64}\Z")
ANCHOR_KEY_ID = re.compile(r"^[0-9a-f]{16}$")
SIG = re.compile(r"^[A-Za-z0-9+/]{86}==\Z")  # 64 bytes in base64


class AnchorKeyError(Exception):
    """A key or a trust list could not be loaded. The text is only a code, never a part of the key."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def fingerprint(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()


def key_id_for(public_raw: bytes) -> str:
    return fingerprint(public_raw)[:16]


def signed_bytes(record: dict) -> bytes:
    """What gets signed: everything except the signature itself."""
    return canonical({k: v for k, v in record.items() if k != "sig"})


@dataclass(frozen=True)
class AnchorSigner:
    key_id: str
    _key: object  # the private key, left out of __repr__

    def __repr__(self) -> str:
        return f"AnchorSigner(key_id={self.key_id!r})"

    @classmethod
    def from_pem(cls, pem: bytes, passphrase: Optional[str] = None) -> "AnchorSigner":
        try:
            key = ECC.import_key(pem, passphrase=passphrase or None)
        except (ValueError, TypeError, IndexError) as exc:
            raise AnchorKeyError("SIGNING_KEY_UNREADABLE") from exc
        if key.curve != "Ed25519" or not key.has_private():
            raise AnchorKeyError("SIGNING_KEY_NOT_ED25519_PRIVATE")
        return cls(key_id_for(key.public_key().export_key(format="raw")), key)

    @classmethod
    def from_env(cls) -> Optional["AnchorSigner"]:
        """None if no key is set. A key that is set but broken is an error, not None."""
        path = os.environ.get("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE", "").strip()
        if not path:
            return None
        try:
            pem = Path(path).read_bytes()
        except OSError as exc:
            raise AnchorKeyError("SIGNING_KEY_MISSING") from exc
        return cls.from_pem(pem, os.environ.get("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE") or None)

    @property
    def public_raw(self) -> bytes:
        return self._key.public_key().export_key(format="raw")

    def trust_entry(self) -> dict:
        return {"fingerprint": fingerprint(self.public_raw), "public_key": base64.b64encode(self.public_raw).decode()}

    def sign(self, record: dict) -> dict:
        """Returns a signed copy; the record itself stays as it was."""
        signed = copy.deepcopy({k: v for k, v in record.items() if k != "sig"})
        signed.update({"signed": True, "alg": ALG, "key_id": self.key_id})
        signed["sig"] = base64.b64encode(eddsa.new(self._key, "rfc8032").sign(signed_bytes(signed))).decode()
        return signed


def load_trust_list(path) -> dict:
    """Returns {key id: public key}. One bad entry refuses the whole file, so a typo cannot quietly drop a key."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AnchorKeyError("TRUST_LIST_UNREADABLE") from exc
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("keys"), list):
        raise AnchorKeyError("TRUST_LIST_FORMAT")
    trusted = {}
    for entry in data["keys"]:
        if not isinstance(entry, dict) or not FINGERPRINT.match(str(entry.get("fingerprint", ""))):
            raise AnchorKeyError("TRUST_LIST_FORMAT")
        try:
            raw = base64.b64decode(str(entry.get("public_key", "")), validate=True)
            if len(raw) != 32:  # the import below would also take an Ed448 key, which we never use
                raise ValueError("not an Ed25519 key")
            key = eddsa.import_public_key(raw)
        except (ValueError, binascii.Error) as exc:
            raise AnchorKeyError("TRUST_LIST_KEY") from exc
        if fingerprint(raw) != entry["fingerprint"]:
            raise AnchorKeyError("TRUST_LIST_FINGERPRINT")
        trusted[key_id_for(raw)] = key
    if not trusted:
        raise AnchorKeyError("TRUST_LIST_EMPTY")
    return trusted


def check_signature(record, trusted: dict) -> Optional[str]:
    """None if a trusted key signed the record, otherwise a code that says why it is refused."""
    if not isinstance(record, dict):
        return "MALFORMED"
    if record.get("signed") is not True or "sig" not in record:
        return "UNSIGNED"
    if record.get("alg") != ALG:
        return "UNKNOWN_ALG"
    key = trusted.get(record.get("key_id")) if isinstance(record.get("key_id"), str) else None
    if key is None:
        return "UNTRUSTED_KEY"
    sig = record.get("sig")
    if not isinstance(sig, str) or not SIG.match(sig):
        return "BAD_SIGNATURE"
    try:
        eddsa.new(key, "rfc8032").verify(signed_bytes(record), base64.b64decode(sig))
    except ValueError:
        return "BAD_SIGNATURE"
    return None
