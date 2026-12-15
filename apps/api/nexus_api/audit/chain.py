"""Tamper-evident audit log (decision D-02; AUD-01 to 06, 10).

Two chains over the same events:
- event_hash = SHA-256(canonical fields | prev_hash): anyone can recompute it, so order and completeness can be checked
  without a secret.
- mac = HMAC-SHA256(audit key, canonical fields | prev_mac): only we can recompute it, so someone with database access
  alone cannot forge a consistent chain. The key lives outside the database (NEXUS_AUDIT_KEY) and carries a key_id;
  retired keys stay available to verify old events.

The canonical encoding is JSON with sorted keys, no spaces and ASCII escapes. Payload values are restricted to UUIDs,
short codes, integers, booleans and null, so there are no floats or free text to canonicalise (RFC 8785 agrees on
this subset). Free text, emails or secrets are refused before they reach the log (AUD-10).

append() must run inside the caller's transaction, so the business change and its audit event commit together. It
locks the chain's head row, so concurrent appends get unique, gap-free sequence numbers (AUD-06).
"""
import hashlib
import hmac
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from psycopg.pq import TransactionStatus

GENESIS = "0" * 64
PLATFORM_CHAIN = uuid.UUID(int=0)  # events that belong to no tenant (for example a password reset)
ACTION = re.compile(r"^[A-Z][A-Z0-9_]{1,59}$")
TARGET_TYPE = re.compile(r"^[a-z][a-z_]{0,39}$")
PAYLOAD_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
CODE = re.compile(r"^[A-Z0-9_]{1,40}$")
KEY_ID = re.compile(r"^[a-z0-9_-]{1,20}$")


class AuditRejected(ValueError):
    """The event was not written: a field broke the rules. Carries a code only."""


@dataclass(frozen=True)
class AuditKeys:
    current_id: str
    keys: dict  # key_id -> 32-byte key; includes retired keys so old events still verify

    @property
    def current(self) -> bytes:
        return self.keys[self.current_id]

    @classmethod
    def from_env(cls) -> "AuditKeys":
        """NEXUS_AUDIT_KEY_ID + NEXUS_AUDIT_KEY (64 hex), and NEXUS_AUDIT_RETIRED_KEYS="id:hex,id:hex" after rotation."""
        current_id = os.environ.get("NEXUS_AUDIT_KEY_ID", "k1")
        keys = {current_id: os.environ.get("NEXUS_AUDIT_KEY", "")}
        for item in filter(None, os.environ.get("NEXUS_AUDIT_RETIRED_KEYS", "").split(",")):
            kid, _, value = item.partition(":")
            keys[kid.strip()] = value.strip()
        parsed = {}
        for kid, value in keys.items():
            try:
                key = bytes.fromhex(value)
            except ValueError:
                key = b""
            if not KEY_ID.match(kid) or len(key) != 32:
                raise RuntimeError("audit keys must be 64 hex characters with ids of a-z, 0-9, _ or - (NEXUS_AUDIT_KEY)")
            parsed[kid] = key
        return cls(current_id, parsed)


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def clean_payload(payload) -> dict:
    """IDs and codes only (AUD-10). Anything that could be a sentence, an email or a secret is refused."""
    clean = {}
    for key, value in (payload or {}).items():
        if not isinstance(key, str) or not PAYLOAD_KEY.match(key):
            raise AuditRejected("PAYLOAD_KEY")
        if value is None or isinstance(value, bool):
            clean[key] = value
        elif isinstance(value, int):
            clean[key] = value
        elif isinstance(value, uuid.UUID):
            clean[key] = str(value)
        elif isinstance(value, str) and CODE.match(value):
            clean[key] = value
        else:
            raise AuditRejected("PAYLOAD_VALUE")
    return clean


def _ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _opt(value):
    return None if value is None else str(value)


def event_fields(chain_id, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id, payload_sha256,
                 key_id) -> dict:
    return {"chain_id": str(chain_id), "seq": seq, "occurred_at": _ts(occurred_at), "actor_id": _opt(actor_id),
            "action": action, "target_type": target_type, "target_id": _opt(target_id),
            "correlation_id": _opt(correlation_id), "payload_sha256": payload_sha256, "key_id": key_id}


def link_hash(fields: dict, prev_hash: str) -> str:
    return hashlib.sha256(canonical(fields) + b"|" + prev_hash.encode("ascii")).hexdigest()


def link_mac(key: bytes, fields: dict, prev_mac: str) -> str:
    return hmac.new(key, canonical(fields) + b"|" + prev_mac.encode("ascii"), hashlib.sha256).hexdigest()


def append(conn, keys: AuditKeys, chain_id: uuid.UUID, action: str, *, actor_id=None, target_type=None,
           target_id=None, correlation_id=None, payload=None) -> int:
    """Write one event in the caller's open transaction and return its sequence number."""
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise RuntimeError("audit append must run inside the business transaction")
    if not ACTION.match(action or ""):
        raise AuditRejected("ACTION")
    if target_type is not None and not TARGET_TYPE.match(target_type):
        raise AuditRejected("TARGET_TYPE")
    for value in (chain_id, actor_id, target_id, correlation_id):
        if value is not None and not isinstance(value, uuid.UUID):
            raise AuditRejected("ID")
    body = clean_payload(payload)
    payload_sha256 = hashlib.sha256(canonical(body)).hexdigest()
    conn.execute("INSERT INTO audit_chain_heads (chain_id) VALUES (%s) ON CONFLICT (chain_id) DO NOTHING", (chain_id,))
    last_seq, prev_hash, prev_mac = conn.execute(
        "SELECT last_seq, last_hash, last_mac FROM audit_chain_heads WHERE chain_id = %s FOR UPDATE", (chain_id,)).fetchone()
    seq, occurred_at = last_seq + 1, datetime.now(timezone.utc)
    fields = event_fields(chain_id, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id,
                          payload_sha256, keys.current_id)
    event_hash, mac = link_hash(fields, prev_hash), link_mac(keys.current, fields, prev_mac)
    conn.execute(
        "INSERT INTO audit_events (chain_id, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id, "
        "payload, payload_sha256, prev_hash, event_hash, prev_mac, mac, key_id) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s)",
        (chain_id, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id,
         canonical(body).decode("ascii"), payload_sha256, prev_hash, event_hash, prev_mac, mac, keys.current_id))
    conn.execute("UPDATE audit_chain_heads SET last_seq = %s, last_hash = %s, last_mac = %s WHERE chain_id = %s",
                 (seq, event_hash, mac, chain_id))
    return seq


@dataclass(frozen=True)
class Problem:
    chain_id: uuid.UUID
    seq: int
    code: str  # SEQ_GAP, LINK_BROKEN, HASH_MISMATCH, MAC_MISMATCH, UNKNOWN_KEY, PAYLOAD_MISMATCH, HEAD_MISMATCH


def verify(conn, keys: AuditKeys | None, chain_id: uuid.UUID | None = None) -> list[Problem]:
    """Recompute every chain (or one). An empty list means the log is intact (AUD-01).

    keys=None checks everything except the MACs: what an outside auditor without the audit key can check. The
    anchor comparison (audit/verifier.py) is what then stops a rewrite by someone who holds the key."""
    args = (chain_id, chain_id)
    rows = conn.execute(
        "SELECT chain_id, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id, payload, "
        "payload_sha256, prev_hash, event_hash, prev_mac, mac, key_id FROM audit_events "
        "WHERE (%s::uuid IS NULL OR chain_id = %s) ORDER BY chain_id, seq", args).fetchall()
    heads = {r[0]: r[1:] for r in conn.execute(
        "SELECT chain_id, last_seq, last_hash, last_mac FROM audit_chain_heads WHERE (%s::uuid IS NULL OR chain_id = %s)",
        args).fetchall()}
    problems, chains = [], {}
    for row in rows:
        chains.setdefault(row[0], []).append(row)
    for cid in sorted(set(chains) | set(heads), key=str):
        events = chains.get(cid, [])
        prev_hash = prev_mac = GENESIS
        for expected, row in enumerate(events, start=1):
            (_, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id, payload,
             payload_sha256, row_prev_hash, event_hash, row_prev_mac, mac, key_id) = row
            if seq != expected:
                problems.append(Problem(cid, seq, "SEQ_GAP"))
                break  # everything after a gap is suspect; one finding per chain is enough to raise SEV1
            if row_prev_hash != prev_hash or row_prev_mac != prev_mac:
                problems.append(Problem(cid, seq, "LINK_BROKEN"))
            if hashlib.sha256(canonical(payload)).hexdigest() != payload_sha256:
                problems.append(Problem(cid, seq, "PAYLOAD_MISMATCH"))
            fields = event_fields(cid, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id,
                                  payload_sha256, key_id)
            if not hmac.compare_digest(link_hash(fields, row_prev_hash), event_hash):
                problems.append(Problem(cid, seq, "HASH_MISMATCH"))
            key = None if keys is None else keys.keys.get(key_id)
            if keys is None:
                pass  # keyless mode: the MAC cannot be recomputed here
            elif key is None:
                problems.append(Problem(cid, seq, "UNKNOWN_KEY"))
            elif not hmac.compare_digest(link_mac(key, fields, row_prev_mac), mac):
                problems.append(Problem(cid, seq, "MAC_MISMATCH"))
            prev_hash, prev_mac = event_hash, mac
        head = heads.get(cid)
        last = (len(events), prev_hash, prev_mac)
        if head is None or tuple(head) != last:
            problems.append(Problem(cid, len(events), "HEAD_MISMATCH"))  # catches a cut-off tail
    return problems
