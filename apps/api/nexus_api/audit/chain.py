"""The audit record: every event is locked to the one before it, so a later change shows.

Each event carries two fingerprints that also cover the previous event. One is a plain SHA-256 hash, which anybody can
recompute. The other is an HMAC, a hash made with a secret key that the database never sees. Somebody who only has the
database can therefore fake the first one but not the second. Do not change how an event is encoded (canonical,
event_fields): every event stored so far would look tampered with.
"""
import hashlib
import hmac
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from psycopg.pq import TransactionStatus

GENESIS = "0" * 64  # what the first event of a chain links to
PLATFORM_CHAIN = uuid.UUID(int=0)  # for events of no company, such as a password reset
# \Z and not $, because $ also accepts a line break at the end.
ACTION = re.compile(r"^[A-Z][A-Z0-9_]{1,59}\Z")
TARGET_TYPE = re.compile(r"^[a-z][a-z_]{0,39}\Z")
PAYLOAD_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}\Z")
CODE = re.compile(r"^[A-Z0-9_]{1,40}\Z")
KEY_ID = re.compile(r"^[a-z0-9_-]{1,20}\Z")


class AuditRejected(ValueError):
    """The event was refused. The text is only a code, so the refused value does not leak into a log."""


@dataclass(frozen=True)
class AuditKeys:
    current_id: str
    # key id -> 32 bytes. Old keys stay here, or old events could not be checked any more. repr=False keeps the keys
    # out of crash reports.
    keys: dict = field(repr=False)

    @property
    def current(self) -> bytes:
        return self.keys[self.current_id]

    @classmethod
    def from_env(cls) -> "AuditKeys":
        """After a key change the old keys move to NEXUS_AUDIT_RETIRED_KEYS, written as id:hex,id:hex."""
        current_id = os.environ.get("NEXUS_AUDIT_KEY_ID", "k1")
        keys = {current_id: os.environ.get("NEXUS_AUDIT_KEY", "")}
        for item in filter(None, os.environ.get("NEXUS_AUDIT_RETIRED_KEYS", "").split(",")):
            kid, _, value = item.partition(":")
            if kid.strip() in keys:  # a new key needs a new id, or the old one would quietly stay in use
                raise RuntimeError("two audit keys have the same id (NEXUS_AUDIT_KEY_ID, NEXUS_AUDIT_RETIRED_KEYS)")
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
    # The same data must always give the same bytes, or the hashes would not match on the next check.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def clean_payload(payload) -> dict:
    """Let through ids, short codes, whole numbers and yes/no. Nobody can delete from this record, so a name, an email
    or a password must never get in."""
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


# The next two functions are the link: the fingerprint of the previous event goes into this one.
def link_hash(fields: dict, prev_hash: str) -> str:
    return hashlib.sha256(canonical(fields) + b"|" + prev_hash.encode("ascii")).hexdigest()


def link_mac(key: bytes, fields: dict, prev_mac: str) -> str:
    return hmac.new(key, canonical(fields) + b"|" + prev_mac.encode("ascii"), hashlib.sha256).hexdigest()


def append(conn, keys: AuditKeys, chain_id: uuid.UUID, action: str, *, actor_id=None, target_type=None,
           target_id=None, correlation_id=None, payload=None) -> int:
    """Add one event and return its number. Call it in the transaction that makes the change, so that both are saved
    or neither is."""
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
    # FOR UPDATE makes writers of the same chain wait for each other. Without it two events could get the same number.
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
    """Recompute every chain, or only one, and list what does not fit. An empty list means no change was found.

    With keys=None the HMAC is skipped, so an outside auditor needs no secret. This check cannot see a rewrite by
    somebody who has the database and the key. Comparing with the signed copies can, see verifier.py."""
    # One statement on purpose, so that events and heads come from the same moment. With two, an event written in between
    # looked like a cut-off record and raised a false alarm.
    rows = conn.execute(
        "SELECT chain_id, e.seq, e.occurred_at, e.actor_id, e.action, e.target_type, e.target_id, e.correlation_id, "
        "e.payload, e.payload_sha256, e.prev_hash, e.event_hash, e.prev_mac, e.mac, e.key_id, "
        "h.last_seq, h.last_hash, h.last_mac "
        "FROM (SELECT * FROM audit_events WHERE %s::uuid IS NULL OR chain_id = %s) e "
        "FULL JOIN (SELECT * FROM audit_chain_heads WHERE %s::uuid IS NULL OR chain_id = %s) h USING (chain_id) "
        "ORDER BY chain_id, e.seq", (chain_id,) * 4).fetchall()
    problems, chains, heads = [], {}, {}
    for row in rows:
        events = chains.setdefault(row[0], [])
        if row[1] is not None:  # None: a head without any event
            events.append(row[:15])
        heads[row[0]] = row[15:]
    for cid in sorted(chains, key=str):
        events = chains[cid]
        prev_hash = prev_mac = GENESIS
        for expected, row in enumerate(events, start=1):
            (_, seq, occurred_at, actor_id, action, target_type, target_id, correlation_id, payload,
             payload_sha256, row_prev_hash, event_hash, row_prev_mac, mac, key_id) = row
            if seq != expected:
                problems.append(Problem(cid, seq, "SEQ_GAP"))
                break  # after a gap nothing can be compared any more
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
                pass
            elif key is None:
                problems.append(Problem(cid, seq, "UNKNOWN_KEY"))
            elif not hmac.compare_digest(link_mac(key, fields, row_prev_mac), mac):
                problems.append(Problem(cid, seq, "MAC_MISMATCH"))
            prev_hash, prev_mac = event_hash, mac
        if heads[cid] != (len(events), prev_hash, prev_mac):
            problems.append(Problem(cid, len(events), "HEAD_MISMATCH"))  # events are missing at the end
    return problems
