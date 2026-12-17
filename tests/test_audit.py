"""What may go into the audit record, and how it is turned into bytes for hashing. No database needed."""
import uuid
from datetime import datetime, timezone

import pytest

from nexus_api.audit import chain


def test_canonical_encoding_is_stable_and_ascii():
    a = chain.canonical({"b": 1, "a": "x", "c": None})
    assert a == b'{"a":"x","b":1,"c":null}'
    assert chain.canonical({"c": None, "a": "x", "b": 1}) == a
    assert chain.canonical({"t": "é"}) == b'{"t":"\\u00e9"}'


def test_aud10_payload_accepts_ids_and_codes_only():
    uid = uuid.uuid4()
    assert chain.clean_payload({"role": "MANAGER", "count": 3, "mfa": True, "user": uid, "x": None}) == \
        {"role": "MANAGER", "count": 3, "mfa": True, "user": str(uid), "x": None}
    for bad in ({"email": "someone@example.test"}, {"note": "free text here"}, {"password": "hunter2hunter2"},
                {"ref": "abc-DEF"}, {"amount": 1.5}, {"list": [1, 2]}, {"nested": {"a": 1}},
                {"Bad Key": 1}, {"role": "lowercase"}, {"code": "A" * 41}, {"code": "ABC\n"}):
        with pytest.raises(chain.AuditRejected):
            chain.clean_payload(bad)


def test_fields_bind_every_column_that_matters():
    t = datetime(2026, 12, 15, 10, 0, 0, 123456, tzinfo=timezone.utc)
    base = dict(chain_id=uuid.uuid4(), seq=1, occurred_at=t, actor_id=uuid.uuid4(), action="ROLE_CHANGED",
                target_type="user", target_id=uuid.uuid4(), correlation_id=uuid.uuid4(), payload_sha256="0" * 64, key_id="k1")
    h = chain.link_hash(chain.event_fields(**base), chain.GENESIS)
    changes = {"chain_id": uuid.uuid4(), "seq": 2, "occurred_at": t.replace(microsecond=1), "actor_id": uuid.uuid4(),
               "action": "ROLE_REMOVED", "target_type": "session", "target_id": uuid.uuid4(),
               "correlation_id": uuid.uuid4(), "payload_sha256": "1" * 64, "key_id": "k2"}
    for name, value in changes.items():
        assert chain.link_hash(chain.event_fields(**{**base, name: value}), chain.GENESIS) != h, name
    assert chain.link_hash(chain.event_fields(**base), "1" * 64) != h, "the previous hash is bound too"


def test_audit_keys_from_env_fail_closed(monkeypatch):
    monkeypatch.setenv("NEXUS_AUDIT_KEY_ID", "k2")
    monkeypatch.setenv("NEXUS_AUDIT_KEY", "22" * 32)
    monkeypatch.setenv("NEXUS_AUDIT_RETIRED_KEYS", "k1:" + "11" * 32)
    keys = chain.AuditKeys.from_env()
    assert keys.current_id == "k2" and set(keys.keys) == {"k1", "k2"}
    for bad_key, retired in (("", ""), ("abc", ""), ("22" * 32, "k1:short"), ("22" * 32, "BAD ID:" + "11" * 32),
                             ("22" * 32, "k2:" + "11" * 32)):  # the last one: a new key under the old id
        monkeypatch.setenv("NEXUS_AUDIT_KEY", bad_key)
        monkeypatch.setenv("NEXUS_AUDIT_RETIRED_KEYS", retired)
        with pytest.raises(RuntimeError):
            chain.AuditKeys.from_env()
