"""The fingerprint of an action, and which actions are refused before anybody is asked. No database needed."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from nexus_api.approvals.service import ApprovalError, action_hash, same_hash, validate_action

T1, T2 = uuid.uuid4(), uuid.uuid4()
A1, A2 = uuid.uuid4(), uuid.uuid4()
EXP = datetime(2026, 12, 15, 10, 30, 0, 123456, tzinfo=timezone.utc)


def act(**over):
    base = {"tool": "service.restart", "args": {"service": "web", "grace_seconds": 30, "force": False},
            "environment": "PRODUCTION", "target_id": "host-42", "risk": "HIGH"}
    base.update(over)
    return base


def test_hash_is_stable_and_independent_of_key_order():
    a = act()
    b = {"risk": "HIGH", "target_id": "host-42", "environment": "PRODUCTION",
         "args": {"force": False, "grace_seconds": 30, "service": "web"}, "tool": "service.restart"}
    h = action_hash(T1, A1, EXP, a)
    assert h == action_hash(T1, A1, EXP, b)
    assert len(h) == 64 and int(h, 16) >= 0


def test_hash_binds_tenant_approval_id_and_expiry():
    h = action_hash(T1, A1, EXP, act())
    assert h != action_hash(T2, A1, EXP, act())
    assert h != action_hash(T1, A2, EXP, act())
    assert h != action_hash(T1, A1, EXP + timedelta(microseconds=1), act())
    # the same instant in another time zone is the same expiry
    assert h == action_hash(T1, A1, EXP.astimezone(timezone(timedelta(hours=5, minutes=30))), act())


@pytest.mark.parametrize("change", [
    {"tool": "service.stop"},
    {"environment": "NONPROD"},
    {"risk": "LOW"},
    {"target_id": "host-43"},
    {"args": {"service": "web", "grace_seconds": 31, "force": False}},
    {"args": {"service": "web", "grace_seconds": 30, "force": True}},
    {"args": {"service": "web", "grace_seconds": 30, "force": False, "extra": None}},
    {"args": {"service": "web", "grace_seconds": "30", "force": False}},  # text instead of a number
    {"tool_version": "1.2.0"},
])
def test_apr01_apr11_any_change_to_the_action_changes_the_hash(change):
    assert action_hash(T1, A1, EXP, act()) != action_hash(T1, A1, EXP, act(**change))


@pytest.mark.parametrize("bad", [
    None, [], "service.restart",
    {k: v for k, v in act().items() if k != "risk"},          # missing key
    act(extra="x"),                                            # unknown key
    act(environment="STAGING"), act(risk="SEVERE"),
    act(tool="Service Restart"), act(tool=""), act(tool_version="1 2"),
    act(target_id=""), act(target_id="a b"), act(target_id=42),
    act(args=[1, 2]), act(args={"ratio": 0.5}),                # a float can be written in several ways
    act(args={"bad key": 1}), act(args={"s": "nul\x00byte"}), act(args={"b": b"bytes"}),
    act(tool="service.restart\n"), act(target_id="host-42\n"), act(tool_version="1\n"), act(args={"key\n": 1}),
    act(args={"s": "\ud800"}),                                 # half a character, the database refuses it
    act(args={"n": 2**53}), act(args={"n": -2**53}), act(args={"n": 10**5000}),  # a browser would round these
    act(environment=["PRODUCTION"]), act(risk={}),
    act(args={"x": "y" * 20000}),                              # too large
    act(args={"a": [[[[[[[[[1]]]]]]]]]}),                      # too deep
])
def test_malformed_actions_are_refused(bad):
    with pytest.raises(ApprovalError, match="ACTION_INVALID"):
        validate_action(bad)


def test_the_biggest_number_a_browser_can_show_is_allowed():
    assert validate_action(act(args={"n": 2**53 - 1})) and validate_action(act(args={"n": 1 - 2**53}))


def test_same_hash_needs_two_real_digests():
    h = action_hash(T1, A1, EXP, act())
    assert same_hash(h, h)
    assert not same_hash(h.upper(), h.upper())
    assert not same_hash("", "")
    assert not same_hash(None, h)
    assert not same_hash(h + "\n", h + "\n")
    assert not same_hash(h, action_hash(T1, A2, EXP, act()))
