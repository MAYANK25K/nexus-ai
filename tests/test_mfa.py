"""Phase 2, step 3: TOTP maths, secret encryption, recovery code format and MFA-09 (golden list). No database."""
import secrets
import uuid

import pytest

from nexus_api.identity import mfa, permissions

# Reviewed catalog (MFA-09): EVERY permission with its requires_mfa flag. Any new permission, flagged or not, fails
# this test until someone adds it here, so a privileged permission cannot slip in unflagged. Changes need a security review.
GOLDEN = {
    "incident.report": False, "incident.read_own": False, "knowledge.read": False, "incident.read": False,
    "incident.investigate": False, "action.request": False,
    "approval.decide.nonprod": True, "approval.decide.production": True,
    "user.manage": True, "role.manage": True, "department.manage": True, "document.manage": True,
    "agent.settings": True, "tracing.policy": True,
    "audit.read": True, "audit.export": True,
}


def test_totp_matches_rfc6238_vectors():
    # RFC 6238 appendix B, SHA-1, 8 digits, secret "12345678901234567890"
    secret = b"12345678901234567890"
    for t, want in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")):
        assert mfa.totp(secret, t // 30, digits=8) == want


def test_secret_encryption_is_bound_to_key_and_user():
    key, user = secrets.token_bytes(32), uuid.uuid4()
    secret = secrets.token_bytes(20)
    blob = mfa.encrypt_secret(key, user, secret)
    assert secret not in blob and mfa.decrypt_secret(key, user, blob) == secret
    assert mfa.encrypt_secret(key, user, secret) != blob, "fresh nonce each time"
    with pytest.raises(ValueError):
        mfa.decrypt_secret(secrets.token_bytes(32), user, blob)  # wrong key
    with pytest.raises(ValueError):
        mfa.decrypt_secret(key, uuid.uuid4(), blob)  # ciphertext copied onto another user
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(ValueError):
        mfa.decrypt_secret(key, user, bytes(tampered))


def test_recovery_codes_are_long_random_and_normalized():
    codes = {mfa.new_recovery_code() for _ in range(200)}
    assert len(codes) == 200
    code = codes.pop()
    assert len(mfa.normalize_recovery_code(code)) == 20  # 20 base32 characters = 100 bits
    assert mfa.recovery_digest(code) == mfa.recovery_digest(code.lower().replace("-", " "))


def test_missing_or_short_mfa_key_fails_closed(monkeypatch):
    for bad in ("", "abc", "zz" * 32, "00" * 16):
        monkeypatch.setenv("NEXUS_MFA_KEY", bad)
        with pytest.raises(RuntimeError):
            mfa.load_key()
    monkeypatch.setenv("NEXUS_MFA_KEY", "11" * 32)
    assert mfa.load_key() == bytes([0x11]) * 32


def test_mfa09_permission_catalog_equals_the_golden_list():
    assert permissions.PERMISSIONS == GOLDEN
    assert permissions.flagged() == {p for p, f in GOLDEN.items() if f}


def test_mfa09_privileged_names_are_always_flagged_and_unknown_fails_closed():
    for p in permissions.PERMISSIONS:
        if p.startswith(("approval.", "audit.")) or p.endswith((".manage", ".settings", ".policy")):
            assert permissions.requires_mfa(p), p
    assert permissions.requires_mfa("something.new.and.unknown")


def test_every_role_permission_is_in_the_catalog():
    for role, perms in permissions.ROLE_PERMISSIONS.items():
        assert perms <= set(permissions.PERMISSIONS), role
    assert not permissions.ROLE_PERMISSIONS["EMPLOYEE"] & permissions.flagged(), "Employees never need MFA (D-03)"
