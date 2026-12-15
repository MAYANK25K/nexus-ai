"""Phase 2, step 2: AUTH-01 (one-time hashed tokens), SESS-01 (rotation), SESS-02 (revocation and expiry), AUTHZ-02 (no self role change).

Real PostgreSQL needed. Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import base64
import os
import secrets
import threading
import time
import uuid

import pytest

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from nexus_api.identity import passwords
from nexus_api.identity.mfa import MfaService, totp
from nexus_api.identity.service import FAILED, IdentityError
from nexus_api.identity.sessions import digest

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another long passphrase 42"


@pytest.fixture(scope="module")
def env():
    load_env()
    try:
        run_setup()
        with connect_admin():
            pass
    except Exception as exc:
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        pytest.skip(f"database not available: {exc}")


@pytest.fixture
def svc(env):
    return MfaService(mfa_key=secrets.token_bytes(32))


def enroll(svc, tok):
    """Enroll TOTP for the session's user; returns the new MFA-verified session (role changes need MFA since step 2.3)."""
    b32, _ = svc.begin_enrollment(tok)
    new, _ = svc.confirm_enrollment(tok, totp(base64.b32decode(b32), int(time.time()) // 30))
    svc.reauthenticate(new, PASSWORD)  # role changes need password and MFA in the last 5 minutes (AUTHZ-02)
    return new


class World:
    """One tenant with an admin and an employee, each with a live session."""

    def __init__(self, svc):
        self.svc, self.tenant = svc, svc.create_tenant("Acme")
        self.admin_email, self.emp_email = f"a-{uuid.uuid4().hex[:8]}@example.test", f"e-{uuid.uuid4().hex[:8]}@example.test"
        self.admin, self.emp = svc.create_user(self.admin_email, PASSWORD), svc.create_user(self.emp_email, PASSWORD)
        svc.add_member(self.tenant, self.admin, "ORG_ADMIN")
        svc.add_member(self.tenant, self.emp, "EMPLOYEE")
        self.admin_tok = enroll(svc, svc.create_session(self.admin, self.tenant))
        self.emp_tok = svc.create_session(self.emp, self.tenant)


@pytest.fixture
def w(svc):
    return World(svc)


def admin_sql(sql, *args):
    with connect_admin() as a:
        return a.execute(sql, args)


def test_raw_tokens_are_never_stored(svc, w):
    reset = svc.issue_token("RESET", w.emp)
    with connect_admin() as a:
        dump = a.execute("SELECT (SELECT string_agg(row_to_json(s)::text, ' ') FROM app.sessions s) || "
                         "(SELECT string_agg(row_to_json(t)::text, ' ') FROM app.auth_tokens t)").fetchone()[0]
    for raw in (w.admin_tok, w.emp_tok, reset):
        assert raw not in dump and digest(raw) in dump


def test_login_then_session_gives_user_tenant_and_current_role(svc, w):
    info = svc.validate(w.admin_tok)
    assert (info.user_id, info.tenant_id, info.role) == (w.admin, w.tenant, "ORG_ADMIN")


def test_session_for_a_tenant_you_do_not_belong_to_is_refused(svc, w):
    other = svc.create_tenant("Other")
    with pytest.raises(IdentityError, match="NOT_A_MEMBER"):
        svc.create_session(w.emp, other)


def test_sess02_bad_revoked_expired_and_idle_sessions_are_rejected(svc, w):
    for bad in ("", "x", "a" * 43, None, 123, "a" * 500):
        assert svc.validate(bad) is None
    assert svc.revoke(w.emp_tok) is True and svc.validate(w.emp_tok) is None
    tok = svc.create_session(w.emp, w.tenant)
    admin_sql("UPDATE app.sessions SET expires_at = now() - interval '1 second' WHERE token_hash = %s", digest(tok))
    assert svc.validate(tok) is None, "expired"
    tok = svc.create_session(w.emp, w.tenant)
    admin_sql("UPDATE app.sessions SET last_seen_at = now() - interval '31 minutes' WHERE token_hash = %s", digest(tok))
    assert svc.validate(tok) is None, "idle"


def test_sess02_disabled_user_suspended_tenant_and_lost_access_reject_sessions(svc, w):
    svc.disable_user(w.emp)
    assert svc.validate(w.emp_tok) is None
    admin_sql("UPDATE app.tenants SET status = 'suspended' WHERE id = %s", w.tenant)
    assert svc.validate(w.admin_tok) is None


def test_sess01_rotate_replaces_the_session(svc, w):
    new = svc.rotate(w.emp_tok)
    assert svc.validate(w.emp_tok) is None and svc.validate(new).user_id == w.emp
    with pytest.raises(IdentityError, match="SESSION_INVALID"):
        svc.rotate(w.emp_tok)


def test_sess01_password_change_revokes_every_session_and_issues_a_new_one(svc, w):
    second = svc.create_session(w.emp, w.tenant)
    with pytest.raises(IdentityError, match="INVALID_CREDENTIALS"):
        svc.change_password(w.emp_tok, "wrong old password!!", NEW_PASSWORD)
    assert svc.validate(w.emp_tok) is not None, "a failed change must not log anyone out"
    with pytest.raises(passwords.WeakPassword):
        svc.change_password(w.emp_tok, PASSWORD, "short")
    new = svc.change_password(w.emp_tok, PASSWORD, NEW_PASSWORD)
    assert svc.validate(w.emp_tok) is None and svc.validate(second) is None and svc.validate(new) is not None
    assert svc.authenticate(w.emp_email, PASSWORD) == FAILED and svc.authenticate(w.emp_email, NEW_PASSWORD).ok


def test_sess01_and_authz02_role_change(svc, w):
    with pytest.raises(IdentityError, match="FORBIDDEN"):
        svc.set_role(w.admin_tok, w.admin, "AUDITOR")  # no self role change
    with pytest.raises(IdentityError, match="FORBIDDEN"):
        svc.set_role(w.emp_tok, w.admin, "EMPLOYEE")  # not an admin
    outsider_tenant = svc.create_tenant("Outsider")
    out_admin = svc.create_user(f"o-{uuid.uuid4().hex[:8]}@example.test", PASSWORD)
    svc.add_member(outsider_tenant, out_admin, "ORG_ADMIN")
    with pytest.raises(IdentityError, match="NOT_A_MEMBER"):
        svc.set_role(enroll(svc, svc.create_session(out_admin, outsider_tenant)), w.emp, "MANAGER")  # admin of ANOTHER tenant
    assert svc.validate(w.emp_tok).role == "EMPLOYEE"
    svc.set_role(w.admin_tok, w.emp, "MANAGER")
    assert svc.validate(w.emp_tok) is None, "the target's sessions are revoked when the role changes"
    assert svc.validate(svc.create_session(w.emp, w.tenant)).role == "MANAGER"
    assert svc.validate(w.admin_tok) is not None
    with pytest.raises(IdentityError, match="ROLE_INVALID"):
        svc.set_role(w.admin_tok, w.emp, "GOD")


def test_auth01_token_is_single_use_scoped_and_expires(svc, w):
    tok = svc.issue_token("RESET", w.emp)
    assert svc.consume_token("VERIFY", tok) is None, "wrong purpose"
    assert svc.consume_token("RESET", tok) == w.emp
    assert svc.consume_token("RESET", tok) is None, "second use"
    old = svc.issue_token("RESET", w.emp)
    new = svc.issue_token("RESET", w.emp)
    assert svc.consume_token("RESET", old) is None, "a newer token cancels the older one"
    admin_sql("UPDATE app.auth_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = %s", digest(new))
    assert svc.consume_token("RESET", new) is None, "expired"
    for bad in ("", "x", "a" * 43, None):
        assert svc.consume_token("RESET", bad) is None


def test_auth01_two_simultaneous_uses_only_one_wins(svc, w):
    tok = svc.issue_token("RESET", w.emp)
    results = []
    threads = [threading.Thread(target=lambda: results.append(svc.consume_token("RESET", tok))) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count(w.emp) == 1 and results.count(None) == 7


def test_auth02_reset_request_does_not_reveal_accounts(svc, w):
    before = admin_sql("SELECT count(*) FROM app.auth_tokens").fetchone()[0]
    assert svc.request_reset(f"nobody-{uuid.uuid4().hex}@example.test") is None
    assert svc.request_reset("not an email") is None
    assert admin_sql("SELECT count(*) FROM app.auth_tokens").fetchone()[0] == before
    assert svc.request_reset(w.emp_email) is not None
    svc.disable_user(w.emp)
    assert svc.request_reset(w.emp_email) is None


def test_reset_password_flow(svc, w):
    tok = svc.request_reset(w.emp_email)
    with pytest.raises(passwords.WeakPassword):
        svc.reset_password(tok, "short")
    assert svc.reset_password(tok, NEW_PASSWORD) is True, "a weak attempt must not burn the token"
    assert svc.validate(w.emp_tok) is None, "reset revokes all sessions"
    assert svc.authenticate(w.emp_email, NEW_PASSWORD).ok and svc.authenticate(w.emp_email, PASSWORD) == FAILED
    assert svc.reset_password(tok, NEW_PASSWORD) is False


def test_runtime_roles_cannot_touch_sessions_or_tokens(env):
    load_env()
    for user, pw in (("nexus_app", os.environ["NEXUS_APP_PASSWORD"]), ("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"]),
                     ("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"])):
        with connect(user, pw) as c:
            c.autocommit = True
            for t in ("sessions", "auth_tokens"):
                with pytest.raises(Exception, match="permission denied"):
                    c.execute(f"SELECT * FROM app.{t}")
    with connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"]) as c:
        c.autocommit = True
        with pytest.raises(Exception, match="permission denied"):
            c.execute("DELETE FROM app.sessions")
