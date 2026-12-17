"""Phone codes and recovery codes against a real database. Other test files borrow Clock, Person and admin_sql.

Without a database these tests are skipped, unless REQUIRE_DB=1 is set.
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
from nexus_api.identity import permissions
from nexus_api.identity.mfa import MfaService, totp
from nexus_api.identity.service import IdentityError

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another long passphrase 42"


class Clock:
    """A clock the tests turn by hand, so nobody has to wait 30 seconds for the next phone code."""

    def __init__(self):
        self.t = float(int(time.time()) // 30 * 30 + 5)  # 5 seconds after a new code appeared

    def __call__(self):
        return self.t

    def step(self, n=0):
        return int(self.t) // 30 + n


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
def clock():
    return Clock()


@pytest.fixture
def svc(env, clock):
    return MfaService(mfa_key=secrets.token_bytes(32), clock=clock)


def admin_sql(sql, *args):
    with connect_admin() as a:
        return a.execute(sql, args)


class Person:
    """A user with a session (`tok`). After enroll() also with a phone (`secret`) and recovery codes."""

    def __init__(self, svc, tenant, role):
        self.svc, self.tenant = svc, tenant
        self.email = f"u-{uuid.uuid4().hex[:8]}@example.test"
        self.id = svc.create_user(self.email, PASSWORD)
        svc.add_member(tenant, self.id, role)
        self.tok = svc.create_session(self.id, tenant)
        self.secret = None

    def code(self, clock, n=0):
        return totp(self.secret, clock.step(n))

    def enroll(self, clock):
        b32, uri = self.svc.begin_enrollment(self.tok)
        assert uri.startswith("otpauth://totp/") and f"secret={b32}" in uri
        self.secret = base64.b32decode(b32)
        self.tok, self.recovery = self.svc.confirm_enrollment(self.tok, self.code(clock))
        self.svc.reauthenticate(self.tok, PASSWORD)
        clock.t += 30  # that code is used up; the next one needs a newer step
        return self


@pytest.fixture
def tenant(svc):
    return svc.create_tenant("Acme")


def test_secret_and_recovery_codes_are_never_stored_in_clear(svc, clock, tenant):
    p = Person(svc, tenant, "MANAGER").enroll(clock)
    with connect_admin() as a:
        dump = a.execute("SELECT (SELECT string_agg(row_to_json(f)::text, ' ') FROM app.mfa_factors f WHERE user_id = %s) || "
                         "(SELECT string_agg(row_to_json(r)::text, ' ') FROM app.recovery_codes r WHERE user_id = %s)",
                         (p.id, p.id)).fetchone()[0]
        blob = bytes(a.execute("SELECT secret_enc FROM app.mfa_factors WHERE user_id = %s", (p.id,)).fetchone()[0])
    assert p.secret not in blob and p.secret.hex() not in dump
    assert base64.b32encode(p.secret).decode().rstrip("=") not in dump
    for rc in p.recovery:
        assert rc not in dump and rc.replace("-", "") not in dump
    assert len(p.recovery) == 10


def test_mfa01_mfa07_every_flagged_permission_needs_mfa_for_every_role(svc, clock, tenant):
    for role, perms in permissions.ROLE_PERMISSIONS.items():
        p = Person(svc, tenant, role)
        for perm in sorted(perms):
            if permissions.requires_mfa(perm):
                with pytest.raises(IdentityError, match="MFA_REQUIRED"):
                    svc.authorize(p.tok, perm)
            else:
                assert svc.authorize(p.tok, perm).role == role
        p.enroll(clock)
        for perm in perms:
            assert svc.authorize(p.tok, perm).mfa_verified_at is not None
        for perm in set(permissions.PERMISSIONS) - perms:
            with pytest.raises(IdentityError, match="FORBIDDEN"):
                svc.authorize(p.tok, perm)  # a phone code never gives a role more than it has
    with pytest.raises(IdentityError, match="SESSION_INVALID"):
        svc.authorize("not-a-real-session-token-xxxxxxxxxx", "incident.report")


def test_mfa01_unenrolled_admin_cannot_change_roles(svc, clock, tenant):
    admin, emp = Person(svc, tenant, "ORG_ADMIN"), Person(svc, tenant, "EMPLOYEE")
    with pytest.raises(IdentityError, match="MFA_REQUIRED"):
        svc.set_role(admin.tok, emp.id, "MANAGER")
    admin.enroll(clock)
    svc.set_role(admin.tok, emp.id, "MANAGER")


def test_mfa02_flagged_role_stays_inactive_until_totp_is_enrolled(svc, clock, tenant):
    admin = Person(svc, tenant, "ORG_ADMIN").enroll(clock)
    p = Person(svc, tenant, "EMPLOYEE")
    svc.set_role(admin.tok, p.id, "MANAGER")
    p.tok = svc.create_session(p.id, tenant)
    with pytest.raises(IdentityError, match="MFA_REQUIRED"):
        svc.authorize(p.tok, "approval.decide.production")
    b32, _ = svc.begin_enrollment(p.tok)  # started, not confirmed yet
    with pytest.raises(IdentityError, match="MFA_REQUIRED"):
        svc.authorize(p.tok, "approval.decide.production")
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(p.tok, totp(base64.b32decode(b32), clock.step()))  # an unconfirmed phone cannot sign in
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.confirm_enrollment(p.tok, "000000" if totp(base64.b32decode(b32), clock.step()) != "000000" else "111111")
    p.enroll(clock)
    assert svc.authorize(p.tok, "approval.decide.production")
    with pytest.raises(IdentityError, match="MFA_ALREADY_ENROLLED"):
        svc.begin_enrollment(p.tok)  # nobody swaps a working phone by themselves


def test_mfa_verification_rotates_the_session_and_is_bound_to_the_current_factor(svc, clock, tenant):
    p = Person(svc, tenant, "AUDITOR").enroll(clock)
    fresh = svc.create_session(p.id, tenant)
    verified = svc.verify_totp(fresh, p.code(clock))
    assert svc.validate(fresh) is None, "SESS-01: the pre-MFA session is gone"
    assert svc.authorize(verified, "audit.read")
    admin_sql("UPDATE app.mfa_factors SET activated_at = now() + interval '1 hour' WHERE user_id = %s", p.id)
    with pytest.raises(IdentityError, match="MFA_REQUIRED"):
        svc.authorize(verified, "audit.read")  # the code came from an older phone, so it no longer counts


def test_auth03_totp_code_cannot_be_reused_in_its_window(svc, clock, tenant):
    p = Person(svc, tenant, "MANAGER").enroll(clock)
    code = p.code(clock)
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(p.tok, "12345")  # too short
    tok = svc.verify_totp(p.tok, code)
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(tok, code)  # same code again
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(tok, p.code(clock, -1))  # the one before it is used up as well
    clock.t += 20
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(tok, code)  # would still be in time, but was already used
    assert svc.validate(tok) is not None, "a wrong code does not log the user out"
    tok = svc.verify_totp(tok, p.code(clock, +1))
    clock.t += 200
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(tok, p.code(clock, -3))  # too old


def test_auth03_two_simultaneous_uses_of_one_code_only_one_wins(svc, clock, tenant):
    p = Person(svc, tenant, "MANAGER").enroll(clock)
    code, toks = p.code(clock), [svc.create_session(p.id, tenant) for _ in range(8)]
    results = []
    # The worst case on purpose: all 8 have checked the code before the first one stores it. Only the UPDATE in
    # verify_totp can stop the other 7.
    barrier, check = threading.Barrier(8), svc._matching_step

    def slow_check(*args):
        found = check(*args)
        barrier.wait(timeout=20)
        return found

    svc._matching_step = slow_check

    def attempt(t):
        try:
            results.append(svc.verify_totp(t, code))
        except IdentityError:
            results.append(None)

    threads = [threading.Thread(target=attempt, args=(t,)) for t in toks]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r is not None for r in results) == 1


def test_auth03_mfa03_recovery_code_works_once_and_suspends_flagged_permissions(svc, clock, tenant):
    p = Person(svc, tenant, "MANAGER").enroll(clock)
    other_tenant = svc.create_tenant("Other")
    svc.add_member(other_tenant, p.id, "IT_OPERATOR")
    other = svc.create_session(p.id, other_tenant)
    before = admin_sql("SELECT count(*) FROM app.identity_events WHERE user_id = %s AND kind = 'RECOVERY_CODE_USED'", p.id).fetchone()[0]

    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.use_recovery_code(p.tok, "AAAAA-BBBBB-CCCCC-DDDDD")
    login = svc.create_session(p.id, tenant)
    tok = svc.use_recovery_code(login, p.recovery[0].lower())

    for old in (p.tok, login, other):
        assert svc.validate(old) is None, "every other session is revoked"
    assert svc.validate(tok).mfa_verified_at is None
    assert svc.authorize(tok, "incident.read")  # ordinary work goes on
    with pytest.raises(IdentityError, match="MFA_REQUIRED"):
        svc.authorize(tok, "approval.decide.production")
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.verify_totp(tok, p.code(clock))  # the lost phone is switched off
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.use_recovery_code(tok, p.recovery[0])  # works once
    event = admin_sql("SELECT notify FROM app.identity_events WHERE user_id = %s AND kind = 'RECOVERY_CODE_USED'", p.id).fetchall()
    assert len(event) == before + 1 and event[-1][0] == "USER_AND_ORG_ADMINS"

    p.tok, old_codes = tok, p.recovery
    p.enroll(clock)  # a new phone brings the sensitive permissions back
    assert svc.authorize(p.tok, "approval.decide.production")
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.use_recovery_code(p.tok, old_codes[1])  # never used, but it belonged to the old phone


def test_starting_again_while_a_code_is_checked_cannot_swap_the_phone(svc, clock, tenant):
    """Two windows: one confirms the phone while the other asks for a new QR code. The phone that was confirmed must be
    the one that works afterwards, otherwise the user is locked out."""
    p = Person(svc, tenant, "MANAGER")
    second = svc.create_session(p.id, tenant)
    p.secret = base64.b32decode(svc.begin_enrollment(p.tok)[0])
    check, answers = svc._matching_step, []

    def start_again():
        try:
            answers.append(svc.begin_enrollment(second))
        except IdentityError as exc:
            answers.append(str(exc))
    other = threading.Thread(target=start_again)

    def check_and_let_the_other_window_in(*args):
        step = check(*args)
        other.start()
        other.join(timeout=1)
        return step
    svc._matching_step = check_and_let_the_other_window_in
    tok, _ = svc.confirm_enrollment(p.tok, p.code(clock))
    other.join(timeout=10)
    svc._matching_step = check
    assert answers == ["MFA_ALREADY_ENROLLED"]
    clock.t += 30
    assert svc.verify_totp(tok, p.code(clock))


def test_recovery_code_of_another_user_is_refused(svc, clock, tenant):
    a, b = Person(svc, tenant, "MANAGER").enroll(clock), Person(svc, tenant, "MANAGER").enroll(clock)
    with pytest.raises(IdentityError, match="MFA_INVALID"):
        svc.use_recovery_code(b.tok, a.recovery[0])
    assert svc.authorize(b.tok, "approval.decide.production"), "nothing happened to b"


def test_mfa04_password_reset_leaves_mfa_unchanged_and_revokes_all_sessions(svc, clock, tenant):
    p = Person(svc, tenant, "MANAGER").enroll(clock)
    second = svc.create_session(p.id, tenant)
    q = "SELECT f.secret_enc, f.status, f.activated_at, (SELECT array_agg(code_hash || coalesce(used_at::text, '') ORDER BY code_hash) " \
        "FROM app.recovery_codes r WHERE r.user_id = f.user_id) FROM app.mfa_factors f WHERE f.user_id = %s"
    before = admin_sql(q, p.id).fetchone()
    assert svc.reset_password(svc.request_reset(p.email), NEW_PASSWORD)
    assert admin_sql(q, p.id).fetchone() == before, "reset must not touch MFA"
    assert svc.validate(p.tok) is None and svc.validate(second) is None
    fresh = svc.create_session(p.id, tenant)
    with pytest.raises(IdentityError, match="MFA_REQUIRED"):
        svc.authorize(fresh, "approval.decide.production")  # a new password does not replace the phone code
    assert svc.authorize(svc.verify_totp(fresh, p.code(clock)), "approval.decide.production"), "same TOTP still works"


def test_runtime_roles_cannot_touch_mfa_tables_and_events_are_append_only(env):
    load_env()
    tables = ("mfa_factors", "recovery_codes", "identity_events")
    for user, pw in (("nexus_app", os.environ["NEXUS_APP_PASSWORD"]), ("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"]),
                     ("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"])):
        with connect(user, pw) as c:
            c.autocommit = True
            for t in tables:
                with pytest.raises(Exception, match="permission denied"):
                    c.execute(f"SELECT * FROM app.{t}")  # nosec B608 - fixed table names
    with connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"]) as c:
        c.autocommit = True
        for stmt in ("DELETE FROM app.mfa_factors", "DELETE FROM app.recovery_codes",
                     "DELETE FROM app.identity_events", "UPDATE app.identity_events SET notify = 'USER'"):
            with pytest.raises(Exception, match="permission denied"):
                c.execute(stmt)
