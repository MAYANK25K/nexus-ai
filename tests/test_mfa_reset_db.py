"""Resetting the phone code of somebody else, and the rule that such actions need a password and a code from the last
five minutes. Runs against a real database.

Without a database these tests are skipped, unless REQUIRE_DB=1 is set.
"""
import importlib.util
import os
import secrets
import uuid
from pathlib import Path

import pytest

from db.conn import connect
from nexus_api.audit import chain as audit
from nexus_api.identity.mfa import RESET_DELAY_HOURS, MfaService
from nexus_api.identity.service import IdentityError
from nexus_api.identity.sessions import FRESH_MINUTES, digest
from test_mfa_db import PASSWORD, Clock, Person, admin_sql, env  # noqa: F401  (env is a fixture)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def svc(env, clock):  # noqa: F811
    return MfaService(mfa_key=secrets.token_bytes(32), clock=clock)


@pytest.fixture
def tenant(svc):
    return svc.create_tenant("Acme")


def code_of(fn, *args):
    with pytest.raises(IdentityError) as exc:
        fn(*args)
    return str(exc.value)


def age(person, column, minutes):
    """Pretend the last password or phone check was `minutes` ago. The phone's activation moves back too, because a
    code from before the activation would not count at all."""
    if column == "mfa_verified_at":
        admin_sql("UPDATE app.mfa_factors SET activated_at = activated_at - make_interval(mins => %s) "
                  "WHERE user_id = %s", minutes + 1, person.id)
    admin_sql(f"UPDATE app.sessions SET {column} = {column} - make_interval(mins => %s) "  # nosec B608 - fixed names
              "WHERE token_hash = %s", minutes, digest(person.tok))


def make_due(reset_id):
    """Pretend the 24 hours are over."""
    admin_sql("UPDATE app.mfa_resets SET effective_at = now() - interval '1 second', "
              "requested_at = now() - interval '1 second' - make_interval(hours => %s) WHERE id = %s",
              RESET_DELAY_HOURS, reset_id)


def events(user_id):
    return [tuple(r) for r in admin_sql("SELECT kind, notify FROM app.identity_events WHERE user_id = %s "
                                        "ORDER BY created_at", user_id).fetchall()]


def audit_actions(chain_id, target_id):
    return [r[0] for r in admin_sql("SELECT action FROM app.audit_events WHERE chain_id = %s AND target_id = %s "
                                    "ORDER BY seq", chain_id, target_id).fetchall()]


def reset_status(reset_id):
    return admin_sql("SELECT status FROM app.mfa_resets WHERE id = %s", reset_id).fetchone()[0]


def unused_codes(user_id):
    return admin_sql("SELECT count(*) FROM app.recovery_codes WHERE user_id = %s AND used_at IS NULL",
                     user_id).fetchone()[0]


def factor_status(user_id):
    return [r[0] for r in admin_sql("SELECT status FROM app.mfa_factors WHERE user_id = %s", user_id).fetchall()]


@pytest.fixture
def org(svc, clock, tenant):
    a1 = Person(svc, tenant, "ORG_ADMIN").enroll(clock)
    a2 = Person(svc, tenant, "ORG_ADMIN").enroll(clock)
    user = Person(svc, tenant, "MANAGER").enroll(clock)
    return a1, a2, user


# The normal reset, started by another admin
def test_mfa05_reset_of_oneself_is_rejected(svc, org):
    a1, _, _ = org
    assert code_of(svc.request_mfa_reset, a1.tok, a1.id) == "FORBIDDEN"


def test_mfa05_non_admin_cannot_request_a_reset(svc, org):
    _, a2, user = org
    assert code_of(svc.request_mfa_reset, user.tok, a2.id) == "FORBIDDEN"


def test_mfa05_admin_without_mfa_is_rejected(svc, clock, tenant, org):
    _, _, user = org
    bare = Person(svc, tenant, "ORG_ADMIN")
    assert code_of(svc.request_mfa_reset, bare.tok, user.id) == "MFA_REQUIRED"


def test_mfa05_admin_without_recent_password_or_recent_mfa_is_rejected(svc, org):
    a1, _, user = org
    age(a1, "reauth_at", FRESH_MINUTES + 1)
    assert code_of(svc.request_mfa_reset, a1.tok, user.id) == "REAUTH_REQUIRED"
    svc.reauthenticate(a1.tok, PASSWORD)
    age(a1, "mfa_verified_at", FRESH_MINUTES + 1)  # good enough for ordinary work, but not recent
    assert code_of(svc.request_mfa_reset, a1.tok, user.id) == "REAUTH_REQUIRED"


def test_mfa05_reset_waits_for_the_delay_then_revokes_factor_codes_and_sessions(svc, org):
    """complete_due_mfa_resets() works on all tenants, and an old database can hold due resets of earlier runs. So this
    looks only at its own rows and never at the number it returns."""
    a1, a2, user = org
    rid = svc.request_mfa_reset(a1.tok, user.id)
    later = svc.request_mfa_reset(a1.tok, a2.id)
    hours = admin_sql("SELECT extract(epoch FROM effective_at - requested_at) / 3600 FROM app.mfa_resets "
                      "WHERE id = %s", rid).fetchone()[0]
    assert round(hours) == RESET_DELAY_HOURS == 24
    svc.complete_due_mfa_resets()
    assert reset_status(rid) == "PENDING", "the 24 hours are not over"
    assert factor_status(user.id) == ["ACTIVE"] and unused_codes(user.id) == 10 and svc.validate(user.tok) is not None
    make_due(rid)
    svc.complete_due_mfa_resets()
    assert reset_status(rid) == "COMPLETED"
    assert factor_status(user.id) == ["REVOKED"] and unused_codes(user.id) == 0 and svc.validate(user.tok) is None
    assert reset_status(later) == "PENDING" and factor_status(a2.id) == ["ACTIVE"], "only the one that was due"
    svc.complete_due_mfa_resets()  # a second run must not do it again, see the audit list below
    assert ("MFA_RESET_REQUESTED", "USER_AND_ORG_ADMINS") in events(user.id)
    assert ("MFA_RESET_COMPLETED", "USER_AND_ORG_ADMINS") in events(user.id)
    assert audit_actions(user.tenant, user.id)[-3:] == ["MFA_RESET_REQUESTED", "MFA_RESET_COMPLETED", "SESSIONS_REVOKED"]


def test_mfa05_after_reset_flagged_permissions_are_off_until_a_new_totp(svc, clock, org):
    a1, _, user = org
    make_due(svc.request_mfa_reset(a1.tok, user.id))
    svc.complete_due_mfa_resets()
    user.tok = svc.create_session(user.id, user.tenant)
    assert code_of(svc.authorize, user.tok, "approval.decide.production") == "MFA_REQUIRED"
    user.enroll(clock)
    assert svc.authorize(user.tok, "approval.decide.production").user_id == user.id


def test_mfa05_only_one_pending_reset_per_user(svc, org):
    a1, a2, user = org
    svc.request_mfa_reset(a1.tok, user.id)
    assert code_of(svc.request_mfa_reset, a2.tok, user.id) == "RESET_PENDING"


def test_mfa05_the_user_can_cancel_and_then_nothing_happens(svc, org):
    a1, _, user = org
    rid = svc.request_mfa_reset(a1.tok, user.id)
    svc.cancel_mfa_reset(user.tok, rid)
    make_due(rid)
    svc.complete_due_mfa_resets()
    assert reset_status(rid) == "CANCELLED" and factor_status(user.id) == ["ACTIVE"]
    assert code_of(svc.cancel_mfa_reset, user.tok, rid) == "RESET_CLOSED"
    assert ("MFA_RESET_CANCELLED", "USER_AND_ORG_ADMINS") in events(user.id)
    assert "MFA_RESET_CANCELLED" in audit_actions(user.tenant, user.id)


def test_mfa05_another_admin_can_cancel_but_an_ordinary_member_cannot(svc, tenant, clock, org):
    a1, a2, user = org
    other = Person(svc, tenant, "MANAGER").enroll(clock)
    rid = svc.request_mfa_reset(a1.tok, user.id)
    assert code_of(svc.cancel_mfa_reset, other.tok, rid) == "FORBIDDEN"
    svc.cancel_mfa_reset(a2.tok, rid)


def test_mfa05_other_tenants_cannot_see_or_target(svc, clock, org):
    a1, _, user = org
    t2 = svc.create_tenant("Other")
    stranger = Person(svc, t2, "ORG_ADMIN").enroll(clock)
    rid = svc.request_mfa_reset(a1.tok, user.id)
    assert code_of(svc.cancel_mfa_reset, stranger.tok, rid) == "NOT_FOUND"
    assert code_of(svc.cancel_mfa_reset, stranger.tok, uuid.uuid4()) == "NOT_FOUND"
    assert code_of(svc.request_mfa_reset, stranger.tok, user.id) == "NOT_A_MEMBER"


def test_mfa05_database_rejects_a_self_requested_reset_row(svc, org):
    a1, _, _ = org
    with pytest.raises(Exception, match='"mfa_resets_check"'):  # the rule about the person, not the one about the delay
        admin_sql("INSERT INTO app.mfa_resets (tenant_id, target_user_id, requested_by, effective_at) "
                  "VALUES (%s, %s, %s, now() + interval '1 day')", a1.tenant, a1.id, a1.id)


# The command line reset for an organisation's only admin
@pytest.mark.parametrize("admin_ref, owner_ref", [
    ("", "CONF_OWNER_1"), ("CONF_ADMIN_1", ""), ("CONF_SAME", "CONF_SAME"),
    ("free text with spaces", "CONF_OWNER_1"), (None, "CONF_OWNER_1"),
])
def test_mfa08_two_distinct_confirmation_references_are_required(svc, tenant, clock, admin_ref, owner_ref):
    sole = Person(svc, tenant, "ORG_ADMIN").enroll(clock)
    assert code_of(svc.platform_mfa_reset, tenant, sole.id, admin_ref, owner_ref) == "CONFIRMATION_REQUIRED"
    assert factor_status(sole.id) == ["ACTIVE"]


def test_mfa08_only_for_the_sole_org_admin(svc, org):
    a1, _, user = org
    assert code_of(svc.platform_mfa_reset, a1.tenant, a1.id, "CONF_A_1", "CONF_O_1") == "NOT_SOLE_ADMIN"
    assert code_of(svc.platform_mfa_reset, a1.tenant, user.id, "CONF_A_1", "CONF_O_1") == "NOT_SOLE_ADMIN"
    assert factor_status(a1.id) == ["ACTIVE"] and factor_status(user.id) == ["ACTIVE"]


def test_mfa08_sole_admin_reset_is_immediate_and_audited(svc, tenant, clock):
    sole = Person(svc, tenant, "ORG_ADMIN").enroll(clock)
    svc.platform_mfa_reset(tenant, sole.id, "CONF_ADMIN_7", "CONF_OWNER_9")
    assert factor_status(sole.id) == ["REVOKED"] and svc.validate(sole.tok) is None
    row = admin_sql("SELECT payload FROM app.audit_events WHERE chain_id = %s AND action = 'PLATFORM_MFA_RESET' "
                    "AND target_id = %s", tenant, sole.id).fetchone()
    assert row[0] == {"admin_confirmation": "CONF_ADMIN_7", "owner_confirmation": "CONF_OWNER_9"}
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as v:
        v.autocommit = True
        assert audit.verify(v, audit.AuditKeys.from_env(), tenant) == []


def load_cli():
    """tools/ is not a package, so the script has to be loaded by its path."""
    path = Path(__file__).resolve().parent.parent / "tools" / "platform_mfa_reset.py"
    spec = importlib.util.spec_from_file_location("platform_mfa_reset", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mfa08_command_line_refuses_then_succeeds(svc, tenant, clock):
    cli = load_cli()
    sole = Person(svc, tenant, "ORG_ADMIN").enroll(clock)
    base = ["--tenant", str(tenant), "--user", str(sole.id)]
    assert cli.main(base + ["--admin-confirmation", "SAME_1", "--owner-confirmation", "SAME_1"]) == 2
    assert factor_status(sole.id) == ["ACTIVE"]
    with pytest.raises(SystemExit):
        cli.main(base + ["--admin-confirmation", "CONF_A_2"])  # the owner's confirmation is missing
    assert cli.main(base + ["--admin-confirmation", "CONF_A_2", "--owner-confirmation", "CONF_O_3"]) == 0
    assert factor_status(sole.id) == ["REVOKED"]


# Password and code from the last five minutes
def test_authz02_role_change_needs_recent_password_and_recent_mfa(svc, org):
    a1, _, user = org
    age(a1, "reauth_at", FRESH_MINUTES + 1)
    assert code_of(svc.set_role, a1.tok, user.id, "EMPLOYEE") == "REAUTH_REQUIRED"
    assert code_of(svc.reauthenticate, a1.tok, "wrong password entirely") == "INVALID_CREDENTIALS"
    assert code_of(svc.set_role, a1.tok, user.id, "EMPLOYEE") == "REAUTH_REQUIRED"  # a wrong password does not count
    svc.reauthenticate(a1.tok, PASSWORD)
    svc.set_role(a1.tok, user.id, "EMPLOYEE")
    age(a1, "mfa_verified_at", FRESH_MINUTES + 1)
    assert code_of(svc.set_role, a1.tok, user.id, "MANAGER") == "REAUTH_REQUIRED"
    assert "REAUTHENTICATED" in [r[0] for r in admin_sql(
        "SELECT action FROM app.audit_events WHERE chain_id = %s AND actor_id = %s", a1.tenant, a1.id).fetchall()]


def test_authz02_fresh_window_is_five_minutes(svc, org):
    a1, _, user = org
    assert FRESH_MINUTES == 5
    age(a1, "reauth_at", FRESH_MINUTES - 1)
    svc.set_role(a1.tok, user.id, "EMPLOYEE")
    age(a1, "reauth_at", 2)
    assert code_of(svc.set_role, a1.tok, user.id, "MANAGER") == "REAUTH_REQUIRED"


def test_authz02_ordinary_actions_do_not_need_reauthentication(svc, org):
    a1, _, _ = org
    age(a1, "reauth_at", 60)
    assert svc.authorize(a1.tok, "user.manage").user_id == a1.id
