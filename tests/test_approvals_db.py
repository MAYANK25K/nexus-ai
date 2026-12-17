"""Approvals against a real PostgreSQL: who may decide, what a decision is tied to, and what happens when two people or
two workers arrive at the same moment. The ids in the test names are listed in docs/SECURITY_TEST_PLAN.md.

Without a database these tests are skipped. CI sets REQUIRE_DB=1, then a missing database is an error."""
import os
import secrets
import threading
import uuid

import psycopg
import pytest

from db.conn import connect, connect_admin
from nexus_api.approvals import service as approvals_module
from nexus_api.approvals.service import ApprovalError, ApprovalService, action_hash
from nexus_api.audit import chain as audit
from nexus_api.identity.mfa import MfaService
from nexus_api.identity.sessions import FRESH_MINUTES
from test_mfa_db import Clock, Person, admin_sql, env  # noqa: F401  (env is a fixture)
from test_mfa_reset_db import age


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def svc(env, clock):  # noqa: F811
    return MfaService(mfa_key=secrets.token_bytes(32), clock=clock)


@pytest.fixture
def apr(svc):
    return ApprovalService(svc)


@pytest.fixture
def tenant(svc):
    return svc.create_tenant("Acme")


@pytest.fixture
def org(svc, clock, tenant):
    """Two operators, who may approve outside production, and two managers, who may approve in production."""
    return {"req": Person(svc, tenant, "IT_OPERATOR").enroll(clock),
            "op": Person(svc, tenant, "IT_OPERATOR").enroll(clock),
            "mgr": Person(svc, tenant, "MANAGER").enroll(clock),
            "mgr2": Person(svc, tenant, "MANAGER").enroll(clock)}


def action(env="PRODUCTION", risk="HIGH", **args):
    return {"tool": "service.restart", "args": {"service": "web", **args}, "environment": env,
            "target_id": "host-42", "risk": risk}


def code_of(fn, *args, **kw):
    with pytest.raises(ApprovalError) as exc:
        fn(*args, **kw)
    return str(exc.value)


def state(aid):
    return admin_sql("SELECT status, decided_by, consumed_at IS NOT NULL FROM app.approval_requests WHERE id = %s",
                     aid).fetchone()


def audit_rows(chain_id, target_id):
    return [(r[0], r[1]) for r in admin_sql(
        "SELECT action, payload FROM app.audit_events WHERE chain_id = %s AND target_id = %s ORDER BY seq",
        chain_id, target_id).fetchall()]


def owner_sql(sql, *args):
    """Plays an attacker with full database access. This setting switches the row triggers off."""
    with connect_admin() as a:
        a.execute("SET session_replication_role = replica")
        a.execute(sql, args)
        a.commit()


def chain_ok(chain_id):
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as v:
        return audit.verify(v, audit.AuditKeys.from_env(), chain_id) == []


# Asking
def test_request_stores_the_bound_hash_and_is_audited(apr, org, tenant):
    a = apr.request(org["req"].tok, action(), expires_in_minutes=15)
    assert a.status == "PENDING" and a.requested_by == org["req"].id and a.tenant_id == tenant
    assert a.action == action() and a.action_hash == action_hash(tenant, a.id, a.expires_at, action())
    minutes = admin_sql("SELECT extract(epoch FROM expires_at - created_at) / 60 FROM app.approval_requests "
                        "WHERE id = %s", a.id).fetchone()[0]
    assert round(minutes) == 15
    assert audit_rows(tenant, a.id) == [("APPROVAL_REQUESTED", {"risk": "HIGH", "environment": "PRODUCTION",
                                                                "expires_in_minutes": 15})]
    assert approvals_module.DEFAULT_EXPIRY_MINUTES == 30
    assert apr.request(org["req"].tok, action()).expires_at > a.expires_at


def test_only_action_request_permission_can_request(svc, apr, clock, tenant, org):
    for role in ("EMPLOYEE", "MANAGER", "ORG_ADMIN", "AUDITOR"):
        p = Person(svc, tenant, role).enroll(clock)
        assert code_of(apr.request, p.tok, action()) == "FORBIDDEN"
    assert code_of(apr.request, "not-a-real-session-token-xxxxxxxxxx", action()) == "SESSION_INVALID"
    assert code_of(apr.request, org["req"].tok, {"tool": "x"}) == "ACTION_INVALID"
    for bad in (0, approvals_module.MAX_EXPIRY_MINUTES + 1, True, "30"):
        assert code_of(apr.request, org["req"].tok, action(), expires_in_minutes=bad) == "EXPIRY_INVALID", bad


# The decision is tied to one exact action
def test_apr01_presented_hash_that_differs_is_rejected_and_nothing_is_approved(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    forged = action_hash(tenant, a.id, a.expires_at, action(service="db"))
    for presented in (forged, "0" * 64, a.action_hash.upper(), "", None):
        assert code_of(apr.decide, org["mgr"].tok, a.id, True, presented) == "HASH_MISMATCH"
    assert state(a.id) == ("PENDING", None, False)
    assert code_of(apr.consume, tenant, a.id, action()) == "NOT_APPROVED"
    assert code_of(apr.consume, tenant, a.id, action(service="db")) == "NOT_APPROVED"
    assert ("APPROVAL_DECISION_DENIED", {"code": "HASH_MISMATCH"}) in audit_rows(tenant, a.id)


def test_apr01_action_rewritten_in_the_database_cannot_be_approved(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    with pytest.raises(psycopg.errors.InsufficientPrivilege):  # the trigger stops even the owner of the table
        admin_sql("UPDATE app.approval_requests SET action = action || '{\"target_id\": \"host-1\"}' WHERE id = %s", a.id)
    owner_sql("UPDATE app.approval_requests SET action = jsonb_set(action, '{args,service}', '\"db\"') WHERE id = %s", a.id)
    assert code_of(apr.decide, org["mgr"].tok, a.id, True, a.action_hash) == "HASH_MISMATCH"
    assert state(a.id) == ("PENDING", None, False)


def test_apr01_a_broken_stored_action_is_refused_and_audited(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    owner_sql("UPDATE app.approval_requests SET action = action - 'risk' WHERE id = %s", a.id)
    assert code_of(apr.decide, org["mgr"].tok, a.id, True, a.action_hash) == "HASH_MISMATCH"
    assert audit_rows(tenant, a.id)[-1] == ("APPROVAL_DECISION_DENIED", {"code": "HASH_MISMATCH"})


def test_apr01_apr07_rewritten_columns_do_not_open_a_production_action_to_an_operator(apr, org, tenant):
    """The columns say NONPROD and LOW, the hashed action still says PRODUCTION and HIGH."""
    a = apr.request(org["req"].tok, action())
    owner_sql("UPDATE app.approval_requests SET environment = 'NONPROD', risk = 'LOW' WHERE id = %s", a.id)
    assert code_of(apr.decide, org["op"].tok, a.id, True, a.action_hash) == "HASH_MISMATCH"
    b = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, b.id, True, b.action_hash)
    apr.consume(tenant, b.id, action())
    owner_sql("UPDATE app.approval_requests SET risk = 'LOW' WHERE id = %s", b.id)  # would skip the pause for risky work
    assert code_of(apr.assert_dispatchable, tenant, b.id) == "HASH_MISMATCH"


def test_app_role_cannot_rewrite_the_action_or_delete(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(tenant),))
        for sql in ("UPDATE approval_requests SET action = '{}'::jsonb WHERE id = %s",
                    "UPDATE approval_requests SET action_hash = repeat('0', 64) WHERE id = %s",
                    "UPDATE approval_requests SET expires_at = now() + interval '1 year' WHERE id = %s",
                    "DELETE FROM approval_requests WHERE id = %s"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(sql, (a.id,))
            c.rollback()
        c.execute("SELECT set_config('app.tenant_id', '', false)")
        assert c.execute("SELECT count(*) FROM approval_requests").fetchone()[0] == 0  # no tenant, no rows


# Too late
def expire(aid):
    owner_sql("UPDATE app.approval_requests SET created_at = created_at - interval '2 hours', "
              "expires_at = expires_at - interval '2 hours' WHERE id = %s", aid)


def test_apr02_expired_approval_is_rejected_and_becomes_expired(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    expire(a.id)
    assert code_of(apr.decide, org["mgr"].tok, a.id, True, a.action_hash) == "EXPIRED"
    assert state(a.id) == ("EXPIRED", None, False)
    assert code_of(apr.decide, org["mgr"].tok, a.id, True, a.action_hash) == "NOT_PENDING"
    assert [r[0] for r in audit_rows(tenant, a.id)] == ["APPROVAL_REQUESTED", "APPROVAL_EXPIRED",
                                                        "APPROVAL_DECISION_DENIED"]


def test_apr02_approved_but_expired_cannot_be_executed(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, a.id, True, a.action_hash)
    owner_sql("UPDATE app.approval_requests SET created_at = created_at - interval '2 hours', "
              "expires_at = expires_at - interval '2 hours', decided_at = decided_at - interval '2 hours' "
              "WHERE id = %s", a.id)
    assert code_of(apr.assert_executable, tenant, a.id, action()) == "EXPIRED"
    assert code_of(apr.consume, tenant, a.id, action()) == "EXPIRED"
    assert state(a.id) == ("APPROVED", org["mgr"].id, False)


# Two people decide at the same moment
def test_apr03_concurrent_decisions_exactly_one_wins(svc, apr, clock, tenant, org):
    deciders = [org["mgr"], org["mgr2"]] + [Person(svc, tenant, "MANAGER").enroll(clock) for _ in range(4)]
    a = apr.request(org["req"].tok, action())
    barrier, check = threading.Barrier(len(deciders)), apr._decision_error

    def slow_check(*args):
        found = check(*args)
        try:
            barrier.wait(timeout=3)  # times out, because the row lock lets only one thread get here
        except threading.BrokenBarrierError:
            pass
        return found

    apr._decision_error = slow_check
    results = []

    def attempt(p, approve):
        try:
            results.append(("WON", apr.decide(p.tok, a.id, approve, a.action_hash).status))
        except ApprovalError as exc:
            results.append(("LOST", str(exc)))
        except Exception as exc:  # a crash is not the same as losing cleanly
            results.append(("ERROR", type(exc).__name__))

    threads = [threading.Thread(target=attempt, args=(p, i % 2 == 0)) for i, p in enumerate(deciders)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    won = [r for r in results if r[0] == "WON"]
    assert len(won) == 1, results
    assert [r for r in results if r[0] != "WON"] == [("LOST", "NOT_PENDING")] * (len(deciders) - 1), results
    final = state(a.id)
    assert final[0] == won[0][1] and final[1] in {p.id for p in deciders}
    decided = [r for r in audit_rows(tenant, a.id) if r[0] in ("APPROVAL_APPROVED", "APPROVAL_REJECTED")]
    assert len(decided) == 1


def test_apr03_a_final_decision_is_final_even_for_the_owner(apr, org, tenant):
    """Goes around the application: the trigger alone has to refuse this."""
    a = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, a.id, True, a.action_hash)
    for sql, args in (("UPDATE app.approval_requests SET status = 'REJECTED' WHERE id = %s", (a.id,)),
                      ("UPDATE app.approval_requests SET status = 'PENDING', decided_by = NULL, decided_at = NULL "
                       "WHERE id = %s", (a.id,)),
                      ("UPDATE app.approval_requests SET decided_by = %s WHERE id = %s", (org["mgr2"].id, a.id))):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            admin_sql(sql, *args)
    assert state(a.id) == ("APPROVED", org["mgr"].id, False)


# An approval works once
def test_apr05_a_used_approval_cannot_be_replayed(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, a.id, True, a.action_hash)
    assert apr.assert_executable(tenant, a.id, action()).status == "APPROVED"
    used = apr.consume(tenant, a.id, action())
    assert used.consumed_at is not None
    assert code_of(apr.consume, tenant, a.id, action()) == "ALREADY_CONSUMED"
    assert code_of(apr.assert_executable, tenant, a.id, action()) == "ALREADY_CONSUMED"
    assert code_of(apr.decide, org["mgr2"].tok, a.id, True, a.action_hash) == "NOT_PENDING"
    assert [r[0] for r in audit_rows(tenant, a.id)].count("APPROVAL_CONSUMED") == 1


def test_apr05_concurrent_consumers_exactly_one_wins(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, a.id, True, a.action_hash)
    barrier, results = threading.Barrier(8), []

    def attempt():
        barrier.wait(timeout=20)
        try:
            results.append(apr.consume(tenant, a.id, action()).id)
        except ApprovalError as exc:
            results.append(str(exc))
        except Exception as exc:
            results.append(type(exc).__name__)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count(a.id) == 1 and results.count("ALREADY_CONSUMED") == 7, results


def test_rejected_request_is_never_executable(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    assert apr.decide(org["mgr"].tok, a.id, False, a.action_hash).status == "REJECTED"
    assert code_of(apr.consume, tenant, a.id, action()) == "NOT_APPROVED"
    assert state(a.id) == ("REJECTED", org["mgr"].id, False)


# Nobody approves their own request
def test_apr06_requester_cannot_approve_own_request(apr, org, tenant):
    a = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))  # an operator may approve this kind
    assert code_of(apr.decide, org["req"].tok, a.id, True, a.action_hash) == "SELF_APPROVAL"
    assert code_of(apr.decide, org["req"].tok, a.id, False, a.action_hash) == "SELF_APPROVAL"
    assert state(a.id) == ("PENDING", None, False)
    assert ("APPROVAL_DECISION_DENIED", {"code": "SELF_APPROVAL"}) in audit_rows(tenant, a.id)
    with pytest.raises(psycopg.errors.CheckViolation):  # and the database refuses it too
        owner_sql("UPDATE app.approval_requests SET status = 'APPROVED', decided_by = requested_by, "
                  "decided_at = now() WHERE id = %s", a.id)
    assert apr.decide(org["op"].tok, a.id, True, a.action_hash).status == "APPROVED"


# Only the right role
def test_apr07_wrong_role_is_forbidden(svc, apr, clock, tenant, org):
    prod = apr.request(org["req"].tok, action(env="PRODUCTION", risk="LOW"))
    nonprod = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    for role in ("EMPLOYEE", "ORG_ADMIN", "AUDITOR", "IT_OPERATOR"):
        p = Person(svc, tenant, role).enroll(clock)
        assert code_of(apr.decide, p.tok, prod.id, True, prod.action_hash) == "FORBIDDEN", role
    for role in ("EMPLOYEE", "ORG_ADMIN", "AUDITOR", "MANAGER"):
        p = Person(svc, tenant, role).enroll(clock)
        assert code_of(apr.decide, p.tok, nonprod.id, True, nonprod.action_hash) == "FORBIDDEN", role
    unenrolled = Person(svc, tenant, "MANAGER")
    assert code_of(apr.decide, unenrolled.tok, prod.id, True, prod.action_hash) == "MFA_REQUIRED"
    assert state(prod.id)[0] == state(nonprod.id)[0] == "PENDING"
    assert ("APPROVAL_DECISION_DENIED", {"code": "FORBIDDEN"}) in audit_rows(tenant, prod.id)
    assert apr.decide(org["mgr"].tok, prod.id, True, prod.action_hash).status == "APPROVED"
    assert apr.decide(org["op"].tok, nonprod.id, True, nonprod.action_hash).status == "APPROVED"


# Other tenants
def test_apr08_cross_tenant_approver_gets_not_found_and_an_audit_event(svc, apr, clock, tenant, org):
    a = apr.request(org["req"].tok, action())
    other = svc.create_tenant("Other")
    outsider = Person(svc, other, "MANAGER").enroll(clock)
    before = audit_rows(tenant, a.id)
    missing = uuid.uuid4()
    assert code_of(apr.decide, outsider.tok, a.id, True, a.action_hash) == "NOT_FOUND"
    assert code_of(apr.decide, outsider.tok, missing, True, a.action_hash) == "NOT_FOUND"  # the same answer
    assert code_of(apr.decide, outsider.tok, "not-a-uuid", True, a.action_hash) == "NOT_FOUND"
    assert code_of(apr.get, outsider.tok, a.id) == "NOT_FOUND"
    assert code_of(apr.cancel, outsider.tok, a.id) == "NOT_FOUND"
    assert code_of(apr.consume, other, a.id, action()) == "NOT_FOUND"  # a worker with the wrong tenant
    assert state(a.id) == ("PENDING", None, False)
    assert audit_rows(tenant, a.id) == before  # nothing written into the victim's chain
    seen = admin_sql("SELECT actor_id, payload FROM app.audit_events WHERE chain_id = %s AND target_id = %s "
                     "AND action = 'APPROVAL_NOT_FOUND' ORDER BY seq", other, a.id).fetchall()
    assert [(r[0], r[1]) for r in seen] == [(outsider.id, {"op": "DECIDE"}), (outsider.id, {"op": "READ"}),
                                            (outsider.id, {"op": "CANCEL"}), (None, {"op": "CONSUME"})]
    assert admin_sql("SELECT count(*) FROM app.audit_events WHERE chain_id = %s AND target_id = %s "
                     "AND action = 'APPROVAL_NOT_FOUND'", other, missing).fetchone()[0] == 1
    assert chain_ok(other) and chain_ok(tenant)


def test_get_is_for_the_requester_and_approvers_only(svc, apr, clock, tenant, org):
    a = apr.request(org["req"].tok, action())
    assert apr.get(org["req"].tok, a.id).action_hash == a.action_hash
    assert apr.get(org["mgr"].tok, a.id).action == action()
    assert code_of(apr.get, org["op"].tok, a.id) == "FORBIDDEN"  # an operator may not decide in production
    assert code_of(apr.get, Person(svc, tenant, "EMPLOYEE").tok, a.id) == "FORBIDDEN"


# The action was changed after the yes
def test_apr11_changed_arguments_after_approval_need_a_new_approval(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, a.id, True, a.action_hash)
    changed = [action(service="db"), action(force=True), action(env="NONPROD"), action(risk="LOW"),
               dict(action(), target_id="host-43"), dict(action(), tool="service.stop"), {"tool": "broken"}]
    for other in changed:
        assert code_of(apr.assert_executable, tenant, a.id, other) == "HASH_MISMATCH"
        assert code_of(apr.consume, tenant, a.id, other) == "HASH_MISMATCH"
    assert state(a.id) == ("APPROVED", org["mgr"].id, False)
    assert ("APPROVAL_USE_DENIED", {"op": "CONSUME", "code": "HASH_MISMATCH"}) in audit_rows(tenant, a.id)
    assert apr.consume(tenant, a.id, action()).consumed_at is not None
    b = apr.request(org["req"].tok, action(service="db"))  # the changed action needs its own yes
    assert b.action_hash != a.action_hash


# Taken back by the requester
def test_apr12_cancelled_request_cannot_be_approved(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    assert code_of(apr.cancel, org["mgr"].tok, a.id) == "FORBIDDEN"
    assert apr.cancel(org["req"].tok, a.id).status == "CANCELLED"
    assert code_of(apr.decide, org["mgr"].tok, a.id, True, a.action_hash) == "NOT_PENDING"
    assert code_of(apr.cancel, org["req"].tok, a.id) == "NOT_PENDING"
    assert code_of(apr.consume, tenant, a.id, action()) == "NOT_APPROVED"
    assert state(a.id) == ("CANCELLED", None, False)


# Risky actions need a fresh code
@pytest.mark.parametrize("risk", ["HIGH", "CRITICAL"])
def test_mfa06_high_and_critical_need_mfa_in_the_last_5_minutes(svc, apr, clock, org, risk):
    mgr = org["mgr"]
    a = apr.request(org["req"].tok, action(risk=risk))
    age(mgr, "mfa_verified_at", FRESH_MINUTES + 1)  # the sign-in still counts, but the code is older than 5 minutes
    assert code_of(apr.decide, mgr.tok, a.id, True, a.action_hash) == "MFA_REQUIRED"
    assert state(a.id) == ("PENDING", None, False)
    mgr.tok = svc.verify_totp(mgr.tok, mgr.code(clock))  # a fresh TOTP check
    clock.t += 30
    assert apr.decide(mgr.tok, a.id, True, a.action_hash).status == "APPROVED"


@pytest.mark.parametrize("risk", ["LOW", "MEDIUM"])
def test_mfa06_low_and_medium_need_ordinary_mfa_only(apr, org, risk):
    mgr = org["mgr"]
    a = apr.request(org["req"].tok, action(risk=risk))
    age(mgr, "mfa_verified_at", FRESH_MINUTES + 1)
    assert apr.decide(mgr.tok, a.id, True, a.action_hash).status == "APPROVED"


# The audit log
def test_full_flow_is_audited_in_the_tenant_chain_and_the_chain_verifies(apr, org, tenant):
    a = apr.request(org["req"].tok, action())
    apr.decide(org["mgr"].tok, a.id, True, a.action_hash)
    apr.consume(tenant, a.id, action())
    rows = admin_sql("SELECT action, actor_id FROM app.audit_events WHERE chain_id = %s AND target_id = %s "
                     "ORDER BY seq", tenant, a.id).fetchall()
    assert [tuple(r) for r in rows] == [("APPROVAL_REQUESTED", org["req"].id), ("APPROVAL_APPROVED", org["mgr"].id),
                                        ("APPROVAL_CONSUMED", None)]
    assert chain_ok(tenant)
