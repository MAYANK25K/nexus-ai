"""The scheduler with its real jobs against a real PostgreSQL, and the job that closes requests nobody answered.

Without a database these tests are skipped. CI sets REQUIRE_DB=1, then a missing database is an error."""
import os

import psycopg
import pytest

from db.conn import connect
from nexus_api.approvals.service import ApprovalService
from nexus_api.audit.anchor import DirectoryAnchorStore
from nexus_api.execution.executor import SimulatedRestartExecutor
from nexus_api.execution.service import JOB_KIND, ExecutionService
from nexus_api.scheduler import Scheduler, build_jobs
from nexus_api.tools.simulated_mcp import SimulatedMcpServer
from ops.alerts import AlertChannel
from test_approvals_db import action, apr, chain_ok, clock, org, owner_sql, svc, tenant  # noqa: F401  (fixtures)
from test_execution_db import anchor_healthy, approved, execution, exs, queue, restarts, server  # noqa: F401  (fixtures)
from test_execution import restart
from test_mfa_db import admin_sql, env  # noqa: F401
from test_mfa_reset_db import make_due


def run_execution_job(server, channel=None):  # noqa: F811
    jobs, close = build_jobs(executor=SimulatedRestartExecutor(server, timeout_seconds=5),
                             channel=channel or AlertChannel())
    try:
        next(j for j in jobs if j.name == "execution").fn()
    finally:
        close()


def status_of(aid):
    return admin_sql("SELECT status FROM app.approval_requests WHERE id = %s", aid).fetchone()[0]


def audit_actions(chain, target):
    return [r[0] for r in admin_sql("SELECT action FROM app.audit_events WHERE chain_id = %s AND target_id = %s "
                                    "ORDER BY seq", chain, target).fetchall()]


def age(aid):
    owner_sql("UPDATE app.approval_requests SET created_at = created_at - interval '2 hours', "
              "expires_at = expires_at - interval '2 hours' WHERE id = %s", aid)


# Closing old requests
def test_sweeper_expires_only_old_pending_and_audits_each(apr, org, tenant):  # noqa: F811
    old = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    fresh = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    age(old.id)
    assert apr.expire_pending() >= 1
    assert status_of(old.id) == "EXPIRED" and status_of(fresh.id) == "PENDING"
    assert audit_actions(tenant, old.id)[-1] == "APPROVAL_EXPIRED" and "APPROVAL_EXPIRED" not in audit_actions(tenant, fresh.id)
    assert apr.expire_pending() == 0  # nothing left to do, so no second audit event
    assert audit_actions(tenant, old.id).count("APPROVAL_EXPIRED") == 1
    assert chain_ok(tenant)


def test_sweeper_never_touches_decided_or_consumed_approvals(apr, org, tenant):  # noqa: F811
    decided = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    apr.decide(org["op"].tok, decided.id, True, decided.action_hash)
    rejected = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    apr.decide(org["op"].tok, rejected.id, False, rejected.action_hash)
    age(decided.id)
    age(rejected.id)
    apr.expire_pending()
    assert status_of(decided.id) == "APPROVED" and status_of(rejected.id) == "REJECTED"
    assert "APPROVAL_EXPIRED" not in audit_actions(tenant, decided.id)


def test_sweeper_status_guard_is_in_the_sql_when_the_row_changes_meanwhile(apr, org, tenant, monkeypatch):  # noqa: F811
    """Somebody decides after the sweeper made its list and before it makes the change. The decision has to stay."""
    from nexus_api.approvals import service as module
    a = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    age(a.id)
    real = module.connect

    def decide_after_listing(user, password, *rest):
        conn = real(user, password, *rest)
        if user == "nexus_job_claim":
            execute = conn.execute

            def wrapped(sql, args=None):
                cur = execute(sql, args)
                if "approval_requests" in str(sql):
                    owner_sql("UPDATE app.approval_requests SET status = 'REJECTED', decided_by = %s, decided_at = now() "
                              "WHERE id = %s", org["op"].id, a.id)
                return cur
            conn.execute = wrapped
        return conn
    monkeypatch.setattr(module, "connect", decide_after_listing)
    apr.expire_pending()
    assert status_of(a.id) == "REJECTED" and "APPROVAL_EXPIRED" not in audit_actions(tenant, a.id)


def test_listing_role_sees_no_action_hash_or_user_columns(env):  # noqa: F811
    with connect("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"]) as c:
        c.execute("SELECT id, tenant_id, status, expires_at FROM approval_requests").fetchall()
        for column in ("action", "action_hash", "requested_by", "decided_by"):
            c.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(f"SELECT {column} FROM approval_requests")  # nosec B608 - fixed names
        c.rollback()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("UPDATE approval_requests SET status = 'EXPIRED'")


# All real jobs, one time
def test_once_does_all_five_duties(svc, clock, apr, exs, org, tenant, queue, server, tmp_path, monkeypatch):  # noqa: F811
    from test_mfa_reset_db import Person
    admins = (Person(svc, tenant, "ORG_ADMIN").enroll(clock), Person(svc, tenant, "ORG_ADMIN").enroll(clock))
    victim = Person(svc, tenant, "MANAGER").enroll(clock)
    rid = svc.request_mfa_reset(admins[0].tok, victim.id)
    make_due(rid)
    old = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    age(old.id)
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    store = DirectoryAnchorStore(tmp_path)

    jobs, close = build_jobs(executor=SimulatedRestartExecutor(server, timeout_seconds=5), anchor_store=store,
                             channel=AlertChannel())
    try:
        outcomes = Scheduler(jobs).run_once()
    finally:
        close()

    assert [(o.name, o.ok) for o in outcomes] == [("execution", True), ("reconciler", True), ("mfa_resets", True),
                                                  ("approvals", True), ("anchor", True)]
    assert execution(e.id)[:3] == ("SUCCEEDED", 1, "VERIFIED") and restarts(server) == 1
    assert admin_sql("SELECT status FROM app.mfa_resets WHERE id = %s", rid).fetchone()[0] == "COMPLETED"
    assert status_of(old.id) == "EXPIRED" and audit_actions(tenant, old.id)[-1] == "APPROVAL_EXPIRED"
    written = store.read_all()
    assert len(written) == 1 and written[0]["heads"]
    assert chain_ok(tenant)


def test_once_isolates_a_failing_job_against_the_database(svc, apr, exs, org, tenant, queue, server, tmp_path):  # noqa: F811
    """The folder for the audit copies is missing, so that job fails. The others still do their work."""
    old = apr.request(org["req"].tok, action(env="NONPROD", risk="LOW"))
    age(old.id)
    jobs, close = build_jobs(executor=SimulatedRestartExecutor(server, timeout_seconds=5),
                             anchor_store=DirectoryAnchorStore(tmp_path / "missing"), channel=AlertChannel())
    try:
        outcomes = Scheduler(jobs).run_once()
    finally:
        close()
    by = {o.name: o for o in outcomes}
    assert by["anchor"].ok is False and by["anchor"].code == "ANCHOR_NOT_WRITTEN"
    assert all(by[n].ok for n in ("execution", "reconciler", "mfa_resets", "approvals"))
    assert status_of(old.id) == "EXPIRED"


def test_execution_job_runs_until_the_queue_is_idle(apr, exs, org, tenant, queue, server):  # noqa: F811
    ids = []
    for _ in range(3):
        a = approved(apr, org, restart())
        ids.append(exs.submit(tenant, a.id, restart()).id)
    run_execution_job(server)
    assert [execution(i)[0] for i in ids] == ["SUCCEEDED"] * 3


def test_queue_04_a_dead_job_sends_an_alert_from_the_real_scheduler(tenant, queue, server):  # noqa: F811
    job_id = queue.enqueue(tenant, JOB_KIND, {"not": "a real job"})
    sent = []

    class Channel:
        def send(self, alert):
            sent.append(alert)

    run_execution_job(server, Channel())
    assert [a.title for a in sent] == ["Job moved to dead-letter"] and str(job_id) in sent[0].body


def test_two_schedulers_never_share_a_worker_name(apr, exs, org, tenant, queue, server):  # noqa: F811
    names = set()
    for _ in range(2):  # the same process id both times, like two containers
        e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
        run_execution_job(server)
        names.add(execution(e.id)[3])
    assert len(names) == 2
