"""Running approved actions against a real PostgreSQL. Most tests here are about bad luck: two workers at once, a worker
that dies after the call, a call that never answers, a job that points at another tenant. An action may never run twice.

Without a database these tests are skipped. CI sets REQUIRE_DB=1, then a missing database is an error."""
import os
import threading
import time
import uuid

import psycopg
import pytest

from db.conn import connect, connect_admin, conninfo_for
from nexus_api.approvals.service import ApprovalError
from nexus_api.execution.executor import SimulatedRestartExecutor
from nexus_api.execution.service import JOB_KIND, ExecutionService
from nexus_api.execution.worker import ExecutionWorker, Reconciler
from nexus_api.job_queue import Job, JobQueue
from nexus_api.tools.simulated_mcp import SimulatedMcpServer, target_id
from test_approvals_db import apr, chain_ok, clock, org, owner_sql, svc, tenant  # noqa: F401  (fixtures)
from test_mfa_db import Person, admin_sql, env  # noqa: F401
from test_execution import BrokenServer, SlowServer, restart


# Fixtures and small helpers
@pytest.fixture
def queue(env):  # noqa: F811
    admin_sql("TRUNCATE app.jobs")  # only this test's jobs can be claimed
    q = JobQueue(conninfo_for("nexus_app", os.environ["NEXUS_APP_PASSWORD"]),
                 conninfo_for("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"]), on_dead=lambda j: dead.append(j))
    dead = []
    q.dead = dead
    yield q
    q.close()


@pytest.fixture(autouse=True)
def anchor_healthy(env):  # noqa: F811
    """Says that the audit log was copied a moment ago. On an older test database HIGH actions would wait otherwise."""
    with connect_admin() as a:
        saved = a.execute("SELECT last_success_at, first_failure_at, paused FROM app.audit_anchor_state").fetchone()
        a.execute("UPDATE app.audit_anchor_state SET last_success_at = now(), first_failure_at = NULL, paused = false")
        a.commit()
    yield
    with connect_admin() as a:
        a.execute("UPDATE app.audit_anchor_state SET last_success_at = %s, first_failure_at = %s, paused = %s", saved)
        a.commit()


@pytest.fixture
def server():
    return SimulatedMcpServer()


@pytest.fixture
def exs(apr):  # noqa: F811
    return ExecutionService(apr)


def make_worker(queue, apr, srv, name="w1", timeout=5.0, lease=30):  # noqa: F811
    return ExecutionWorker(queue, apr, SimulatedRestartExecutor(srv, timeout_seconds=timeout), name,
                           lease_seconds=lease)


def reconciler(srv, grace=0):
    return Reconciler(SimulatedRestartExecutor(srv, timeout_seconds=2), grace_seconds=grace)


def approved(apr, org, act):  # noqa: F811
    a = apr.request(org["req"].tok, act)
    approver = org["mgr"] if act["environment"] == "PRODUCTION" else org["op"]
    apr.decide(approver.tok, a.id, True, a.action_hash)
    return a


def execution(eid):
    return admin_sql("SELECT status, attempts, outcome_code, worker_id FROM app.executions WHERE id = %s",
                     eid).fetchone()


def job(job_id):
    return admin_sql("SELECT status, attempts, last_error_code FROM app.jobs WHERE id = %s", job_id).fetchone()


def events(chain_id, target_id_):
    return [(r[0], r[1]) for r in admin_sql(
        "SELECT action, payload FROM app.audit_events WHERE chain_id = %s AND target_id = %s ORDER BY seq",
        chain_id, target_id_).fetchall()]


def hold(job_id):
    admin_sql("UPDATE app.jobs SET run_after = now() + interval '1 hour' WHERE id = %s", job_id)


def release(job_id):
    admin_sql("UPDATE app.jobs SET run_after = now() - interval '1 second' WHERE id = %s", job_id)


def restarts(srv, act=None):
    act = act or restart()
    return srv.restart_count(act["args"]["service"], act["environment"])


# Using the approval and queueing the job happen together
def test_submit_consumes_and_queues_in_one_transaction(apr, exs, org, tenant, queue):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    assert (e.status, e.attempts, e.approval_id, e.tenant_id) == ("QUEUED", 0, a.id, tenant)
    row = admin_sql("SELECT tenant_id, kind, payload, status FROM app.jobs WHERE id = %s", e.job_id).fetchone()
    assert tuple(row) == (tenant, JOB_KIND, {"execution_id": str(e.id), "approval_id": str(a.id)}, "queued")
    assert admin_sql("SELECT consumed_at IS NOT NULL FROM app.approval_requests WHERE id = %s", a.id).fetchone()[0]
    with pytest.raises(ApprovalError, match="ALREADY_CONSUMED"):
        exs.submit(tenant, a.id, restart())
    assert admin_sql("SELECT count(*) FROM app.executions WHERE approval_id = %s", a.id).fetchone()[0] == 1
    assert admin_sql("SELECT count(*) FROM app.jobs").fetchone()[0] == 1
    assert [x[0] for x in events(tenant, e.id)] == ["EXECUTION_QUEUED"]


def test_outbox_failure_rolls_back_the_consume_too(apr, exs, org, tenant, queue, monkeypatch):  # noqa: F811
    a = approved(apr, org, restart())

    def broken_audit(*args, **kw):
        raise RuntimeError("simulated failure after the job insert")

    monkeypatch.setattr(exs, "_audit", broken_audit)
    with pytest.raises(RuntimeError):
        exs.submit(tenant, a.id, restart())
    assert admin_sql("SELECT consumed_at FROM app.approval_requests WHERE id = %s", a.id).fetchone()[0] is None
    assert admin_sql("SELECT count(*) FROM app.executions WHERE approval_id = %s", a.id).fetchone()[0] == 0
    assert admin_sql("SELECT count(*) FROM app.jobs").fetchone()[0] == 0
    monkeypatch.undo()
    assert exs.submit(tenant, a.id, restart()).status == "QUEUED"  # nothing was half-used


def test_no_execution_without_a_valid_approval(apr, exs, org, tenant, queue):  # noqa: F811
    pending = apr.request(org["req"].tok, restart())
    rejected = apr.request(org["req"].tok, restart())
    apr.decide(org["mgr"].tok, rejected.id, False, rejected.action_hash)
    ok = approved(apr, org, restart())
    cases = [(pending.id, restart(), "NOT_APPROVED"), (rejected.id, restart(), "NOT_APPROVED"),
             (ok.id, restart("orders-db"), "HASH_MISMATCH"), (uuid.uuid4(), restart(), "NOT_FOUND")]
    for aid, act, code in cases:
        with pytest.raises(ApprovalError, match=code):
            exs.submit(tenant, aid, act)
    assert admin_sql("SELECT count(*) FROM app.executions WHERE tenant_id = %s", tenant).fetchone()[0] == 0
    assert admin_sql("SELECT count(*) FROM app.jobs").fetchone()[0] == 0


# When all goes well
def test_worker_runs_verifies_and_audits_every_step(apr, exs, org, tenant, queue, server):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    w = make_worker(queue, apr, server)
    r = w.run_once()
    assert (r.execution_id, r.outcome, r.code) == (e.id, "SUCCEEDED", "VERIFIED")
    assert execution(e.id) == ("SUCCEEDED", 1, "VERIFIED", "w1")
    assert job(e.job_id)[0] == "succeeded" and w.run_once() is None
    assert restarts(server) == 1 and server.status("payments-api", "PRODUCTION")["healthy"]
    assert [x[0] for x in events(tenant, e.id)] == ["EXECUTION_QUEUED", "EXECUTION_STARTED", "EXECUTION_SUCCEEDED"]
    assert "APPROVAL_USE_DENIED" not in [x[0] for x in events(tenant, a.id)]
    assert chain_ok(tenant)


def test_a_restart_that_does_not_help_is_failed_not_succeeded(apr, exs, org, tenant, queue, server):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    w = make_worker(queue, apr, server)
    dispatch = w._executor.dispatch

    def still_broken(action):
        result = dispatch(action)
        with server._lock:
            server._state[("payments-api", "PRODUCTION")] = "DEGRADED"
        return result

    w._executor.dispatch = still_broken
    assert w.run_once().outcome == "FAILED" and execution(e.id)[:3] == ("FAILED", 1, "VERIFY_FAILED")


def test_a_check_that_gets_no_answer_after_the_restart_is_unknown(apr, exs, org, tenant, queue, server):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    w = make_worker(queue, apr, server)
    w._executor.verify = lambda action: (_ for _ in ()).throw(ConnectionError("down"))
    assert w.run_once().outcome == "UNKNOWN" and execution(e.id)[:3] == ("UNKNOWN", 1, "VERIFY_UNKNOWN")


def test_a_target_that_says_no_is_failed(apr, exs, org, tenant, queue, server):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    server.restart = lambda service, environment: {"accepted": False}
    assert make_worker(queue, apr, server).run_once().outcome == "FAILED"
    assert execution(e.id)[:3] == ("FAILED", 1, "REJECTED_BY_TARGET")


# It runs once, even if two workers have it
def test_apr04_two_workers_racing_on_one_execution_run_it_once(apr, exs, org, tenant, queue, server):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    the_job = queue.claim("w1", 30, kinds=[JOB_KIND])
    barrier = threading.Barrier(2)
    workers = [make_worker(queue, apr, server, name) for name in ("w1", "w2")]
    for w in workers:  # both read the real state, then both try to claim at the same moment
        observe = w._executor.observe

        def synced(action, observe=observe):
            value = observe(action)
            barrier.wait(timeout=10)
            return value

        w._executor.observe = synced
    results = []

    def go(w):
        try:
            results.append(w.process(the_job).outcome)
        except Exception as exc:  # a crash is not the same as losing cleanly
            results.append(type(exc).__name__)

    threads = [threading.Thread(target=go, args=(w,)) for w in workers]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == ["DUPLICATE", "SUCCEEDED"], results
    assert restarts(server) == 1
    assert execution(e.id)[:2] == ("SUCCEEDED", 1)
    acts = [x[0] for x in events(tenant, e.id)]
    assert acts.count("EXECUTION_STARTED") == 1 and acts.count("EXECUTION_DUPLICATE") == 1


def test_apr04_a_redelivered_job_never_runs_again(apr, exs, org, tenant, queue, server):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    w = make_worker(queue, apr, server)
    w.run_once()
    admin_sql("UPDATE app.jobs SET status = 'queued', attempts = 0 WHERE id = %s", e.job_id)  # delivered a second time
    r = make_worker(queue, apr, server, "w2").run_once()
    assert (r.outcome, r.code) == ("DUPLICATE", "STATUS_SUCCEEDED")
    assert restarts(server) == 1 and execution(e.id)[:2] == ("SUCCEEDED", 1)


def test_apr04_parallel_queue_workers_claim_each_job_once(apr, exs, org, tenant, queue, server):  # noqa: F811
    acts = [restart(), restart("web-frontend"), restart("orders-db"), restart("payments-api", "NONPROD", "LOW")]
    ids = [exs.submit(tenant, approved(apr, org, act).id, act).id for act in acts]
    workers = [make_worker(queue, apr, server, f"w{i}") for i in range(4)]
    barrier, out = threading.Barrier(4), []

    def go(w):
        barrier.wait(timeout=10)
        while (r := w.run_once()) is not None:
            out.append(r.outcome)

    threads = [threading.Thread(target=go, args=(w,)) for w in workers]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(out) == ["SUCCEEDED"] * 4
    assert [restarts(server, act) for act in acts] == [1, 1, 1, 1]
    assert all(execution(i)[:2] == ("SUCCEEDED", 1) for i in ids)


# No answer is not the same as a failure
def test_apr10_timeout_is_unknown_and_never_retried(apr, exs, org, tenant, queue):  # noqa: F811
    slow = SlowServer(0.8)
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    w = make_worker(queue, apr, slow, timeout=0.2)
    r = w.run_once()
    assert (r.outcome, r.code) == ("UNKNOWN", "TIMEOUT")
    assert execution(e.id)[:3] == ("UNKNOWN", 1, "TIMEOUT")
    assert job(e.job_id)[0] == "succeeded"           # not re-queued
    assert w.run_once() is None
    time.sleep(1.2)                                   # the slow call lands after all
    assert restarts(slow) == 1
    assert w.run_once() is None and restarts(slow) == 1
    assert ("EXECUTION_UNKNOWN", {"approval_id": str(a.id), "code": "TIMEOUT"}) in events(tenant, e.id)
    # the reconciler finds out that it did happen and that the service is healthy
    assert (e.id, "SUCCEEDED") in reconciler(slow).reconcile()
    assert execution(e.id)[:3] == ("SUCCEEDED", 1, "RECONCILED_DONE")
    assert ("EXECUTION_RECONCILED", {"code": "RECONCILED_DONE", "status": "SUCCEEDED"}) in events(tenant, e.id)
    assert chain_ok(tenant)


def test_apr10_dispatch_error_is_unknown_and_reconciles_to_failed(apr, exs, org, tenant, queue):  # noqa: F811
    broken = BrokenServer()
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    r = make_worker(queue, apr, broken).run_once()
    assert (r.outcome, r.code) == ("UNKNOWN", "DISPATCH_ERROR")
    assert job(e.job_id)[0] == "succeeded" and restarts(broken) == 0
    rec = reconciler(broken, grace=3600)
    assert e.id not in [x[0] for x in rec.reconcile()]  # too early, the call could still finish
    assert (e.id, "FAILED") in reconciler(broken).reconcile()
    assert execution(e.id)[:3] == ("FAILED", 1, "RECONCILED_NOT_DONE")


def test_reading_an_incident_while_its_approval_is_queued_does_not_deadlock(env, queue):  # noqa: F811
    from test_slice_db import Slice, to_approval  # imported here because that file imports this one
    s = Slice()
    iid, run = to_approval(s)
    flow, incident, aid = s.app.state.workflow, uuid.UUID(iid), uuid.UUID(run["approval"]["id"])
    approval = s.app.state.workflow._approvals.decide(s.mgr.session, aid, True, run["approval"]["action_hash"])
    approval_locked, read_done, errors, move = threading.Event(), threading.Event(), [], flow._move

    def slow_move(*args, **kw):
        if args[5] == "EXECUTING":  # the approval is locked, the run is next
            approval_locked.set()
            read_done.wait(timeout=2)
        return move(*args, **kw)

    def queue_it():
        try:
            flow._start_execution(s.tenant, uuid.UUID(run["run_id"]), incident, approval)
        except Exception as exc:
            errors.append(type(exc).__name__)

    flow._move = slow_move
    t = threading.Thread(target=queue_it)
    t.start()
    assert approval_locked.wait(timeout=10)
    try:
        assert flow.sync(s.tenant, incident) == "AWAITING_APPROVAL"
    finally:
        read_done.set()
        t.join()
    assert errors == []
    assert flow.sync(s.tenant, incident) == "EXECUTING"


# The worker dies after the call
def crash_after_dispatch(apr, exs, org, tenant, queue, srv, expire=True):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    w = make_worker(queue, apr, srv)

    def crash(*args):
        raise SystemExit("worker killed after the external call")

    w._record = crash
    with pytest.raises(SystemExit):
        w.run_once()
    assert restarts(srv) == 1 and execution(e.id)[0] == "RUNNING"
    if not expire:
        return a, e
    owner_sql("UPDATE app.executions SET lease_expires_at = now() - interval '1 second' WHERE id = %s", e.id)
    owner_sql("UPDATE app.jobs SET lease_expires_at = now() - interval '1 second' WHERE id = %s", e.job_id)
    return a, e


def test_apr09_crash_then_redelivery_marks_unknown_without_rerun(apr, exs, org, tenant, queue, server):  # noqa: F811
    a, e = crash_after_dispatch(apr, exs, org, tenant, queue, server)
    r = make_worker(queue, apr, server, "w2").run_once()
    assert (r.outcome, r.code) == ("UNKNOWN", "LEASE_EXPIRED")
    assert restarts(server) == 1 and execution(e.id)[:3] == ("UNKNOWN", 1, "LEASE_EXPIRED")
    assert job(e.job_id)[0] == "succeeded"
    assert (e.id, "SUCCEEDED") in reconciler(server).reconcile()
    assert execution(e.id)[:3] == ("SUCCEEDED", 1, "RECONCILED_DONE") and restarts(server) == 1
    assert [x[0] for x in events(tenant, e.id)] == ["EXECUTION_QUEUED", "EXECUTION_STARTED", "EXECUTION_UNKNOWN",
                                                    "EXECUTION_RECONCILED"]
    assert chain_ok(tenant)


def test_sweep_leaves_a_live_running_execution_alone(apr, exs, org, tenant, queue, server):  # noqa: F811
    a, e = crash_after_dispatch(apr, exs, org, tenant, queue, server, expire=False)
    assert e.id not in reconciler(server).sweep()  # its lease is still valid: the worker may be alive
    assert execution(e.id)[0] == "RUNNING"
    r = make_worker(queue, apr, server, "w2").process(  # a redelivery while the lease is live does not re-run
        Job(e.job_id, tenant, JOB_KIND, 2))
    assert (r.outcome, r.code) == ("DUPLICATE", "STATUS_RUNNING") and restarts(server) == 1


def test_apr09_dead_job_is_swept_to_unknown_by_the_reconciler(apr, exs, org, tenant, queue, server):  # noqa: F811
    a, e = crash_after_dispatch(apr, exs, org, tenant, queue, server)
    admin_sql("UPDATE app.jobs SET status = 'dead' WHERE id = %s", e.job_id)  # no redelivery will come
    rec = reconciler(server)
    assert e.id in rec.sweep()
    assert execution(e.id)[:3] == ("UNKNOWN", 1, "LEASE_EXPIRED")
    assert e.id not in rec.sweep()                   # once only
    assert dict(rec.reconcile())[e.id] == "SUCCEEDED"


def test_apr09_reconciler_that_cannot_tell_leaves_it_to_a_person(apr, exs, org, tenant, queue, server):  # noqa: F811
    a, e = crash_after_dispatch(apr, exs, org, tenant, queue, server)
    rec = reconciler(server)
    rec.sweep()
    rec._executor.reconcile = lambda action, before: None
    assert dict(rec.reconcile())[e.id] == "UNKNOWN"
    assert execution(e.id)[0] == "UNKNOWN" and restarts(server) == 1
    for _ in range(3):  # it keeps asking, but does not fill the audit log with the same sentence
        assert dict(rec.reconcile())[e.id] == "UNKNOWN"
    assert events(tenant, e.id).count(("EXECUTION_RECONCILE_INCONCLUSIVE", {"code": "INCONCLUSIVE"})) == 1
    rec._executor.reconcile = lambda action, before: "DONE"  # the service can be asked again
    assert dict(rec.reconcile())[e.id] == "SUCCEEDED"


def test_apr09_unhealthy_after_restart_reconciles_to_failed(apr, exs, org, tenant, queue, server):  # noqa: F811
    a, e = crash_after_dispatch(apr, exs, org, tenant, queue, server)
    with server._lock:
        server._state[("payments-api", "PRODUCTION")] = "DEGRADED"
    rec = reconciler(server)
    rec.sweep()
    assert dict(rec.reconcile())[e.id] == "FAILED"
    assert execution(e.id)[2] == "RECONCILED_UNHEALTHY"


def test_late_result_after_lease_loss_does_not_overwrite(apr, exs, org, tenant, queue, server):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    w = make_worker(queue, apr, server)
    dispatch = w._executor.dispatch

    def slow_dispatch(action):  # while this worker is busy, its lease expires and the sweep marks it UNKNOWN
        result = dispatch(action)
        owner_sql("UPDATE app.executions SET lease_expires_at = now() - interval '1 second' WHERE id = %s", e.id)
        assert e.id in reconciler(server, grace=3600).sweep()
        return result

    w._executor.dispatch = slow_dispatch
    r = w.run_once()
    assert r.outcome == "UNKNOWN" and execution(e.id)[0] == "UNKNOWN"
    assert ("EXECUTION_RESULT_LATE", {"code": "VERIFIED", "status": "SUCCEEDED"}) in events(tenant, e.id)


# Jobs that point at the wrong execution
def test_rls_worker_rejects_a_job_whose_tenant_does_not_own_the_execution(svc, apr, exs, org, tenant, queue,  # noqa: F811
                                                                         server):
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    hold(e.job_id)
    other = svc.create_tenant("Other")
    before = events(tenant, e.id)
    w = make_worker(queue, apr, server)
    payload = {"execution_id": str(e.id), "approval_id": str(a.id)}
    forged = [(other, payload, "TENANT_MISMATCH"),
              (tenant, dict(payload, approval_id=str(uuid.uuid4())), "APPROVAL_MISMATCH"),
              (tenant, payload, "JOB_MISMATCH"),
              (tenant, {"execution_id": "x"}, "PAYLOAD_INVALID")]
    job_ids = []
    for i, (tid, body, code) in enumerate(forged):
        job_id = queue.enqueue(tid, JOB_KIND, body, idempotency_key=f"forged-{i}")
        job_ids.append(job_id)
        r = w.run_once()
        assert (r.job_id, r.outcome, r.code) == (job_id, "REJECTED", code)
        assert job(job_id)[0] == "dead" and job(job_id)[2] == code
        assert queue.dead[-1].id == job_id                    # somebody is told
    # the event is in the log of the tenant that owns the job, and the other tenant's log has no trace of it
    assert ("EXECUTION_JOB_REJECTED", {"code": "TENANT_MISMATCH", "job_id": str(job_ids[0])}) in events(other, e.id)
    assert not [x for x in events(tenant, e.id) if x[1].get("code") == "TENANT_MISMATCH"]
    for code, job_id in (("APPROVAL_MISMATCH", job_ids[1]), ("JOB_MISMATCH", job_ids[2])):
        assert ("EXECUTION_JOB_REJECTED", {"code": code, "job_id": str(job_id)}) in events(tenant, e.id)
    assert events(tenant, e.id)[:len(before)] == before
    assert execution(e.id)[:2] == ("QUEUED", 0) and restarts(server) == 0
    release(e.job_id)
    assert w.run_once().outcome == "SUCCEEDED" and restarts(server) == 1
    assert chain_ok(tenant) and chain_ok(other)


def test_rls_worker_cross_tenant_execution_row_is_refused_by_the_database(svc, apr, exs, org, tenant, queue):  # noqa: F811
    a = approved(apr, org, restart())
    other = svc.create_tenant("Other")
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(other),))
        with pytest.raises(psycopg.errors.ForeignKeyViolation):  # the other tenant cannot use this approval
            c.execute("INSERT INTO executions (id, tenant_id, approval_id, job_id) VALUES (%s, %s, %s, %s)",
                      (uuid.uuid4(), other, a.id, uuid.uuid4()))
        c.rollback()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):  # and cannot write rows for this tenant at all
            c.execute("INSERT INTO executions (id, tenant_id, approval_id, job_id) VALUES (%s, %s, %s, %s)",
                      (uuid.uuid4(), tenant, a.id, uuid.uuid4()))


# Risky actions wait while the audit log cannot be copied to a safe place
def test_high_risk_waits_while_anchors_are_paused_low_risk_runs(apr, exs, org, tenant, queue, server):  # noqa: F811
    high = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    low_act = restart("orders-db", "NONPROD", "LOW")
    low = exs.submit(tenant, approved(apr, org, low_act).id, low_act)
    admin_sql("UPDATE app.audit_anchor_state SET paused = true")
    w = make_worker(queue, apr, server)
    outcomes = {}
    while (r := w.run_once()) is not None:
        outcomes[r.execution_id] = (r.outcome, r.code)
    assert outcomes == {high.id: ("PAUSED", "ANCHOR_PAUSED"), low.id: ("SUCCEEDED", "VERIFIED")}
    assert execution(high.id)[:2] == ("QUEUED", 0) and restarts(server) == 0
    assert job(high.job_id) == ("queued", 0, "ANCHOR_PAUSED")  # put back, attempt not counted
    assert ("EXECUTION_PAUSED", {"code": "ANCHOR_PAUSED", "risk": "HIGH"}) in events(tenant, high.id)
    # an old copy is enough to pause, because a copy job that died reports no error
    admin_sql("UPDATE app.audit_anchor_state SET paused = false, last_success_at = now() - interval '7 hours'")
    release(high.job_id)
    assert w.run_once().outcome == "PAUSED" and restarts(server) == 0
    admin_sql("UPDATE app.audit_anchor_state SET last_success_at = now()")
    release(high.job_id)
    assert w.run_once().outcome == "SUCCEEDED" and restarts(server) == 1


# The last checks before the action starts
def test_approval_rewritten_after_submit_is_not_executed(apr, exs, org, tenant, queue, server):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    owner_sql("UPDATE app.approval_requests SET action = jsonb_set(action, '{args,service}', '\"orders-db\"') "
              "WHERE id = %s", a.id)
    r = make_worker(queue, apr, server).run_once()
    assert (r.outcome, r.code) == ("FAILED", "APPROVAL_HASH_MISMATCH")
    assert restarts(server) == 0 and restarts(server, restart("orders-db")) == 0
    assert execution(e.id)[:3] == ("FAILED", 0, "APPROVAL_HASH_MISMATCH")
    assert ("APPROVAL_USE_DENIED", {"op": "DISPATCH", "code": "HASH_MISMATCH"}) in events(tenant, a.id)


def test_approval_expired_before_dispatch_is_not_executed(apr, exs, org, tenant, queue, server):  # noqa: F811
    a = approved(apr, org, restart())
    e = exs.submit(tenant, a.id, restart())
    owner_sql("UPDATE app.approval_requests SET created_at = created_at - interval '2 hours', "
              "expires_at = expires_at - interval '2 hours' WHERE id = %s", a.id)
    r = make_worker(queue, apr, server).run_once()
    assert (r.outcome, r.code) == ("FAILED", "APPROVAL_EXPIRED") and restarts(server) == 0


def test_unsupported_or_mismatched_action_fails_before_dispatch(apr, exs, org, tenant, queue, server):  # noqa: F811
    bad = dict(restart(), target_id=str(target_id("orders-db", "PRODUCTION")))  # approved, but target disagrees
    e = exs.submit(tenant, approved(apr, org, bad).id, bad)
    r = make_worker(queue, apr, server).run_once()
    assert (r.outcome, r.code) == ("FAILED", "TARGET_MISMATCH") and restarts(server) == 0
    assert execution(e.id)[:2] == ("FAILED", 0)


def test_observe_failure_retries_without_dispatch(apr, exs, org, tenant, queue, server):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    w = make_worker(queue, apr, server)
    w._executor.observe = lambda action: (_ for _ in ()).throw(ConnectionError("down"))
    r = w.run_once()
    assert (r.outcome, r.code) == ("RETRY", "OBSERVE_FAILED")
    assert execution(e.id)[:2] == ("QUEUED", 0) and job(e.job_id)[0] == "queued" and restarts(server) == 0


def test_an_execution_whose_job_gave_up_fails_instead_of_hanging_forever(apr, exs, org, tenant, queue, server):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    waiting = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    hold(waiting.job_id)
    w = make_worker(queue, apr, server)
    w._executor.observe = lambda action: (_ for _ in ()).throw(ConnectionError("down"))
    for _ in range(3):
        assert w.run_once().code == "OBSERVE_FAILED"
        release(e.job_id)
    assert job(e.job_id)[0] == "dead" and execution(e.id)[0] == "QUEUED" and w.run_once() is None
    reconciler(server).run()
    assert execution(e.id)[:3] == ("FAILED", 0, "JOB_DEAD") and restarts(server) == 0
    assert events(tenant, e.id)[-1] == ("EXECUTION_FAILED", {"code": "JOB_DEAD"})
    assert execution(waiting.id)[0] == "QUEUED"  # its job is alive, so it keeps its turn


# What the database refuses on its own
def test_status_guard_holds_even_for_the_owner(apr, exs, org, tenant, queue, server):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    make_worker(queue, apr, server).run_once()
    for sql in ("UPDATE app.executions SET status = 'RUNNING' WHERE id = %s",
                "UPDATE app.executions SET status = 'QUEUED', started_at = NULL WHERE id = %s",
                "UPDATE app.executions SET status = 'FAILED' WHERE id = %s",
                "UPDATE app.executions SET tenant_id = gen_random_uuid() WHERE id = %s"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            admin_sql(sql, e.id)
    with pytest.raises(psycopg.errors.CheckViolation):  # started at most once, even without the triggers
        owner_sql("UPDATE app.executions SET attempts = 2 WHERE id = %s", e.id)
    with pytest.raises(psycopg.errors.UniqueViolation):  # one execution per approval
        owner_sql("INSERT INTO app.executions (id, tenant_id, approval_id, job_id) "
                  "SELECT gen_random_uuid(), tenant_id, approval_id, gen_random_uuid() FROM app.executions "
                  "WHERE id = %s", e.id)
    assert execution(e.id)[:2] == ("SUCCEEDED", 1)


def test_unknown_can_never_go_back_to_running_or_queued(apr, exs, org, tenant, queue):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    make_worker(queue, apr, BrokenServer()).run_once()
    assert execution(e.id)[0] == "UNKNOWN"
    for status in ("RUNNING", "QUEUED"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            admin_sql("UPDATE app.executions SET status = %s WHERE id = %s", status, e.id)


def test_runtime_and_claim_roles_have_minimal_rights(apr, exs, org, tenant, queue):  # noqa: F811
    e = exs.submit(tenant, approved(apr, org, restart()).id, restart())
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(tenant),))
        for sql in ("DELETE FROM executions WHERE id = %s", "UPDATE executions SET approval_id = id WHERE id = %s",
                    "UPDATE executions SET job_id = id WHERE id = %s", "TRUNCATE executions"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(sql, (e.id,)) if "%s" in sql else c.execute(sql)
            c.rollback()
        c.execute("SELECT set_config('app.tenant_id', '', false)")
        assert c.execute("SELECT count(*) FROM executions").fetchone()[0] == 0  # no tenant, no rows
    with connect("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"]) as c:
        assert c.execute("SELECT count(*) FROM app.executions WHERE id = %s", (e.id,)).fetchone()[0] == 1
        c.rollback()
        for sql in ("SELECT approval_id FROM app.executions", "SELECT observed_before FROM app.executions",
                    "SELECT outcome_code FROM app.executions", "UPDATE app.executions SET status = 'FAILED'",
                    "DELETE FROM app.executions", "SELECT action FROM app.approval_requests"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(sql)
            c.rollback()


def test_setup_is_idempotent_with_the_new_migration(env):  # noqa: F811
    from db.setup import run
    run()
    run()
    assert admin_sql("SELECT relforcerowsecurity FROM pg_class WHERE oid = 'app.executions'::regclass").fetchone()[0]
