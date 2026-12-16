"""The job queue against a real PostgreSQL: no job is lost, none is handed out twice, and a worker that dies does not
keep its job forever.

Without a database these tests are skipped. CI sets REQUIRE_DB=1, then a missing database is an error."""
import os
import threading
import time
import uuid

import psycopg
import pytest

from db.conn import connect, connect_admin, conninfo_for, load_env
from db.setup import run as run_setup
from nexus_api.job_queue import JobQueue

TARGET_JOBS_PER_SECOND = 10  # ten times the load we expect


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
def queue(env):
    with connect_admin() as admin:  # jobs left over from other tests must not be handed out here
        admin.execute("TRUNCATE app.jobs")
    dead = []
    q = JobQueue(conninfo_for("nexus_app", os.environ["NEXUS_APP_PASSWORD"]),
                 conninfo_for("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"]),
                 on_dead=dead.append)
    q.dead = dead
    yield q
    q.close()


def status_of(job_id):
    with connect_admin() as admin:
        return admin.execute("SELECT status FROM app.jobs WHERE id = %s", (job_id,)).fetchone()[0]


def test_queue_basic_flow_and_payload_is_read_with_the_jobs_own_tenant(queue):
    t = uuid.uuid4()
    queue.enqueue(t, "triage", {"ticket_id": "T-1"})
    job = queue.claim("w1")
    assert (job.tenant_id, job.kind, job.attempts) == (t, "triage", 1)
    assert queue.load_payload(job) == {"ticket_id": "T-1"}
    assert queue.complete(job, "w1") is True
    assert status_of(job.id) == "succeeded"
    assert queue.claim("w1") is None


def test_enqueue_with_same_idempotency_key_makes_one_job(queue):
    t = uuid.uuid4()
    a = queue.enqueue(t, "triage", {}, idempotency_key="ticket-1")
    b = queue.enqueue(t, "triage", {}, idempotency_key="ticket-1")
    assert a == b
    assert queue.claim("w1") is not None and queue.claim("w1") is None


def test_queue_01_claim_role_sees_no_payload_and_no_other_tables(queue):
    queue.enqueue(uuid.uuid4(), "secret-kind", {"secret": "do-not-leak"}, idempotency_key="k")
    with connect("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"]) as c:
        c.autocommit = True
        # No tenant is set here, and it still sees that the job exists. That is its purpose.
        assert c.execute("SELECT count(*) FROM app.jobs").fetchone()[0] == 1
        for forbidden in ("SELECT payload FROM app.jobs", "SELECT idempotency_key FROM app.jobs",
                          "SELECT * FROM app.jobs", "SELECT 1 FROM app.documents",
                          "SELECT 1 FROM checkpoints.checkpoints"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(forbidden)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("INSERT INTO app.jobs (tenant_id, kind) VALUES (gen_random_uuid(), 'x')")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("DELETE FROM app.jobs")


def test_queue_01_runtime_role_cannot_read_other_tenants_payload(queue):
    a, b = uuid.uuid4(), uuid.uuid4()
    queue.enqueue(a, "triage", {"secret": "A"})
    job = queue.claim("w1")
    other_tenants_view = type(job)(job.id, b, job.kind, job.attempts)  # a worker lying about the tenant
    assert queue.load_payload(other_tenants_view) is None


def test_queue_02_abandoned_job_returns_after_lease_expiry_and_runs_once(queue):
    queue.enqueue(uuid.uuid4(), "triage", {})
    first = queue.claim("w1", lease_seconds=30)
    assert queue.claim("w2") is None, "a leased job must not be handed out"
    with connect_admin() as admin:  # pretend w1 crashed and its lease ran out
        admin.execute("UPDATE app.jobs SET lease_expires_at = now() - interval '1 second' WHERE id = %s", (first.id,))
    second = queue.claim("w2")
    assert second.id == first.id and second.attempts == 2
    assert queue.complete(first, "w1") is False, "the old worker's late result must not count"
    assert queue.complete(second, "w2") is True
    assert queue.claim("w3") is None
    assert status_of(first.id) == "succeeded"


def test_queue_02_a_worker_that_lost_its_lease_can_change_nothing(queue):
    queue.enqueue(uuid.uuid4(), "triage", {})
    old = queue.claim("w1")
    with connect_admin() as admin:
        admin.execute("UPDATE app.jobs SET lease_expires_at = now() - interval '1 second' WHERE id = %s", (old.id,))
    new = queue.claim("w2")
    assert queue.fail(old, "w1", "LATE") == "lease_lost"
    assert queue.defer(old, "w1", 0, "LATE") is False
    assert queue.dead_letter(old, "w1", "LATE") is False
    assert status_of(new.id) == "running" and queue.dead == [] and queue.complete(new, "w2") is True


def test_queue_03_two_workers_never_claim_the_same_job(queue):
    n_jobs, n_workers = 80, 8
    t = uuid.uuid4()
    for i in range(n_jobs):
        queue.enqueue(t, "triage", {"i": i})
    claimed, lock = [], threading.Lock()

    def worker(name):
        while (job := queue.claim(name)) is not None:
            with lock:
                claimed.append(job.id)
            queue.complete(job, name)

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(n_workers)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    assert len(claimed) == n_jobs and len(set(claimed)) == n_jobs, "a job was claimed twice or lost"


def test_queue_04_job_that_uses_all_retries_goes_dead_and_alerts(queue):
    queue.enqueue(uuid.uuid4(), "triage", {}, max_attempts=2)
    job = queue.claim("w1")
    assert queue.fail(job, "w1", "MODEL_TIMEOUT", retry_in_seconds=0) == "queued"
    job = queue.claim("w1")
    assert job.attempts == 2
    assert queue.fail(job, "w1", "MODEL_TIMEOUT", retry_in_seconds=0) == "dead"
    assert [d.id for d in queue.dead] == [job.id]
    assert queue.claim("w1") is None


def test_queue_04_crashing_worker_that_used_all_attempts_is_dead_lettered(queue):
    queue.enqueue(uuid.uuid4(), "triage", {}, max_attempts=1)
    job = queue.claim("w1")
    with connect_admin() as admin:
        admin.execute("UPDATE app.jobs SET lease_expires_at = now() - interval '1 second' WHERE id = %s", (job.id,))
    assert queue.claim("w2") is None
    assert status_of(job.id) == "dead"
    assert [d.id for d in queue.dead] == [job.id]


def test_no_transaction_is_open_while_a_job_runs(queue):
    queue.enqueue(uuid.uuid4(), "triage", {})
    job = queue.claim("w1")  # the job is now "running"; the worker is busy elsewhere
    with connect_admin() as admin:
        idle_in_tx = admin.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE state LIKE 'idle in transaction%%' "
            "AND usename IN ('nexus_job_claim', 'nexus_app')").fetchone()[0]
    assert idle_in_tx == 0
    queue.complete(job, "w1")


def test_throughput_meets_the_load_target(queue):
    """Not a precise measurement. It fails if the queue becomes far too slow."""
    n = 200
    t = uuid.uuid4()
    start = time.perf_counter()
    for i in range(n):
        queue.enqueue(t, "triage", {"i": i})
    done, lock = [0], threading.Lock()

    def worker(name):
        while (job := queue.claim(name)) is not None:
            queue.load_payload(job)
            queue.complete(job, name)
            with lock:
                done[0] += 1

    threads = [threading.Thread(target=worker, args=(f"b{i}",)) for i in range(4)]
    [x.start() for x in threads]
    [x.join() for x in threads]
    rate = n / (time.perf_counter() - start)
    print(f"\nQUEUE benchmark: {rate:.0f} jobs/second (target {TARGET_JOBS_PER_SECOND})")
    assert done[0] == n
    assert rate >= TARGET_JOBS_PER_SECOND
