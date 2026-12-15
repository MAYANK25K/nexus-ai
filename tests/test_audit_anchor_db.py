"""Phase 2b: AUD-12, the audit anchor writer, against a real PostgreSQL.

The anchor state is one global row, so every test sets it explicitly and leaves it healthy. Time is moved by writing
last_success_at in SQL or by passing `now`, never by sleeping. Skipped without the database unless REQUIRE_DB=1.
"""
import os
import subprocess
import sys
import uuid
from datetime import timedelta
from pathlib import Path

import pytest

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from fake_alert_servers import FakeGitHub
from nexus_api.audit import anchor, chain
from ops.alerts import AlertChannel

ROOT = Path(__file__).resolve().parent.parent
PLATFORM = chain.PLATFORM_CHAIN


class FailingStore:
    def __init__(self):
        self.calls = 0

    def write(self, record):
        self.calls += 1
        raise anchor.AnchorWriteError("REMOTE_DOWN")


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


def set_state(success_ago=timedelta(0), created_ago=timedelta(0), paused=False):
    """Move the clock in SQL: last success and install time are set this long before now(). None = never anchored."""
    with connect_admin() as a:
        a.execute("UPDATE app.audit_anchor_state SET last_success_at = now() - %s::interval, "
                  "created_at = now() - %s::interval, first_failure_at = NULL, paused = %s",
                  (success_ago, created_ago, paused))


@pytest.fixture
def healthy(env):
    with connect_admin() as a:  # periods are per hour, so earlier runs in the same hour would hide this test's result
        a.execute("DELETE FROM app.audit_anchor_runs")
    set_state()
    yield
    set_state()


@pytest.fixture
def keys(env):
    return chain.AuditKeys.from_env()


@pytest.fixture
def gh():
    server = FakeGitHub()
    yield server
    server.close()


def channel(gh):
    return AlertChannel(github_repo="o/r", github_token="tok", github_api=gh.url)


def auth_conn():
    c = connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"])
    c.autocommit = True
    return c


def app_paused(now=None) -> bool:
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:  # the future execution worker's role
        c.autocommit = True
        return anchor.high_risk_executions_paused(c, now)


def platform_events(run_id):
    with connect_admin() as a:
        return [(r[0], r[1]) for r in a.execute(
            "SELECT action, payload FROM app.audit_events WHERE chain_id = %s AND target_id = %s ORDER BY seq",
            (PLATFORM, run_id))]


def run(store, gh_server, keys, **kw):
    sleeps = []
    with auth_conn() as c:
        result = anchor.run_anchor(c, keys, store, channel(gh_server), sleep=sleeps.append, **kw)
    return result, sleeps


# ---- success ------------------------------------------------------------------------------------------------
def test_aud12_success_writes_every_chain_head_outside_the_database(healthy, keys, gh, tmp_path):
    cid = uuid.uuid4()
    with auth_conn() as c:
        for _ in range(3):
            with c.transaction():
                chain.append(c, keys, cid, "TEST_EVENT")
    store = anchor.DirectoryAnchorStore(tmp_path)
    result, sleeps = run(store, gh, keys)
    assert result.ok and result.attempts == 1 and not result.paused and not result.resumed and sleeps == []
    (record,) = store.read_all()
    heads = {h["chain_id"]: h for h in record["heads"]}
    with connect_admin() as a:
        db_heads = a.execute("SELECT chain_id, last_seq, last_hash, last_mac FROM app.audit_chain_heads").fetchall()
        status = a.execute("SELECT status, attempts, chains, error_code FROM app.audit_anchor_runs WHERE run_id = %s",
                           (result.run_id,)).fetchone()
        last_success = a.execute("SELECT now() - last_success_at < interval '1 minute' FROM app.audit_anchor_state").fetchone()[0]
    mine = next(r for r in db_heads if r[0] == cid)
    assert heads[str(cid)] == {"chain_id": str(cid), "seq": 3, "event_hash": mine[2], "mac": mine[3]}
    assert len(record["heads"]) == len(db_heads) == result.chains
    assert status == ("OK", 1, len(db_heads), None) and last_success
    assert gh.issues == [] and platform_events(result.run_id) == []  # a healthy run is quiet


# ---- AUD-12 (1) to (4): failure ------------------------------------------------------------------------------
def test_aud12_failed_write_is_retried_audited_alerted_and_marks_the_period_unanchored(healthy, keys, gh):
    store = FailingStore()
    result, sleeps = run(store, gh, keys)
    assert not result.ok and result.error_code == "REMOTE_DOWN" and result.alerts_delivered
    assert store.calls == anchor.MAX_ATTEMPTS == result.attempts and sleeps == [2.0, 4.0, 8.0]  # (3) bounded backoff
    events = platform_events(result.run_id)  # (1) audited on the platform chain, ids/codes/ints only
    assert events == [("ANCHOR_FAILED", {"code": "REMOTE_DOWN", "attempts": anchor.MAX_ATTEMPTS, "chains": result.chains})]
    assert len(gh.issues) == 1 and gh.issues[0]["title"] == "[SEV2] Audit anchor write failed"  # (2) alert
    assert "sev2" in gh.issues[0]["labels"] and f"run={result.run_id} code=REMOTE_DOWN" in gh.issues[0]["body"]
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as v:  # (4) visible to the verifier
        v.autocommit = True
        periods = anchor.unanchored_periods(v)
        period = v.execute("SELECT period_start, period_end FROM app.audit_anchor_runs WHERE run_id = %s",
                           (result.run_id,)).fetchone()
        assert chain.verify(v, keys, PLATFORM) == []
    assert tuple(period) in periods and period[1] - period[0] == timedelta(hours=1)
    assert not result.paused and not app_paused(), "one failure with a recent success does not pause yet"


def test_aud12_a_later_success_in_the_same_period_anchors_it(healthy, keys, gh, tmp_path):
    with auth_conn() as c:
        bad = anchor.run_anchor(c, keys, FailingStore(), channel(gh), sleep=lambda s: None)
        good = anchor.run_anchor(c, keys, anchor.DirectoryAnchorStore(tmp_path), channel(gh), sleep=lambda s: None)
        periods = anchor.unanchored_periods(c)
        start = c.execute("SELECT period_start FROM audit_anchor_runs WHERE run_id = %s", (bad.run_id,)).fetchone()[0]
    assert good.ok and good.resumed and all(p[0] != start for p in periods)
    assert [a for a, _ in platform_events(good.run_id)] == ["ANCHOR_RESUMED"]


# ---- AUD-12 (5) and (6): pause after 6 hours, resume on success -----------------------------------------------
def test_aud12_six_hours_without_success_pauses_and_a_success_resumes(healthy, keys, gh, tmp_path):
    set_state(timedelta(hours=6, minutes=1))
    assert app_paused(), "the age alone pauses, even before the writer notices"
    failed, _ = run(FailingStore(), gh, keys)
    assert failed.paused and failed.newly_paused
    assert [a for a, _ in platform_events(failed.run_id)] == ["ANCHOR_FAILED", "ANCHOR_PAUSED"]
    assert platform_events(failed.run_id)[1][1] == {"hours_since_success": 6}
    assert [i["title"] for i in gh.issues] == ["[SEV2] Audit anchor write failed",
                                               "[SEV1] High and critical executions paused: no audit anchor for 6 hours"]
    with connect_admin() as a:
        assert a.execute("SELECT paused, first_failure_at IS NOT NULL FROM app.audit_anchor_state").fetchone() == (True, True)
    again, _ = run(FailingStore(), gh, keys)  # still failing: still paused, not paused twice
    assert again.paused and not again.newly_paused
    assert [a for a, _ in platform_events(again.run_id)] == ["ANCHOR_FAILED"]

    ok, _ = run(anchor.DirectoryAnchorStore(tmp_path), gh, keys)
    assert ok.ok and ok.resumed and not ok.paused and not app_paused()
    ((action, payload),) = platform_events(ok.run_id)
    assert action == "ANCHOR_RESUMED" and payload["was_paused"] is True and payload["attempts"] == 1
    assert gh.issues[-1]["title"].startswith("[SEV3] Audit anchoring resumed")
    with connect_admin() as a:
        assert a.execute("SELECT paused, first_failure_at FROM app.audit_anchor_state").fetchone() == (False, None)
    with auth_conn() as c:
        assert chain.verify(c, keys, PLATFORM) == []


def test_aud12_just_under_six_hours_does_not_pause(healthy, keys, gh):
    set_state(timedelta(hours=5, minutes=58))
    result, _ = run(FailingStore(), gh, keys)
    assert not result.paused and not app_paused()
    assert [a for a, _ in platform_events(result.run_id)] == ["ANCHOR_FAILED"]


def test_aud12_injected_clock_pauses_without_sleeping(healthy, keys, gh):
    with auth_conn() as c:
        db_now = c.execute("SELECT now()").fetchone()[0]
        result = anchor.run_anchor(c, keys, FailingStore(), channel(gh), sleep=lambda s: None,
                                   now=db_now + timedelta(hours=6, minutes=5))
    assert result.newly_paused and app_paused()
    assert app_paused(db_now), "once the writer has set the flag, it holds until a success"
    set_state()
    assert not app_paused() and app_paused(db_now + timedelta(hours=6, minutes=1))


def test_aud12_a_writer_that_stopped_running_still_pauses(healthy):
    set_state(timedelta(hours=7), paused=False)  # no runs recorded at all
    assert app_paused()
    set_state(None, timedelta(hours=7))  # installed 7 hours ago, never anchored
    assert app_paused()
    set_state(None)  # fresh install: 6 hours of grace
    assert not app_paused()


def test_missing_state_row_or_unreadable_state_counts_as_paused(healthy):
    with connect("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"]) as c:  # no grant on the state table
        c.autocommit = True
        assert anchor.high_risk_executions_paused(c) is True
    with connect_admin() as a:
        a.execute("DELETE FROM app.audit_anchor_state")
    try:
        assert app_paused()
    finally:
        with connect_admin() as a:
            a.execute("INSERT INTO app.audit_anchor_state (id) VALUES (true) ON CONFLICT DO NOTHING")


# ---- least privilege -----------------------------------------------------------------------------------------
def test_only_the_writer_changes_anchor_state_and_nobody_deletes_runs(healthy, keys, gh):
    result, _ = run(FailingStore(), gh, keys)
    for user, pw in (("nexus_app", "NEXUS_APP_PASSWORD"), ("nexus_audit_verify", "NEXUS_AUDIT_VERIFY_PASSWORD"),
                     ("nexus_checkpoint", "NEXUS_CHECKPOINT_PASSWORD"), ("nexus_job_claim", "NEXUS_JOB_CLAIM_PASSWORD")):
        with connect(user, os.environ[pw]) as c:
            c.autocommit = True
            for stmt in ("UPDATE app.audit_anchor_state SET paused = false",
                         "INSERT INTO app.audit_anchor_runs (run_id, started_at, finished_at, period_start, period_end, "
                         "status, attempts, chains) VALUES (gen_random_uuid(), now(), now(), now(), now() + interval '1 hour', "
                         "'OK', 1, 0)"):
                with pytest.raises(Exception, match="permission denied"):
                    c.execute(stmt)
    with auth_conn() as c:
        for stmt in ("DELETE FROM app.audit_anchor_runs", "TRUNCATE app.audit_anchor_runs",
                     "UPDATE app.audit_anchor_runs SET status = 'OK', error_code = NULL",
                     "DELETE FROM app.audit_anchor_state", "UPDATE app.audit_anchor_state SET created_at = now()"):
            with pytest.raises(Exception, match="permission denied"):
                c.execute(stmt)
    with connect_admin() as a:
        assert a.execute("SELECT status FROM app.audit_anchor_runs WHERE run_id = %s", (result.run_id,)).fetchone() == ("FAILED",)


# ---- command line --------------------------------------------------------------------------------------------
def cli(**env):
    return subprocess.run([sys.executable, str(ROOT / "tools" / "write_audit_anchor.py"), "--base-delay", "0"],
                          capture_output=True, text=True, timeout=120,
                          env={**os.environ, "NEXUS_ALERT_GITHUB_TOKEN": "", "NEXUS_ALERT_SMTP_HOST": "", **env})


def test_aud12_command_line_exit_codes(healthy, gh, tmp_path):
    ok = cli(NEXUS_AUDIT_ANCHOR_DIR=str(tmp_path))
    assert ok.returncode == 0 and "written" in ok.stdout, ok.stderr
    assert len(anchor.DirectoryAnchorStore(tmp_path).read_all()) == 1
    failed = cli(NEXUS_AUDIT_ANCHOR_DIR=str(tmp_path / "missing"), NEXUS_ALERT_GITHUB_TOKEN="tok",
                 NEXUS_ALERT_GITHUB_REPO="o/r", NEXUS_ALERT_GITHUB_API=gh.url)
    assert failed.returncode == 2 and "code=DIR_MISSING" in failed.stderr, failed.stderr
    assert [i["title"] for i in gh.issues] == ["[SEV2] Audit anchor write failed"]
    unset = cli(NEXUS_AUDIT_ANCHOR_DIR="")
    assert unset.returncode == 3 and "code=NOT_CONFIGURED" in unset.stderr, unset.stderr  # and no channel configured
    assert str(tmp_path) not in failed.stderr + unset.stderr
    with connect_admin() as a:
        codes = [r[0]["code"] for r in a.execute(
            "SELECT payload FROM app.audit_events WHERE chain_id = %s AND action = 'ANCHOR_FAILED' ORDER BY seq DESC LIMIT 2",
            (PLATFORM,))]
    assert codes == ["NOT_CONFIGURED", "DIR_MISSING"]
