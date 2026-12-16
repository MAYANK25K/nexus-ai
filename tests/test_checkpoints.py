"""The encrypted checkpoint store: tenants cannot reach each other, and planted data is refused.

Needs a real PostgreSQL. Without one these tests are skipped, unless REQUIRE_DB=1 as in CI.
"""
import inspect
import os
import pickle
import re
import threading
import uuid
from pathlib import Path

import ormsgpack
import psycopg
import pytest

from db.conn import connect, connect_admin, conninfo_for, load_env
from db.setup import run as run_setup
from nexus_api.checkpoint_gateway import CheckpointGateway
from nexus_api.secure_serde import StateRejected

ROOT = Path(__file__).resolve().parent.parent
TABLES = ("checkpoints", "checkpoint_blobs", "checkpoint_writes")
STATE = {"ticket_id": str(uuid.uuid4()), "step": "TRIAGE", "attempt": 2, "plan": {"STEP": "TRIAGE"}}


@pytest.fixture(scope="module")
def gateway():
    load_env()
    try:
        run_setup()
        gw = CheckpointGateway(conninfo_for("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"]),
                               key=os.urandom(32), max_size=1)
    except Exception as exc:
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        pytest.skip(f"database not available: {exc}")
    yield gw
    gw.close()


def ckpt_conn():
    """Plain SQL with the login of the store, which is what an attacker with its password has."""
    c = connect("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"])
    c.autocommit = True
    return c


def new_thread(gateway, state=STATE):
    tenant, conv = uuid.uuid4(), uuid.uuid4()
    gateway.save(tenant, conv, state)
    return tenant, conv


def rows_for(conn, tenant, conv=None):
    prefix = f"{tenant}:" + (f"{conv}" if conv else "")
    return [conn.execute(f"SELECT count(*) FROM checkpoints.{t} WHERE thread_id LIKE %s", (prefix + "%",)).fetchone()[0]
            for t in TABLES]


def test_ckpt_00_gateway_round_trip_works(gateway):
    tenant, conv = new_thread(gateway)
    assert gateway.load(tenant, conv) == STATE


def test_ckpt_00_a_second_save_replaces_lists_and_dicts_too(gateway):
    tenant, conv = new_thread(gateway, {"step": "TRIAGE", "plan": {"STEP": "TRIAGE"}, "done": ["A"]})
    latest = {"step": "FIX", "plan": {"STEP": "FIX"}, "done": ["A", "B"]}
    gateway.save(tenant, conv, latest)
    assert gateway.load(tenant, conv) == latest


def test_ckpt_01_other_tenant_cannot_load_or_touch_a_thread(gateway):
    a, conv = new_thread(gateway)
    b = uuid.uuid4()
    assert gateway.load(b, conv) is None  # through the gateway
    gateway.delete(b, conv)               # deleting someone else's thread removes nothing
    assert gateway.load(a, conv) == STATE
    with ckpt_conn() as c:                # and with plain SQL
        c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(b),))
        assert rows_for(c, a) == [0, 0, 0]
        assert c.execute("DELETE FROM checkpoints.checkpoints").rowcount == 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("INSERT INTO checkpoints.checkpoint_writes (thread_id, checkpoint_ns, checkpoint_id, task_id, idx,"
                      " channel, type, blob) VALUES (%s, '', 'x', 't', 0, 'c', 'msgpack+aes', %s)",
                      (f"{a}:{conv}", b"forged"))


def test_ckpt_02_crafted_payloads_are_not_reconstructed_and_run_no_code(gateway, tmp_path):
    tenant, conv = new_thread(gateway)
    marker = tmp_path / "pwned"

    class Evil:
        def __reduce__(self):
            return (os.system, (f"touch {marker}",))

    crafted = {
        "pickle": pickle.dumps(Evil()),
        "msgpack": ormsgpack.packb(ormsgpack.Ext(0, ormsgpack.packb(("os", "system", f"touch {marker}")))),
    }
    for kind, blob in crafted.items():
        with connect_admin() as admin:  # an attacker who can write to the table
            changed = admin.execute("UPDATE checkpoints.checkpoint_blobs SET type = %s, blob = %s WHERE thread_id = %s",
                                    (kind, blob, f"{tenant}:{conv}")).rowcount
        assert changed >= 1, "state should have produced at least one blob row"
        with pytest.raises(Exception):
            gateway.load(tenant, conv)
        assert not marker.exists(), f"{kind} payload executed code"


def test_ckpt_03_missing_context_returns_no_rows_and_rejects_writes(gateway):
    tenant, conv = new_thread(gateway)
    with ckpt_conn() as c:
        assert rows_for(c, tenant) == [0, 0, 0]
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("INSERT INTO checkpoints.checkpoint_writes (thread_id, checkpoint_ns, checkpoint_id, task_id, idx,"
                      " channel, type, blob) VALUES (%s, '', 'x', 't', 0, 'c', 'msgpack+aes', %s)",
                      (f"{tenant}:{conv}", b"forged"))


def test_ckpt_04_pooled_connection_carries_no_tenant_context(gateway):
    new_thread(gateway)  # the pool has one connection, so the next user gets the same one
    with gateway.connection_context_for_tests() as c:
        value = c.execute("SELECT current_setting('app.tenant_id', true) AS v").fetchone()["v"]
        assert not value, f"tenant context leaked: {value!r}"


def test_ckpt_05_roles_are_separated(gateway):
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as app:
        for table in TABLES:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(f"SELECT 1 FROM checkpoints.{table}")
            app.rollback()
    with connect_admin() as admin:
        assert admin.execute("SELECT has_schema_privilege('nexus_auth', 'checkpoints', 'USAGE')").fetchone()[0] is False
        assert admin.execute("SELECT has_schema_privilege('nexus_app', 'checkpoints', 'USAGE')").fetchone()[0] is False
    with ckpt_conn() as c:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("SELECT 1 FROM app.documents")


def test_ckpt_06_only_the_gateway_uses_the_saver_and_callers_cannot_pick_a_thread(gateway):
    allowed = {"apps/api/nexus_api/checkpoint_gateway.py", "db/setup.py"}  # setup only creates its tables
    offenders = []
    for path in ROOT.rglob("*.py"):
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith((".venv/", ".claude/", "evidence/", ".git/", "node_modules/")) or rel == "tests/test_checkpoints.py":
            continue
        if re.search(r"langgraph\.checkpoint\.postgres", path.read_text(encoding="utf-8")) and rel not in allowed:
            offenders.append(rel)
    assert not offenders, f"only the gateway may import the saver: {offenders}"
    for name, method in inspect.getmembers(CheckpointGateway, inspect.isfunction):
        if not name.startswith("_"):
            params = set(inspect.signature(method).parameters)
            assert not params & {"thread_id", "checkpoint_ns", "config"}, f"{name} lets callers pick a thread"


def test_ckpt_07_concurrent_tenants_never_see_each_other(gateway):
    gw = CheckpointGateway(conninfo_for("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"]),
                           key=os.urandom(32), max_size=4)
    t1, t2, c1, c2 = (uuid.uuid4() for _ in range(4))
    bad = []

    def work(me, mine, other_tenant, other_conv):
        for i in range(15):
            try:
                gw.save(me, mine, {"step": "A" if me == t1 else "B", "n": i})
                got = gw.load(me, mine)
                if got is None or got["step"] != ("A" if me == t1 else "B"):
                    bad.append("own data wrong")
                if gw.load(me, other_conv) is not None or gw.load(other_tenant, mine) is not None:
                    bad.append("cross-tenant read")
            except Exception as exc:  # an error is as bad as a wrong answer
                bad.append(repr(exc))

    threads = [threading.Thread(target=work, args=a) for a in
               ((t1, c1, t2, c2), (t2, c2, t1, c1), (t1, c1, t2, c2), (t2, c2, t1, c1))]
    [t.start() for t in threads]
    [t.join() for t in threads]
    gw.close()
    assert not bad, bad[:3]


def test_ckpt_08_unencrypted_data_is_rejected_and_state_holds_only_ids_and_codes(gateway):
    tenant, conv = new_thread(gateway)
    with connect_admin() as admin:
        changed = admin.execute("UPDATE checkpoints.checkpoint_blobs SET type = 'msgpack', blob = %s WHERE thread_id = %s",
                                (ormsgpack.packb({"k": "FORGED"}), f"{tenant}:{conv}")).rowcount
    assert changed >= 1
    with pytest.raises(ValueError, match="unencrypted"):
        gateway.load(tenant, conv)
    # Free text and unknown objects are refused before anything is saved.
    for bad in ({"note": "my password is hunter2"}, {"plan": {"STEP": "please reset bob's password"}}, {"x": 1.5},
                {"x": object()}):
        with pytest.raises(StateRejected):
            gateway.save(uuid.uuid4(), uuid.uuid4(), bad)


def test_ckpt_strict_mode_is_on():
    assert os.environ["LANGGRAPH_STRICT_MSGPACK"] == "true"
