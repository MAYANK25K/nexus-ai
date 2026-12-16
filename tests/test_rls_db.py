"""One company must never see the rows of another, even if the app forgets a WHERE.

Needs a real PostgreSQL. Without one these tests are skipped, unless REQUIRE_DB=1 as in CI.
They log in as nexus_app, the role of the running app, and use plain SQL.
"""
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import psycopg
import pytest

from db.conn import connect, connect_admin, connect_app, load_env
from db.setup import migration_files
from db.setup import run as run_setup

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def conn():
    load_env()
    try:
        run_setup()
        c = connect_app()
        # With autocommit, each `with conn.transaction()` below is a real transaction and not a savepoint.
        c.autocommit = True
    except Exception as exc:
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        pytest.skip(f"database not available: {exc}")
    yield c
    c.close()


def add_doc(conn, tenant_id, title):
    with conn.transaction():
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
        return conn.execute(
            "INSERT INTO documents (tenant_id, title) VALUES (%s, %s) RETURNING id", (str(tenant_id), title)
        ).fetchone()[0]


def count_visible(conn, tenant_id):
    with conn.transaction():
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
        return conn.execute("SELECT count(*) FROM documents").fetchone()[0]


def test_runtime_role_is_not_privileged(conn):
    row = conn.execute(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    assert row == (False, False, False, False)


def test_runtime_role_does_not_own_the_table_and_rls_is_forced(conn):
    owner, forced, enabled = conn.execute(
        "SELECT t.tableowner, c.relforcerowsecurity, c.relrowsecurity "
        "FROM pg_tables t JOIN pg_class c ON c.relname = t.tablename "
        "JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = t.schemaname "
        "WHERE t.schemaname = 'app' AND t.tablename = 'documents'"
    ).fetchone()
    assert owner == "nexus_owner"
    assert forced and enabled


def test_tenant_sees_only_its_own_rows(conn):
    a, b = uuid.uuid4(), uuid.uuid4()
    add_doc(conn, a, "A secret")
    add_doc(conn, b, "B secret")
    assert count_visible(conn, a) == 1
    assert count_visible(conn, b) == 1


def test_missing_context_returns_no_rows(conn):
    # Nobody said which tenant this is, so nothing may be visible.
    add_doc(conn, uuid.uuid4(), "exists")
    with conn.transaction():
        assert conn.execute("SELECT count(*) FROM documents").fetchone()[0] == 0


def test_context_does_not_leak_to_the_next_transaction(conn):
    # Connections are reused, so the tenant of the last transaction must be forgotten.
    a = uuid.uuid4()
    add_doc(conn, a, "mine")
    assert count_visible(conn, a) == 1
    with conn.transaction():
        assert conn.execute("SELECT count(*) FROM documents").fetchone()[0] == 0


def test_other_tenant_cannot_update_or_delete(conn):
    a, b = uuid.uuid4(), uuid.uuid4()
    doc = add_doc(conn, a, "keep me")
    with conn.transaction():
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(b),))
        assert conn.execute("UPDATE documents SET title = 'hacked' WHERE id = %s", (doc,)).rowcount == 0
        assert conn.execute("DELETE FROM documents WHERE id = %s", (doc,)).rowcount == 0
    with conn.transaction():
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(a),))
        assert conn.execute("SELECT title FROM documents WHERE id = %s", (doc,)).fetchone()[0] == "keep me"


def test_cannot_insert_a_row_for_another_tenant(conn):
    a, b = uuid.uuid4(), uuid.uuid4()
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(a),))
            conn.execute("INSERT INTO documents (tenant_id, title) VALUES (%s, 'forged')", (str(b),))


def test_cannot_move_a_row_to_another_tenant(conn):
    a, b = uuid.uuid4(), uuid.uuid4()
    doc = add_doc(conn, a, "mine")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(a),))
            conn.execute("UPDATE documents SET tenant_id = %s WHERE id = %s", (str(b), doc))


def test_runtime_role_cannot_change_the_rules(conn):
    # An attacker inside the app must not be able to switch the protection off.
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            conn.execute("DROP POLICY tenant_isolation ON app.documents")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            conn.execute("ALTER TABLE app.documents DISABLE ROW LEVEL SECURITY")
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            conn.execute("CREATE TABLE app.sneaky (x int)")


def test_admin_connection_is_only_for_setup(conn):
    # Shows that connect_admin really is the superuser, so the tests above mean something.
    admin = connect_admin()
    try:
        assert admin.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0] is True
    finally:
        admin.close()


def test_setup_applies_every_migration_on_an_empty_database_and_can_run_again(conn):
    """021 once lay in the folder and was never applied, and nobody noticed. So compare what the files create with what
    is really there."""
    files = sorted((ROOT / "db" / "migrations").glob("*.sql"))
    wanted = set()
    for path in files:
        sql = re.sub(r"--[^\n]*", "", path.read_text(encoding="utf-8"))
        wanted |= {name.split(".")[-1] for name in
                   re.findall(r"CREATE (?:TABLE|(?:UNIQUE )?INDEX) IF NOT EXISTS ([\w.]+)", sql)}
    assert {"documents", "audit_events_target"} <= wanted
    name = f"nexus_fresh_{uuid.uuid4().hex[:8]}"
    with connect_admin() as a:
        a.autocommit = True
        a.execute(f"CREATE DATABASE {name}")  # our own random name
    try:
        for _ in range(2):
            r = subprocess.run([sys.executable, "-m", "db.setup"], env=dict(os.environ, POSTGRES_DB=name), cwd=ROOT,
                               capture_output=True, text=True, timeout=120)
            assert r.returncode == 0, r.stderr[-800:]
        with connect(os.environ.get("POSTGRES_USER", "nexus_admin"), os.environ["POSTGRES_PASSWORD"], name) as c:
            there = {row[0] for row in c.execute("SELECT c.relname FROM pg_class c JOIN pg_namespace n "
                                                 "ON n.oid = c.relnamespace WHERE n.nspname = 'app'")}
        assert wanted - there == set()
    finally:
        with connect_admin() as a:
            a.autocommit = True
            a.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


def test_every_migration_file_has_its_own_number():
    names = [p.name for p in migration_files()]
    assert all(re.fullmatch(r"\d{3}_[a-z0-9_]+\.sql", n) for n in names)
    assert len({n[:3] for n in names}) == len(names), "two files with one number have no clear order"
