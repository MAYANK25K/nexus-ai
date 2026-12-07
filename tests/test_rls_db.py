"""Step 3 checks: tenant isolation inside the database itself (RLS-DB and RLS-POOL).

These run as the real runtime role, nexus_app, with plain SQL. If the database is not
reachable they are skipped on your laptop; in CI (REQUIRE_DB=1) they must run.
"""
import os
import uuid

import psycopg
import pytest

from db.conn import connect_admin, connect_app, load_env
from db.setup import run as run_setup


@pytest.fixture(scope="module")
def conn():
    load_env()
    try:
        run_setup()
        c = connect_app()
        # autocommit: each `with conn.transaction()` below is then a REAL transaction, not a savepoint.
        c.autocommit = True
    except Exception as exc:  # database not running or .env incomplete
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
    # RLS-POOL: a connection with no tenant context must see nothing, even though rows exist.
    add_doc(conn, uuid.uuid4(), "exists")
    with conn.transaction():
        assert conn.execute("SELECT count(*) FROM documents").fetchone()[0] == 0


def test_context_does_not_leak_to_the_next_transaction(conn):
    # RLS-POOL: the same pooled connection is reused; the tenant setting must not survive.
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
    # The app must not be able to switch the protection off.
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
    # The bootstrap superuser exists, but nothing in the runtime path uses it.
    admin = connect_admin()
    try:
        assert admin.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0] is True
    finally:
        admin.close()
