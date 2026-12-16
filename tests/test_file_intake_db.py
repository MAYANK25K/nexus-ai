"""Phase 3 groundwork: FILE-01 and FILE-02 against a real PostgreSQL (status rows, RLS, audit events).

Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import os
import sys
import uuid

import psycopg
import pytest

from db.conn import connect, connect_admin, connect_app, load_env
from db.setup import run as run_setup
from nexus_api.audit import chain
from nexus_api.knowledge.intake import UploadConfigError, storage_path
from nexus_api.knowledge.service import FileIntake

HANG = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
CRASH = [sys.executable, "-I", "-c", "import os; os._exit(139)"]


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
def app(env):
    with connect_app() as conn:
        conn.autocommit = True
        yield conn


@pytest.fixture
def keys(env):
    return chain.AuditKeys.from_env()


@pytest.fixture
def intake_svc(app, keys, tmp_path):
    return FileIntake(app, keys, tmp_path)


@pytest.fixture
def tenants():
    return uuid.uuid4(), uuid.uuid4(), uuid.uuid4()  # tenant A, tenant B, actor


def row(app, tenant, file_id):
    with app.transaction():
        app.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant),))
        return app.execute("SELECT status, reason, media_type, size, sha256, parsed_at FROM document_files WHERE id = %s",
                           (file_id,)).fetchone()


def events(app, tenant, target):
    with app.transaction():
        app.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant),))
        return app.execute("SELECT action, payload FROM audit_events WHERE chain_id = %s AND target_id = %s ORDER BY seq",
                           (tenant, target)).fetchall()


def chain_ok(keys, tenant):
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as v:
        v.autocommit = True
        return chain.verify(v, keys, tenant) == []


# ---- FILE-01 ------------------------------------------------------------------------------------------------
def test_file01_accepted_upload_is_quarantined_under_a_random_name(intake_svc, app, keys, tenants, tmp_path):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "../../secret name.md", b"# Runbook")
    assert (res.status, res.code) == ("QUARANTINED", "OK")
    status, reason, media, size, sha, parsed_at = row(app, a, res.file_id)
    assert (status, reason, media, size, parsed_at) == ("QUARANTINED", None, "text/markdown", 9, None)
    assert [p.name for p in tmp_path.iterdir()] == [f"{res.file_id}.quarantine"]  # random id, never the client's name
    assert storage_path(tmp_path, res.file_id).read_bytes() == b"# Runbook"
    assert events(app, a, res.file_id) == [("UPLOAD_ACCEPTED", {"media": "TEXT_MARKDOWN", "size": 9})]
    assert chain_ok(keys, a)


def test_file01_rejected_upload_is_recorded_but_never_stored(intake_svc, app, keys, tenants, tmp_path):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "notes.txt", b"MZ\x90\x00" + b"\x00" * 50)  # renamed executable
    assert (res.status, res.code) == ("REJECTED", "FILE_TYPE")
    assert row(app, a, res.file_id)[:2] == ("REJECTED", "FILE_TYPE")
    assert list(tmp_path.iterdir()) == []
    assert events(app, a, res.file_id) == [("UPLOAD_REJECTED", {"code": "FILE_TYPE", "size": 54})]
    pdf = intake_svc.accept(a, actor, "a.pdf", b"%PDF-1.7 ...")
    assert (pdf.status, pdf.code) == ("REJECTED", "UNSUPPORTED_YET")
    assert chain_ok(keys, a)


def test_file01_audit_payload_holds_no_file_name(intake_svc, app, tenants):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "super-secret-plan.txt", b"hello")
    assert "secret" not in repr(events(app, a, res.file_id))


def test_file01_intake_fails_closed_without_an_upload_dir(app, keys, monkeypatch):
    monkeypatch.setenv("NEXUS_UPLOAD_DIR", "")  # blank, not deleted: every connection re-reads .env
    with pytest.raises(UploadConfigError):
        FileIntake(app, keys)


def test_file01_table_constraints(app, tenants):
    a = tenants[0]
    for status, reason in (("BOGUS", None), ("REJECTED", "lower case reason")):
        with pytest.raises(psycopg.errors.CheckViolation):
            with app.transaction():
                app.execute("SELECT set_config('app.tenant_id', %s, true)", (str(a),))
                app.execute("INSERT INTO document_files (id, tenant_id, sha256, size, status, reason) "
                            "VALUES (%s, %s, %s, 1, %s, %s)", (uuid.uuid4(), a, "0" * 64, status, reason))


# ---- RLS ----------------------------------------------------------------------------------------------------
def test_rls_other_tenant_sees_and_changes_nothing(intake_svc, app, tenants):
    a, b, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"tenant a data")
    assert row(app, b, res.file_id) is None
    with app.transaction():
        app.execute("SELECT set_config('app.tenant_id', %s, true)", (str(b),))
        assert app.execute("UPDATE document_files SET status = 'PARSED' WHERE id = %s", (res.file_id,)).rowcount == 0
        assert app.execute("SELECT count(*) FROM document_files WHERE tenant_id = %s", (a,)).fetchone()[0] == 0
    with app.transaction():  # no tenant set at all: nothing visible
        app.execute("SELECT set_config('app.tenant_id', '', true)")
        assert app.execute("SELECT count(*) FROM document_files").fetchone()[0] == 0
    assert row(app, a, res.file_id)[0] == "QUARANTINED"


def test_rls_cannot_write_a_row_for_another_tenant(app, tenants):
    a, b, _ = tenants
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app.transaction():
            app.execute("SELECT set_config('app.tenant_id', %s, true)", (str(b),))
            app.execute("INSERT INTO document_files (id, tenant_id, sha256, size, status) VALUES (%s, %s, %s, 1, "
                        "'QUARANTINED')", (uuid.uuid4(), a, "0" * 64))


def test_rls_policy_is_forced_and_app_cannot_delete(env, app, tenants):
    with connect_admin() as adm:
        assert adm.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'app.document_files'::regclass"
                           ).fetchone() == (True, True)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with app.transaction():
            app.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenants[0]),))
            app.execute("DELETE FROM document_files")


def test_rls_other_tenant_cannot_parse_the_file(intake_svc, app, tenants):
    a, b, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"tenant a data")
    other = intake_svc.parse(b, actor, res.file_id)
    assert (other.ok, other.code) == (False, "NOT_QUARANTINED")
    assert row(app, a, res.file_id)[0] == "QUARANTINED"


# ---- FILE-02 ------------------------------------------------------------------------------------------------
def test_file02_successful_parse_marks_the_file_parsed(intake_svc, app, keys, tenants):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"hello world")
    parsed = intake_svc.parse(a, actor, res.file_id)
    assert (parsed.ok, parsed.text) == (True, "hello world")
    status, reason, *_, parsed_at = row(app, a, res.file_id)
    assert (status, reason) == ("PARSED", None) and parsed_at is not None
    assert [e[0] for e in events(app, a, res.file_id)] == ["UPLOAD_ACCEPTED", "PARSED"]
    again = intake_svc.parse(a, actor, res.file_id)  # not quarantined any more
    assert (again.ok, again.code) == (False, "NOT_QUARANTINED")
    assert chain_ok(keys, a)


@pytest.mark.parametrize("command, code", [(HANG, "PARSE_TIMEOUT"), (CRASH, "PARSE_CRASH")])
def test_file02_hang_or_crash_leaves_the_file_quarantined(intake_svc, app, keys, tenants, command, code):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"hello world")
    failed = intake_svc.parse(a, actor, res.file_id, timeout=1, command=command)
    assert (failed.ok, failed.code) == (False, code)
    status, reason, *_, parsed_at = row(app, a, res.file_id)
    assert (status, reason, parsed_at) == ("QUARANTINED", code, None)
    assert events(app, a, res.file_id)[-1] == ("PARSE_FAILED", {"code": code})
    assert chain_ok(keys, a)


def test_file02_a_failed_parse_can_be_retried_and_still_succeed(intake_svc, app, tenants):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"retry me")
    assert intake_svc.parse(a, actor, res.file_id, timeout=1, command=HANG).code == "PARSE_TIMEOUT"
    assert intake_svc.parse(a, actor, res.file_id).ok
    assert row(app, a, res.file_id)[:2] == ("PARSED", None)


def test_file02_file_changed_after_intake_is_never_parsed(intake_svc, app, tenants, tmp_path):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"original")
    storage_path(tmp_path, res.file_id).write_bytes(b"swapped")
    failed = intake_svc.parse(a, actor, res.file_id)
    assert (failed.ok, failed.code) == (False, "FILE_CHANGED")
    assert row(app, a, res.file_id)[:2] == ("QUARANTINED", "FILE_CHANGED")


def test_file02_missing_file_stays_quarantined(intake_svc, app, tenants, tmp_path):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"original")
    storage_path(tmp_path, res.file_id).unlink()
    assert intake_svc.parse(a, actor, res.file_id).code == "FILE_CHANGED"
    assert row(app, a, res.file_id)[0] == "QUARANTINED"


def test_file02_a_parsed_file_is_never_handed_to_the_parser_again(intake_svc, app, tenants, monkeypatch):
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"once only")
    assert intake_svc.parse(a, actor, res.file_id).ok
    calls = []
    monkeypatch.setattr("nexus_api.knowledge.service.parse_file", lambda *a, **k: calls.append(1))
    assert intake_svc.parse(a, actor, res.file_id).code == "NOT_QUARANTINED"
    assert calls == []


def test_file02_status_changed_during_parsing_is_not_overwritten(intake_svc, app, tenants, monkeypatch):
    """The final UPDATE re-checks QUARANTINED: a file rejected while the parser ran does not become PARSED."""
    from nexus_api.knowledge.parse import ParseResult
    a, _, actor = tenants
    res = intake_svc.accept(a, actor, "a.txt", b"raced")

    def parse_while_someone_rejects(*args, **kwargs):
        with connect_admin() as adm:
            adm.execute("UPDATE app.document_files SET status = 'REJECTED', reason = 'FILE_TYPE' WHERE id = %s",
                        (res.file_id,))
        return ParseResult(True, "OK", "text")

    monkeypatch.setattr("nexus_api.knowledge.service.parse_file", parse_while_someone_rejects)
    assert intake_svc.parse(a, actor, res.file_id).code == "NOT_QUARANTINED"
    assert row(app, a, res.file_id)[0] == "REJECTED"
    assert [e[0] for e in events(app, a, res.file_id)] == ["UPLOAD_ACCEPTED"]
