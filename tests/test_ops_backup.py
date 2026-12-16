"""OPS-01, OPS-02, OPS-06, OPS-07: encrypted backup, restore drill, freshness alert, no overwrite.

Real PostgreSQL and the pg_dump/pg_restore tools are needed. On a laptop without them the tests skip; in CI (REQUIRE_DB=1) they must run.
NEXUS_PG_MODE=local (CI) runs the tools directly; the default "docker" mode runs them inside the db container.
"""
import os
import shutil
import stat
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from fake_alert_servers import FakeGitHub
from ops import crypto
from ops.alerts import AlertChannel
from ops.backup import check_backup_freshness, run_backup, write_backup
from ops.pg import PgSettings
from ops.restore import restore_drill

CANARY = "CANARY-PLAINTEXT-" + uuid.uuid4().hex
PASSPHRASE = "test-passphrase-only"


@pytest.fixture(scope="module")
def env():
    load_env()
    try:
        run_setup()
        with connect_admin():
            pass
        PgSettings.from_env().dump()
    except Exception as exc:
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        pytest.skip(f"database or pg tools not available: {exc}")


@pytest.fixture(scope="module")
def keys():
    return crypto.generate_keypair(PASSPHRASE)


@pytest.fixture(scope="module")
def seeded(env):
    tenant = uuid.uuid4()
    with connect_admin() as admin:
        admin.execute("INSERT INTO app.documents (tenant_id, title) VALUES (%s, %s)", (str(tenant), CANARY))
    return tenant


@pytest.fixture
def pg(env):
    return PgSettings.from_env()


@pytest.fixture
def gh():
    s = FakeGitHub()
    yield s
    s.close()


def test_ops01_backup_has_no_plaintext_and_needs_the_key(pg, keys, seeded, tmp_path):
    private, public = keys
    assert CANARY.encode() in pg.run("pg_dump", "-d", pg.database, "-Fp"), "control: a plain-text dump must contain the canary, or this test proves nothing"
    path = run_backup(pg, public, tmp_path)
    blob = path.read_bytes()
    assert CANARY.encode() not in blob and b"PGDMP" not in blob
    assert crypto.decrypt(blob, private, PASSPHRASE).startswith(b"PGDMP")  # the real dump comes back (-Fc is compressed, so no plain canary)
    other_private, _ = crypto.generate_keypair("other")
    for bad in (lambda: crypto.decrypt(blob, other_private, "other"), lambda: crypto.decrypt(blob, private, "wrong-passphrase")):
        with pytest.raises(ValueError):
            bad()
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(ValueError):
        crypto.decrypt(bytes(tampered), private, PASSPHRASE)


def test_ops02_restore_drill_passes_and_is_logged(pg, keys, seeded, tmp_path):
    private, public = keys
    path = run_backup(pg, public, tmp_path)
    log = tmp_path / "restore-log.md"
    out = restore_drill(pg, path, private, PASSPHRASE, log)
    assert out["ok"] and out["documents"] >= 1 and out["seconds"] >= 0
    assert path.name in log.read_text() and "PASS" in log.read_text()
    with connect_admin() as admin:  # the scratch database must be gone
        left = admin.execute("SELECT count(*) FROM pg_database WHERE datname LIKE 'nexus_scratch_%'").fetchone()[0]
    assert left == 0


def test_ops02_drill_fails_loudly_with_the_wrong_key_and_still_cleans_up(pg, keys, seeded, tmp_path):
    _, public = keys
    path = run_backup(pg, public, tmp_path)
    wrong, _ = crypto.generate_keypair("x")
    with pytest.raises(ValueError):
        restore_drill(pg, path, wrong, "x", tmp_path / "log.md")
    assert not (tmp_path / "log.md").exists(), "a failed drill must not write a PASS row"
    with connect_admin() as admin:
        assert admin.execute("SELECT count(*) FROM pg_database WHERE datname LIKE 'nexus_scratch_%'").fetchone()[0] == 0


def test_ops02_drill_detects_broken_row_security(pg, keys, seeded, tmp_path):
    """Sabotage: dump a database whose RLS is not forced; the drill must refuse to pass it."""
    private, public = keys
    bad_db = "nexus_bad_" + uuid.uuid4().hex[:8]
    with connect(pg.user, pg.password, "postgres") as a:
        a.autocommit = True
        a.execute(f'CREATE DATABASE "{bad_db}"')
    try:
        pg.restore(pg.dump(), bad_db)
        with connect(pg.user, pg.password, bad_db) as c:
            c.execute("ALTER TABLE app.documents NO FORCE ROW LEVEL SECURITY")
        path = write_backup(tmp_path, crypto.encrypt(pg.dump(bad_db), public), datetime.now(timezone.utc))
        with pytest.raises(AssertionError, match="row security"):
            restore_drill(pg, path, private, PASSPHRASE)
    finally:
        with connect(pg.user, pg.password, "postgres") as a:
            a.autocommit = True
            a.execute(f'DROP DATABASE IF EXISTS "{bad_db}" WITH (FORCE)')


def test_ops06_missing_empty_and_stale_backups_alert(gh, tmp_path):
    ch = AlertChannel(github_repo="o/r", github_token="t", github_api=gh.url)
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    assert check_backup_freshness(tmp_path, ch, now) is False and "No backup" in gh.issues[-1]["title"]
    old = write_backup(tmp_path, b"x", now - timedelta(hours=27))
    assert check_backup_freshness(tmp_path, ch, now) is False and "stale" in gh.issues[-1]["title"]
    write_backup(tmp_path, b"", now - timedelta(hours=1))  # a zero-byte file must not count as fresh
    assert check_backup_freshness(tmp_path, ch, now) is False and len(gh.issues) == 3
    write_backup(tmp_path, b"y", now - timedelta(hours=25, minutes=59))
    assert check_backup_freshness(tmp_path, ch, now) is True and len(gh.issues) == 3
    assert old.exists()


def test_ops06_failed_backup_alerts(gh, keys, tmp_path):
    bad = PgSettings("local", str(tmp_path), "127.0.0.1", "1", "u", "p", "d")  # no pg_dump in this folder
    with pytest.raises(FileNotFoundError):
        run_backup(bad, keys[1], tmp_path, AlertChannel(github_repo="o/r", github_token="t", github_api=gh.url))
    assert gh.issues and "Backup failed" in gh.issues[0]["title"]


def test_ops07_writer_never_overwrites_and_file_is_read_only(tmp_path):
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    p = write_backup(tmp_path, b"first", now)
    assert not (p.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    with pytest.raises(FileExistsError):
        write_backup(tmp_path, b"second", now)
    assert p.read_bytes() == b"first"


def test_ops07_database_roles_cannot_write_files_on_the_server(env):
    load_env()
    for user, pw in (("nexus_app", os.environ["NEXUS_APP_PASSWORD"]), ("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"]),
                     ("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"])):
        with connect(user, pw) as c:
            c.autocommit = True
            assert c.execute("SELECT pg_has_role(current_user, 'pg_write_server_files', 'member')").fetchone()[0] is False
            with pytest.raises(Exception, match="permission denied"):
                c.execute("COPY (SELECT 1) TO '/tmp/nexus_should_not_exist'")
    assert not os.path.exists("/tmp/nexus_should_not_exist")


@pytest.fixture
def scratch_copy(env):
    """A copy of the database that a test may damage; yields its name and drops it afterwards."""
    pg = PgSettings.from_env()
    name = "nexus_bad_" + uuid.uuid4().hex[:8]
    with connect(pg.user, pg.password, "postgres") as a:
        a.autocommit = True
        a.execute(f'CREATE DATABASE "{name}"')
    try:
        pg.restore(pg.dump(), name)
        yield name
    finally:
        with connect(pg.user, pg.password, "postgres") as a:
            a.autocommit = True
            a.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture(scope="module")
def department_document(env):
    """What the demo has: an approved runbook that belongs to a department."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import seed_demo
    tag = uuid.uuid4().hex[:8]
    return seed_demo.seed(f"Restore drill {tag}", f"drill-{tag}.nexus.test")


def drill_of(pg, keys, database, tmp_path):
    private, public = keys
    path = write_backup(tmp_path, crypto.encrypt(pg.dump(database), public), datetime.now(timezone.utc))
    return restore_drill(pg, path, private, PASSPHRASE)


def test_ops02_drill_passes_when_every_document_belongs_to_a_department(pg, keys, department_document, scratch_copy,
                                                                       tmp_path):
    with connect(pg.user, pg.password, scratch_copy) as c:
        c.execute("DELETE FROM app.documents WHERE department_id IS NULL")
    assert drill_of(pg, keys, scratch_copy, tmp_path)["ok"]


def test_ops02_drill_detects_broken_department_isolation(pg, keys, department_document, scratch_copy, tmp_path):
    with connect(pg.user, pg.password, scratch_copy) as c:
        c.execute("DROP POLICY department_isolation ON app.documents")
    with pytest.raises(AssertionError, match="row security does not isolate departments"):
        drill_of(pg, keys, scratch_copy, tmp_path)
