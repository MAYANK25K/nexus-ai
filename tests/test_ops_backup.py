"""Backups: encrypted, never overwritten, missed when they are late, and really restorable.

Needs a real PostgreSQL. Without one these tests are skipped, unless REQUIRE_DB=1 as in CI.
They also need pg_dump and pg_restore: NEXUS_PG_MODE=local uses the installed tools, the default uses the ones in the
database container.
"""
import os
import shutil
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from fake_alert_servers import FakeGitHub
from ops import crypto
from ops import pg as pg_module
from ops.alerts import AlertChannel
from ops import backup as backup_module
from ops.backup import check_backup_freshness, newest_backup, run_backup, write_backup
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
    assert crypto.decrypt(blob, private, PASSPHRASE).startswith(b"PGDMP")  # PGDMP: how every such dump starts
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
    with connect_admin() as admin:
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
    """Back up a database whose row security is switched off. The drill must not pass it."""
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
    write_backup(tmp_path, b"", now - timedelta(hours=1))  # an empty file is not a backup
    assert check_backup_freshness(tmp_path, ch, now) is False and len(gh.issues) == 3
    write_backup(tmp_path, b"y", now - timedelta(hours=25, minutes=59))
    assert check_backup_freshness(tmp_path, ch, now) is True and len(gh.issues) == 3
    assert old.exists()


def test_ops06_failed_backup_alerts(gh, keys, tmp_path):
    bad = PgSettings("local", str(tmp_path), "127.0.0.1", "1", "u", "p", "d")  # this folder has no pg_dump
    with pytest.raises(FileNotFoundError):
        run_backup(bad, keys[1], tmp_path, AlertChannel(github_repo="o/r", github_token="t", github_api=gh.url))
    assert gh.issues and "Backup failed" in gh.issues[0]["title"]


def test_ops06_a_half_written_backup_does_not_count_as_fresh(tmp_path, monkeypatch):
    def disk_full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(backup_module.os, "fsync", disk_full)
    with pytest.raises(OSError):
        write_backup(tmp_path, b"only the first half", datetime.now(timezone.utc))
    assert newest_backup(tmp_path) is None and not list(tmp_path.iterdir())


def test_ops06_a_file_with_an_impossible_date_does_not_stop_the_check(tmp_path):
    (tmp_path / "nexus-99999999T999999Z.dump.enc").write_bytes(b"x")
    assert newest_backup(tmp_path) is None


def test_ops06_a_missing_public_key_alerts(gh, tmp_path, monkeypatch):
    for name, value in {"NEXUS_BACKUP_PUBLIC_KEY": str(tmp_path / "gone.pem"), "NEXUS_BACKUP_DIR": str(tmp_path / "out"),
                        "NEXUS_ALERT_GITHUB_REPO": "o/r", "NEXUS_ALERT_GITHUB_TOKEN": "t", "NEXUS_ALERT_GITHUB_API": gh.url,
                        "NEXUS_ALERT_SMTP_HOST": ""}.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(FileNotFoundError):
        backup_module.main(["backup", "run"])
    assert "Backup failed" in gh.issues[0]["title"]


def test_keygen_never_replaces_a_key(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_module.getpass, "getpass", lambda prompt: "pw")
    backup_module.main(["backup", "keygen", str(tmp_path)])
    public = (tmp_path / "backup_public.pem").read_bytes()
    (tmp_path / "backup_private.pem").unlink()  # moved to a safe place, as the instructions say
    with pytest.raises(SystemExit, match="already exists"):
        backup_module.main(["backup", "keygen", str(tmp_path)])
    assert (tmp_path / "backup_public.pem").read_bytes() == public and not (tmp_path / "backup_private.pem").exists()


def test_ops06_a_backup_that_hangs_is_stopped_and_alerts(gh, keys, tmp_path, monkeypatch):
    """The fake pg_dump starts a second program that keeps the pipe open, as `docker compose exec` does."""
    sleeper = tmp_path / "sleeper.py"
    sleeper.write_text("import time\ntime.sleep(30)\n")
    if os.name == "nt":
        (tmp_path / "pg_dump.bat").write_text(f'@"{sys.executable}" "{sleeper}"\n')
    else:
        (tmp_path / "pg_dump").write_text(f'#!/bin/sh\n"{sys.executable}" "{sleeper}"\necho end\n')
        (tmp_path / "pg_dump").chmod(0o755)
    monkeypatch.setattr(pg_module, "TIMEOUT_SECONDS", 1)
    hangs = PgSettings("local", str(tmp_path), "127.0.0.1", "1", "u", "p", "d")
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="did not finish"):
        run_backup(hangs, keys[1], tmp_path / "out", AlertChannel(github_repo="o/r", github_token="t", github_api=gh.url))
    assert time.monotonic() - started < 15, "the helper program was not stopped"
    assert "Backup failed" in gh.issues[0]["title"] and not (tmp_path / "out").exists()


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
    """A copy of the database that a test may damage."""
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
    """An approved runbook that belongs to a department, as in the demo."""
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


@pytest.mark.parametrize("flags", [[], ["-O"]], ids=["normal", "optimised"])
def test_ops02_drill_checks_every_table_also_with_python_O(pg, keys, seeded, scratch_copy, tmp_path, flags):
    """python -O removes assert statements. The drill must still refuse a copy without row security."""
    private, public = keys
    with connect(pg.user, pg.password, scratch_copy) as c:
        c.execute("ALTER TABLE checkpoints.checkpoint_blobs NO FORCE ROW LEVEL SECURITY")
    path = write_backup(tmp_path, crypto.encrypt(pg.dump(scratch_copy), public), datetime.now(timezone.utc))
    (tmp_path / "key.pem").write_bytes(private)
    code = ("import sys; from pathlib import Path; from ops.pg import PgSettings; from ops.restore import restore_drill; "
            "restore_drill(PgSettings.from_env(), Path(sys.argv[1]), Path(sys.argv[2]).read_bytes(), sys.argv[3])")
    out = subprocess.run([sys.executable, *flags, "-c", code, str(path), str(tmp_path / "key.pem"), PASSPHRASE],
                         capture_output=True, text=True, timeout=120, cwd=Path(__file__).resolve().parent.parent)
    assert out.returncode != 0 and "row security not forced on checkpoints.checkpoint_blobs" in out.stderr


def test_ops02_drill_says_so_when_there_was_nothing_to_test_the_separation_with(pg, keys, scratch_copy, tmp_path):
    private, public = keys
    with connect(pg.user, pg.password, scratch_copy) as c:
        c.execute("TRUNCATE app.documents CASCADE")
    path = write_backup(tmp_path, crypto.encrypt(pg.dump(scratch_copy), public), datetime.now(timezone.utc))
    out = restore_drill(pg, path, private, PASSPHRASE, tmp_path / "log.md")
    assert out["isolation_checked"] is False and "no document to test" in (tmp_path / "log.md").read_text()
