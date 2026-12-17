"""Prove that the newest backup can be restored: put it into a temporary database, check it, delete it again.

    python -m ops.restore drill <private_key.pem>

It asks for the passphrase of the key, or reads it from NEXUS_BACKUP_KEY_PASSPHRASE. The database roles are not part of
a backup, so on an empty server create them first (python -m db.setup does that).
"""
import getpass
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from db.conn import connect, load_env
from ops import crypto
from ops.backup import backup_dir, newest_backup
from ops.pg import ROOT, PgSettings

LOG = ROOT / "docs" / "ops" / "restore-log.md"
HEADER = ("# Restore log\n\nOne row per restore drill (OPS-02). Targets: recovery time 4 hours, recovery point 24 hours.\n\n"
          "| Date (UTC) | Backup file | Size (bytes) | Restore seconds | Tables checked | Result |\n|---|---|---|---|---|---|\n")
CHECKED = ("app.documents", "app.jobs", "checkpoints.checkpoints", "checkpoints.checkpoint_blobs", "checkpoints.checkpoint_writes")


def _require(condition: bool, message: str) -> None:
    # Not the assert statement: `python -O` removes those, and then the drill would pass without checking anything.
    if not condition:
        raise AssertionError(message)


def _check_isolation(database: str, plain, scoped) -> None:
    """Look at the copy with the role of the app: a tenant must see its own document and nobody else may."""
    failed = "row security does not isolate tenants after restore"
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"], database) as app:
        app.autocommit = True
        _require(app.execute("SELECT count(*) FROM documents").fetchone()[0] == 0, "no tenant context must see no rows")

        def sees(tenant, user, document) -> bool:
            with app.transaction():
                app.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.user_id', %s, true)",
                            (str(tenant), str(user) if user else ""))
                return app.execute("SELECT count(*) FROM documents WHERE id = %s", (document,)).fetchone()[0] == 1

        stranger = uuid.uuid4()
        if plain:
            tenant, document = plain
            _require(sees(tenant, None, document) and not sees(stranger, None, document), failed)
        if scoped:
            tenant, document, member = scoped
            _require(sees(tenant, member, document) and not sees(stranger, member, document), failed)
            _require(not sees(tenant, stranger, document) and not sees(tenant, None, document),
                     "row security does not isolate departments after restore")


def restore_drill(pg: PgSettings, backup_path: Path, private_pem: bytes, passphrase: str, log_path=None) -> dict:
    started = time.perf_counter()
    scratch = "nexus_scratch_" + uuid.uuid4().hex[:10]
    result = {"backup": backup_path.name, "size": backup_path.stat().st_size, "scratch": scratch}
    with connect(pg.user, pg.password, "postgres") as admin:
        admin.autocommit = True
        admin.execute(f'CREATE DATABASE "{scratch}"')  # our own random name, no user input
    try:
        pg.restore(crypto.decrypt(backup_path.read_bytes(), private_pem, passphrase), scratch)
        result["seconds"] = round(time.perf_counter() - started, 2)
        with connect(pg.user, pg.password, scratch) as admin:
            for table in CHECKED:
                schema, name = table.split(".")
                row = admin.execute("SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n "
                                    "ON n.oid = c.relnamespace WHERE n.nspname = %s AND c.relname = %s", (schema, name)).fetchone()
                _require(row is not None, f"{table} missing after restore")
                _require(row == (True, True), f"row security not forced on {table} after restore")
            result["documents"] = admin.execute("SELECT count(*) FROM app.documents").fetchone()[0]
            # A document of a department is hidden from colleagues outside it, so for that kind we need a member too.
            plain = admin.execute("SELECT tenant_id, id FROM app.documents WHERE department_id IS NULL LIMIT 1").fetchone()
            scoped = admin.execute(
                "SELECT d.tenant_id, d.id, m.user_id FROM app.documents d JOIN app.department_members m "
                "ON m.tenant_id = d.tenant_id AND m.department_id = d.department_id LIMIT 1").fetchone()
        result["isolation_checked"] = bool(plain or scoped)
        if result["isolation_checked"]:
            _check_isolation(scratch, plain, scoped)
        result["ok"] = True
    finally:
        with connect(pg.user, pg.password, "postgres") as admin:
            admin.autocommit = True
            admin.execute(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)')
    if log_path is not None:
        log_path = Path(log_path)
        if not log_path.exists():
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_path.write_text(HEADER, encoding="utf-8")
        verdict = "PASS" if result["isolation_checked"] else "PASS, but no document to test the separation with"
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"| {datetime.now(timezone.utc):%Y-%m-%d %H:%M} | {result['backup']} | {result['size']} | "
                    f"{result['seconds']} | {len(CHECKED)} | {verdict} |\n")
    return result


def main(argv):
    load_env()
    if len(argv) >= 3 and argv[1] == "drill":
        newest = newest_backup(backup_dir())
        if newest is None:
            sys.exit("no backup found")
        passphrase = os.environ.get("NEXUS_BACKUP_KEY_PASSPHRASE") or getpass.getpass("Private key passphrase: ")
        out = restore_drill(PgSettings.from_env(), newest[1], Path(argv[2]).read_bytes(), passphrase, LOG)
        print(out)
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
