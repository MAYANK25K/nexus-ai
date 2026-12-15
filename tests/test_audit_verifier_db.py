"""Phase 7: AUD-07 and AUD-08 against a real PostgreSQL (decision D-35).

AUD-07: an insider with database access AND the real audit key rewrites a whole chain (every hash and MAC
recomputed). chain.verify finds nothing; the comparison with the signed anchors does.
AUD-08: the database goes through the real encrypted backup and restore path (ops/backup.py, ops/pg.py) into a
scratch database, and the restored audit tables verify against the anchors.

Every check is limited to the test's own chain, so events left by other tests (other random audit keys) do not matter.
Skipped without the database unless REQUIRE_DB=1. The restore test also needs pg_dump/pg_restore of the server's major
version; outside CI a mismatch (for example version 18 tools against the version 16 server) skips it.
"""
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from Crypto.PublicKey import ECC  # nosec B413

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from nexus_api.audit import anchor, chain, signing, verifier
from ops import crypto
from ops.alerts import AlertChannel
from ops.backup import run_backup
from ops.pg import PgSettings

ROOT = Path(__file__).resolve().parent.parent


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
def keys(env):
    return chain.AuditKeys.from_env()


@pytest.fixture
def cid(env):
    chain_id = uuid.uuid4()
    yield chain_id
    with connect_admin() as a:
        a.execute("SET session_replication_role = replica")  # superuser only: lets the test clean up its own chain
        a.execute("DELETE FROM app.audit_events WHERE chain_id = %s", (chain_id,))
        a.execute("DELETE FROM app.audit_chain_heads WHERE chain_id = %s", (chain_id,))


@pytest.fixture
def signer():
    return signing.AnchorSigner.from_pem(ECC.generate(curve="Ed25519").export_key(format="PEM").encode())


def write_trust(path: Path, *signers) -> Path:
    import json
    path.write_text(json.dumps({"version": 1, "keys": [s.trust_entry() for s in signers]}), encoding="utf-8")
    return path


def auth_conn():
    c = connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"])
    c.autocommit = True
    return c


def write(keys, chain_id, n):
    with auth_conn() as c:
        for _ in range(n):
            with c.transaction():
                chain.append(c, keys, chain_id, "THING_DONE", payload={"n": 1})


def write_anchor(keys, store, signer):
    """One real anchor run as the writer role. The state row is left healthy for the other tests."""
    with auth_conn() as c:
        result = anchor.run_anchor(c, keys, store, AlertChannel(), sleep=lambda s: None, signer=signer)
    assert result.ok
    return result


def insider_rewrite(keys, chain_id, dbname=""):
    """What an insider with the database AND the audit key can do: rewrite every event and recompute both chains."""
    with connect(os.environ.get("POSTGRES_USER", "nexus_admin"), os.environ["POSTGRES_PASSWORD"], dbname) as a:
        a.execute("SET session_replication_role = replica")  # also disables the insert-only trigger
        rows = a.execute("SELECT seq, occurred_at, actor_id, target_type, target_id, correlation_id, payload_sha256, "
                         "key_id FROM app.audit_events WHERE chain_id = %s ORDER BY seq", (chain_id,)).fetchall()
        prev_hash = prev_mac = chain.GENESIS
        for seq, at, actor, ttype, tid, corr, psha, kid in rows:
            fields = chain.event_fields(chain_id, seq, at, actor, "HISTORY_REWRITTEN", ttype, tid, corr, psha, kid)
            h, m = chain.link_hash(fields, prev_hash), chain.link_mac(keys.keys[kid], fields, prev_mac)
            a.execute("UPDATE app.audit_events SET action = 'HISTORY_REWRITTEN', prev_hash = %s, event_hash = %s, "
                      "prev_mac = %s, mac = %s WHERE chain_id = %s AND seq = %s", (prev_hash, h, prev_mac, m, chain_id, seq))
            prev_hash, prev_mac = h, m
        a.execute("UPDATE app.audit_chain_heads SET last_hash = %s, last_mac = %s WHERE chain_id = %s",
                  (prev_hash, prev_mac, chain_id))


def check(anchor_dir, trusted, chain_id, dbname="", keys=None):
    records, rejected = verifier.read_anchor_dir(anchor_dir)
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"], dbname) as v:
        v.autocommit = True
        return verifier.verify_against_anchors(v, records, trusted, keys, chain_id, rejected)


def cli(anchor_dir, trust_path, chain_id, *extra):
    return subprocess.run([sys.executable, str(ROOT / "tools" / "verify_audit_anchors.py"), "--anchors", str(anchor_dir),
                           "--trust-list", str(trust_path), "--chain", str(chain_id), *extra],
                          capture_output=True, text=True, timeout=120)


def status(report, chain_id):
    return next(c for c in report.chains if c.chain_id == chain_id)


# ---- AUD-07 ---------------------------------------------------------------------------------------------------
def test_aud07_whole_chain_rewrite_with_the_real_key_fails_against_the_anchors(keys, cid, signer, tmp_path):
    write(keys, cid, 4)
    write_anchor(keys, anchor.DirectoryAnchorStore(tmp_path), signer)
    written = anchor.DirectoryAnchorStore(tmp_path).read_all()
    assert written and all(r["signed"] is True and r["key_id"] == signer.key_id for r in written)
    write(keys, cid, 2)  # newer events, not anchored yet
    trusted = {signer.key_id: signing.eddsa.import_public_key(signer.public_raw)}

    before = check(tmp_path, trusted, cid)
    assert before.findings == [] and before.exit_code == verifier.EXIT_OK
    assert (status(before, cid).last_anchored_seq, status(before, cid).unanchored_events) == (4, 2)

    insider_rewrite(keys, cid)
    with auth_conn() as c:
        assert chain.verify(c, keys, cid) == []  # control: the rewrite is internally perfect, the old check sees nothing
    after = check(tmp_path, trusted, cid, keys=keys)
    assert [(f.seq, f.code) for f in after.findings] == [(4, "ANCHOR_HASH_MISMATCH")]
    assert after.exit_code == verifier.EXIT_TAMPERED


def test_aud07_cutting_off_anchored_events_is_caught(keys, cid, signer, tmp_path):
    write(keys, cid, 3)
    write_anchor(keys, anchor.DirectoryAnchorStore(tmp_path), signer)
    with connect_admin() as a:
        a.execute("SET session_replication_role = replica")
        a.execute("DELETE FROM app.audit_events WHERE chain_id = %s AND seq = 3", (cid,))
        a.execute("UPDATE app.audit_chain_heads h SET last_seq = 2, last_hash = e.event_hash, last_mac = e.mac "
                  "FROM app.audit_events e WHERE h.chain_id = %s AND e.chain_id = h.chain_id AND e.seq = 2", (cid,))
    with auth_conn() as c:
        assert chain.verify(c, keys, cid) == []  # head moved back too, so only the anchor can tell
    trusted = {signer.key_id: signing.eddsa.import_public_key(signer.public_raw)}
    assert [f.code for f in check(tmp_path, trusted, cid).findings] == ["ANCHORED_EVENT_MISSING"]


def test_aud07_command_line_exit_codes(keys, cid, signer, tmp_path):
    anchors, other = tmp_path / "anchors", signing.AnchorSigner.from_pem(
        ECC.generate(curve="Ed25519").export_key(format="PEM").encode())
    anchors.mkdir()
    write(keys, cid, 2)
    write_anchor(keys, anchor.DirectoryAnchorStore(anchors), signer)
    trust_path = write_trust(tmp_path / "trust.json", signer)

    ok = cli(anchors, trust_path, cid)
    assert ok.returncode == 0, ok.stderr
    assert f"chain={cid} events=2 last anchored seq=2 unanchored_events=0" in ok.stdout

    wrong = cli(anchors, write_trust(tmp_path / "other.json", other), cid)  # anchors signed by a key not on the list
    assert wrong.returncode == 4 and "code=UNTRUSTED_KEY" in wrong.stderr

    insider_rewrite(keys, cid)
    bad = cli(anchors, trust_path, cid, "--with-hmac-key")
    assert bad.returncode == 2 and "code=ANCHOR_HASH_MISMATCH" in bad.stderr, bad.stderr


def test_unsigned_anchor_from_a_writer_without_a_key_is_rejected(keys, cid, signer, tmp_path):
    write(keys, cid, 1)
    write_anchor(keys, anchor.DirectoryAnchorStore(tmp_path), None)
    trusted = {signer.key_id: signing.eddsa.import_public_key(signer.public_raw)}
    rep = check(tmp_path, trusted, cid)
    assert {r.code for r in rep.rejected} == {"UNSIGNED"} and rep.exit_code == verifier.EXIT_ANCHORS


# ---- AUD-08 ---------------------------------------------------------------------------------------------------
def pg_tools_or_skip(pg: PgSettings) -> None:
    if os.environ.get("CI"):
        return  # CI installs matching client tools and must run this test
    if pg.mode != "local":
        pytest.skip("restore test runs with NEXUS_PG_MODE=local (CI)")
    try:
        out = subprocess.run([pg._tool("pg_restore"), "--version"], capture_output=True, text=True, check=True).stdout
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("pg_restore not available")
    with connect_admin() as a:
        server = int(a.execute("SHOW server_version_num").fetchone()[0]) // 10000
    tools = int(re.search(r"(\d+)", out).group(1))
    if tools != server:
        pytest.skip(f"pg_restore {tools} cannot restore into server {server}; CI runs this test")


def test_aud08_audit_tables_restored_from_backup_verify_against_the_anchors(keys, cid, signer, tmp_path):
    pg = PgSettings.from_env()
    pg_tools_or_skip(pg)
    anchors = tmp_path / "anchors"
    anchors.mkdir()
    write(keys, cid, 3)
    write_anchor(keys, anchor.DirectoryAnchorStore(anchors), signer)
    trusted = {signer.key_id: signing.eddsa.import_public_key(signer.public_raw)}

    private, public = crypto.generate_keypair("restore-test")
    backup = run_backup(pg, public, tmp_path / "backups")
    scratch = "nexus_auditrestore_" + uuid.uuid4().hex[:10]  # generated here, never user input
    with connect(pg.user, pg.password, "postgres") as admin:
        admin.autocommit = True
        admin.execute(f'CREATE DATABASE "{scratch}"')  # nosemgrep  (identifier generated above)
    try:
        pg.restore(crypto.decrypt(backup.read_bytes(), private, "restore-test"), scratch)
        restored = check(anchors, trusted, cid, dbname=scratch, keys=keys)
        assert restored.findings == [] and restored.exit_code == verifier.EXIT_OK
        assert status(restored, cid).last_anchored_seq == 3

        insider_rewrite(keys, cid, scratch)  # control: the same check on the restored copy does catch a rewrite
        assert [f.code for f in check(anchors, trusted, cid, dbname=scratch).findings] == ["ANCHOR_HASH_MISMATCH"]
    finally:
        with connect(pg.user, pg.password, "postgres") as admin:
            admin.autocommit = True
            admin.execute(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)')  # nosemgrep
