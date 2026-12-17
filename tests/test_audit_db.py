"""Every way we could think of to change the audit record in the database, and the check that must notice it.

Needs a real PostgreSQL. Without one these tests are skipped, unless REQUIRE_DB=1 as in CI.
Each test damages a chain of its own and deletes it afterwards, so the rest of the record stays intact.
"""
import base64
import os
import secrets
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from fake_alert_servers import FakeGitHub
from nexus_api.audit import chain
from nexus_api.audit.monitor import verify_and_alert
from nexus_api.identity.mfa import MfaService, totp
from ops.alerts import AlertChannel, AlertDeliveryError

ROOT = Path(__file__).resolve().parent.parent
COLUMNS = ("occurred_at", "actor_id", "action", "target_type", "target_id", "correlation_id", "payload",
           "payload_sha256", "prev_hash", "event_hash", "prev_mac", "mac", "key_id")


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


def auth_conn():
    c = connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"])
    c.autocommit = True
    return c


def purge(chain_id):
    with connect_admin() as a:
        a.execute("SET session_replication_role = replica")  # switches the insert-only trigger off, superuser only
        a.execute("DELETE FROM app.audit_events WHERE chain_id = %s", (chain_id,))
        a.execute("DELETE FROM app.audit_chain_heads WHERE chain_id = %s", (chain_id,))


def tamper(sql, *args):
    with connect_admin() as a:
        a.execute("SET session_replication_role = replica")
        a.execute(sql, args)


@pytest.fixture
def cid(env):
    chain_id = uuid.uuid4()
    yield chain_id
    purge(chain_id)


def write(keys, chain_id, n=5, **kw):
    with auth_conn() as c:
        for i in range(n):
            with c.transaction():
                chain.append(c, keys, chain_id, "TEST_EVENT", actor_id=uuid.uuid4(), target_type="user",
                             target_id=uuid.uuid4(), correlation_id=uuid.uuid4(), payload={"n": i, "code": "OK"}, **kw)


def problems(keys, chain_id):
    with auth_conn() as c:
        return [(p.seq, p.code) for p in chain.verify(c, keys, chain_id)]


def test_aud01_untouched_chain_verifies_also_as_the_verifier_role(keys, cid):
    write(keys, cid)
    assert problems(keys, cid) == []
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as v:
        v.autocommit = True
        assert chain.verify(v, keys, cid) == []
        with pytest.raises(Exception, match="permission denied"):
            v.execute("INSERT INTO app.audit_chain_heads (chain_id) VALUES (%s)", (uuid.uuid4(),))


def test_aud01_events_written_during_the_check_are_no_false_alarm(keys, cid):
    write(keys, cid, 3)

    class BusySystem:
        """Somebody writes one more event after every query of the check."""

        def __init__(self, conn):
            self.conn = conn

        def execute(self, *args):
            done = self.conn.execute(*args)
            write(keys, cid, 1)
            return done

    with auth_conn() as c:
        assert chain.verify(BusySystem(c), keys, cid) == []


def test_aud03_events_without_a_head_are_detected(keys, cid):
    write(keys, cid, 2)
    tamper("DELETE FROM app.audit_chain_heads WHERE chain_id = %s", cid)
    assert problems(keys, cid) == [(2, "HEAD_MISMATCH")]


def test_aud02_editing_any_field_of_any_event_is_detected(keys, cid):
    write(keys, cid, 3)
    for seq in (1, 2, 3):
        for column in COLUMNS:
            with connect_admin() as a:
                original = a.execute(f"SELECT {column} FROM app.audit_events WHERE chain_id = %s AND seq = %s",  # nosec B608
                                     (cid, seq)).fetchone()[0]
            new = {"occurred_at": "occurred_at + interval '1 second'", "payload": "payload || '{\"n\": 99}'::jsonb",
                   "action": "'TEST_EDITED'", "target_type": "'session'", "key_id": "'k9'"}.get(
                column, "gen_random_uuid()" if column.endswith("_id") else "repeat('a', 64)")
            tamper(f"UPDATE app.audit_events SET {column} = {new} WHERE chain_id = %s AND seq = %s", cid, seq)  # nosec B608
            found = problems(keys, cid)
            tamper(f"UPDATE app.audit_events SET {column} = %s WHERE chain_id = %s AND seq = %s",  # nosec B608
                   original if column != "payload" else __import__("json").dumps(original), cid, seq)
            assert found, (seq, column)
    assert problems(keys, cid) == [], "restored exactly"


def test_aud02_recomputing_the_public_hash_chain_without_the_key_is_still_caught(keys, cid):
    write(keys, cid, 3)
    attacker = chain.AuditKeys("k1", {"k1": secrets.token_bytes(32)})  # has the database but not our key
    with connect_admin() as a:
        rows = a.execute("SELECT seq, occurred_at, actor_id, target_type, target_id, correlation_id, payload_sha256 "
                         "FROM app.audit_events WHERE chain_id = %s ORDER BY seq", (cid,)).fetchall()
    prev_hash = prev_mac = chain.GENESIS
    for seq, at, actor, ttype, tid, corr, psha in rows:
        fields = chain.event_fields(cid, seq, at, actor, "FORGED_EVENT", ttype, tid, corr, psha, "k1")
        h, m = chain.link_hash(fields, prev_hash), chain.link_mac(attacker.current, fields, prev_mac)
        tamper("UPDATE app.audit_events SET action = 'FORGED_EVENT', prev_hash = %s, event_hash = %s, prev_mac = %s, mac = %s "
               "WHERE chain_id = %s AND seq = %s", prev_hash, h, prev_mac, m, cid, seq)
        prev_hash, prev_mac = h, m
    tamper("UPDATE app.audit_chain_heads SET last_hash = %s, last_mac = %s WHERE chain_id = %s", prev_hash, prev_mac, cid)
    assert {code for _, code in problems(keys, cid)} == {"MAC_MISMATCH"}


def test_aud03_deleting_an_event_or_leaving_a_gap_is_detected(keys, cid):
    write(keys, cid, 5)
    tamper("DELETE FROM app.audit_events WHERE chain_id = %s AND seq = 3", cid)
    assert (3, "SEQ_GAP") in problems(keys, cid) or (4, "SEQ_GAP") in problems(keys, cid)


def test_aud03_cutting_off_the_tail_is_detected_by_the_head(keys, cid):
    write(keys, cid, 5)
    tamper("DELETE FROM app.audit_events WHERE chain_id = %s AND seq >= 4", cid)
    assert ("HEAD_MISMATCH" in {code for _, code in problems(keys, cid)})


def test_aud03_deleting_the_whole_chain_but_not_the_head_is_detected(keys, cid):
    write(keys, cid, 2)
    tamper("DELETE FROM app.audit_events WHERE chain_id = %s", cid)
    assert problems(keys, cid) == [(0, "HEAD_MISMATCH")]


def test_aud04_reordering_events_is_detected(keys, cid):
    write(keys, cid, 4)
    tamper("UPDATE app.audit_events SET seq = seq + 1000 WHERE chain_id = %s AND seq IN (2, 3)", cid)
    tamper("UPDATE app.audit_events SET seq = CASE seq WHEN 1002 THEN 3 ELSE 2 END WHERE chain_id = %s AND seq > 1000", cid)
    found = {code for _, code in problems(keys, cid)}
    assert found & {"LINK_BROKEN", "HASH_MISMATCH", "MAC_MISMATCH"}


def test_aud05_runtime_roles_cannot_update_delete_or_truncate(keys, cid):
    write(keys, cid, 1)
    for user, pw in (("nexus_app", "NEXUS_APP_PASSWORD"), ("nexus_auth", "NEXUS_AUTH_PASSWORD"),
                     ("nexus_audit_verify", "NEXUS_AUDIT_VERIFY_PASSWORD"),
                     ("nexus_checkpoint", "NEXUS_CHECKPOINT_PASSWORD"), ("nexus_job_claim", "NEXUS_JOB_CLAIM_PASSWORD")):
        with connect(user, os.environ[pw]) as c:
            c.autocommit = True
            c.execute("SELECT set_config('app.tenant_id', %s, false)", (str(cid),))
            for stmt in ("UPDATE app.audit_events SET action = 'X_X' WHERE chain_id = %s",
                         "DELETE FROM app.audit_events WHERE chain_id = %s", "TRUNCATE app.audit_events"):
                with pytest.raises(Exception, match="permission denied"):
                    c.execute(stmt, (cid,) if "%s" in stmt else None)
    with connect_admin() as a:  # the trigger stops even the superuser
        a.autocommit = True
        for stmt in ("UPDATE app.audit_events SET action = 'X_X' WHERE chain_id = %s",
                     "DELETE FROM app.audit_events WHERE chain_id = %s"):
            with pytest.raises(Exception, match="insert-only"):
                a.execute(stmt, (cid,))
        with pytest.raises(Exception, match="insert-only"):
            a.execute("TRUNCATE app.audit_events")
    assert problems(keys, cid) == []


def test_runtime_role_sees_only_its_own_tenant_chain(keys, cid):
    other = uuid.uuid4()
    write(keys, cid, 2)
    write(keys, other, 2)
    try:
        with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
            c.autocommit = True
            with c.transaction():
                c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(cid),))
                seen = {r[0] for r in c.execute("SELECT DISTINCT chain_id FROM app.audit_events")}
                chain.append(c, keys, cid, "APP_EVENT")  # its own chain works
                with pytest.raises(Exception):
                    with c.transaction():
                        chain.append(c, keys, other, "APP_EVENT")  # another company's does not
            assert seen == {cid}
        assert problems(keys, cid) == [] and problems(keys, other) == []
    finally:
        purge(other)


def test_aud06_concurrent_appends_are_unique_gap_free_and_unforked(keys, cid):
    errors = []

    def worker():
        try:
            write(keys, cid, 10)
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    with connect_admin() as a:
        seqs = [r[0] for r in a.execute("SELECT seq FROM app.audit_events WHERE chain_id = %s ORDER BY seq", (cid,))]
    assert seqs == list(range(1, 81))
    assert problems(keys, cid) == []


def test_append_shares_the_business_transaction(keys, cid):
    with auth_conn() as c:
        with pytest.raises(RuntimeError, match="business transaction"):
            chain.append(c, keys, cid, "OUTSIDE")
        with pytest.raises(ZeroDivisionError):
            with c.transaction():
                chain.append(c, keys, cid, "ROLLED_BACK")
                1 / 0
    with connect_admin() as a:
        assert a.execute("SELECT count(*) FROM app.audit_events WHERE chain_id = %s", (cid,)).fetchone()[0] == 0


def test_key_rotation_old_events_verify_with_retired_keys(keys, cid):
    k1 = chain.AuditKeys("k1", {"k1": secrets.token_bytes(32)})
    write(k1, cid, 2)
    k2 = chain.AuditKeys("k2", {"k2": secrets.token_bytes(32), "k1": k1.keys["k1"]})
    write(k2, cid, 2)
    assert problems(k2, cid) == []
    assert {code for _, code in problems(chain.AuditKeys("k2", {"k2": k2.keys["k2"]}), cid)} == {"UNKNOWN_KEY"}


def test_aud09_verification_failure_raises_a_sev1_alert(keys, cid):
    write(keys, cid, 3)
    gh = FakeGitHub()
    try:
        channel = AlertChannel(github_repo="o/r", github_token="tok", github_api=gh.url)
        with auth_conn() as c:
            assert verify_and_alert(c, keys, channel, cid) == [] and gh.issues == []
            tamper("UPDATE app.audit_events SET payload = '{\"n\": 7}'::jsonb WHERE chain_id = %s AND seq = 2", cid)
            found = verify_and_alert(c, keys, channel, cid)
        assert found and len(gh.issues) == 1
        issue = gh.issues[0]
        assert issue["title"] == "[SEV1] Audit chain verification failed" and "sev1" in issue["labels"]
        assert f"chain={cid} seq=2 code=PAYLOAD_MISMATCH" in issue["body"] and '"n"' not in issue["body"]
        with auth_conn() as c, pytest.raises(AlertDeliveryError):
            verify_and_alert(c, keys, AlertChannel(), cid)  # nowhere to send it
    finally:
        gh.close()


def test_aud09_command_line_verifier_exits_nonzero_on_tampering(keys, cid):
    write(keys, cid, 2)
    run = lambda: subprocess.run([sys.executable, str(ROOT / "tools" / "verify_audit_chain.py")],  # noqa: E731
                                 capture_output=True, text=True, timeout=120,
                                 env={**os.environ, "NEXUS_ALERT_GITHUB_TOKEN": "", "NEXUS_ALERT_SMTP_HOST": ""})
    ok = run()
    assert ok.returncode == 0 and "intact" in ok.stdout, ok.stderr
    tamper("UPDATE app.audit_events SET action = 'EDITED_X' WHERE chain_id = %s AND seq = 1", cid)
    bad = run()
    assert bad.returncode == 3, bad.stderr  # changed, and no alert channel is set up
    assert "NOT be delivered" in bad.stderr
    assert str(cid) in bad.stderr and "HASH_MISMATCH" in bad.stderr  # the alert is lost, so say here what was found


def test_aud10_no_secrets_or_personal_data_reach_the_audit_log(env):
    svc = MfaService(mfa_key=secrets.token_bytes(32))
    email = f"canary-{uuid.uuid4().hex[:8]}@example.test"
    password = "canary-password-" + secrets.token_hex(6)
    tenant = svc.create_tenant("Canary Corp " + secrets.token_hex(4))
    uid = svc.create_user(email, password)
    svc.add_member(tenant, uid, "MANAGER")
    tok = svc.create_session(uid, tenant)
    b32, _ = svc.begin_enrollment(tok)
    tok, codes = svc.confirm_enrollment(tok, totp(base64.b32decode(b32), int(time.time()) // 30))
    reset = svc.request_reset(email)
    svc.reset_password(reset, password + "-new")
    tok2 = svc.create_session(uid, tenant)
    tok2 = svc.use_recovery_code(tok2, codes[0])
    with connect_admin() as a:
        dump = a.execute("SELECT string_agg(row_to_json(e)::text, ' ') FROM app.audit_events e").fetchone()[0]
        actions = {r[0] for r in a.execute("SELECT action FROM app.audit_events WHERE chain_id = %s OR target_id IN (%s, %s)",
                                           (tenant, uid, tenant))}
    for canary in (email, password, "Canary Corp", b32, tok, tok2, reset, *codes, *(c.replace("-", "") for c in codes)):
        assert canary not in dump, canary[:12]
    assert {"TENANT_CREATED", "USER_CREATED", "MEMBER_ADDED", "SESSION_CREATED", "MFA_ENROLLED", "PASSWORD_RESET",
            "SESSIONS_REVOKED", "RECOVERY_CODE_USED"} <= actions


def test_role_change_is_audited_with_its_business_change_and_a_refused_change_is_not(env, keys):
    svc = MfaService(mfa_key=secrets.token_bytes(32))
    tenant = svc.create_tenant("Roles")
    admin, emp = (svc.create_user(f"r-{uuid.uuid4().hex[:8]}@example.test", "correct horse battery staple") for _ in range(2))
    svc.add_member(tenant, admin, "ORG_ADMIN")
    svc.add_member(tenant, emp, "EMPLOYEE")
    tok = svc.create_session(admin, tenant)
    b32, _ = svc.begin_enrollment(tok)
    tok, _ = svc.confirm_enrollment(tok, totp(base64.b32decode(b32), int(time.time()) // 30))
    svc.reauthenticate(tok, "correct horse battery staple")
    svc.set_role(tok, emp, "MANAGER")
    with pytest.raises(Exception, match="NOT_A_MEMBER"):
        svc.set_role(tok, uuid.uuid4(), "MANAGER")
    with connect_admin() as a:
        rows = a.execute("SELECT actor_id, target_id, payload FROM app.audit_events WHERE chain_id = %s AND action = 'ROLE_CHANGED'",
                         (tenant,)).fetchall()
    assert rows == [(admin, emp, {"role": "MANAGER"})]
    assert problems(keys, tenant) == []
