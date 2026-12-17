"""Password storage and the login check, and who may read the user tables in the database.

Without a database these tests are skipped, unless REQUIRE_DB=1 is set.
"""
import os
import uuid

import pytest
from argon2 import PasswordHasher

from db.conn import connect, connect_admin, load_env
from db.setup import run as run_setup
from nexus_api.identity import passwords, service
from nexus_api.identity.service import FAILED, IdentityError, IdentityService

PASSWORD = "correct horse battery staple"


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
def ids(env):
    return IdentityService()


def new_email():
    return f"user-{uuid.uuid4().hex[:10]}@example.test"


def test_password_is_stored_as_argon2id_never_plaintext(ids):
    email = new_email()
    ids.create_user(email, PASSWORD)
    with connect_admin() as admin:
        stored = admin.execute("SELECT password_hash FROM app.users WHERE email = %s", (email,)).fetchone()[0]
        everything = admin.execute("SELECT row_to_json(u)::text FROM app.users u WHERE email = %s", (email,)).fetchone()[0]
    assert stored.startswith("$argon2id$") and PASSWORD not in everything


def test_login_success_returns_user_and_memberships(ids):
    email, tenant = new_email(), ids.create_tenant("Acme")
    user = ids.create_user(email, PASSWORD)
    ids.add_member(tenant, user, "ORG_ADMIN")
    res = ids.authenticate("  " + email.upper() + " ", PASSWORD)  # email is trimmed and case-insensitive
    assert res.ok and res.user_id == user and res.memberships == ((tenant, "ORG_ADMIN"),)


def test_auth02_unknown_email_and_wrong_password_look_identical(ids, monkeypatch):
    """Counts hash checks instead of measuring time, because a timing test fails at random on a busy computer."""
    email = new_email()
    ids.create_user(email, PASSWORD)
    calls = []
    real = passwords.verify_password
    monkeypatch.setattr(passwords, "verify_password", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    wrong = ids.authenticate(email, "not the password at all")
    n_wrong = len(calls)
    unknown = ids.authenticate(new_email(), "not the password at all")
    malformed = ids.authenticate("not-an-email", "x")
    assert wrong == unknown == malformed == FAILED
    assert len(calls) == n_wrong * 3, "an unknown or malformed email must cost the same hashing work as a wrong password"


def test_disabled_user_cannot_log_in_and_looks_the_same(ids):
    email = new_email()
    user = ids.create_user(email, PASSWORD)
    assert ids.authenticate(email, PASSWORD).ok
    ids.disable_user(user)
    assert ids.authenticate(email, PASSWORD) == FAILED


def test_policy_and_duplicate_email(ids):
    with pytest.raises(passwords.WeakPassword, match="PASSWORD_TOO_SHORT"):
        ids.create_user(new_email(), "short")
    with pytest.raises(passwords.WeakPassword, match="PASSWORD_TOO_LONG"):
        ids.create_user(new_email(), "x" * 500)
    with pytest.raises(IdentityError, match="EMAIL_INVALID"):
        ids.create_user("nope", PASSWORD)
    email = new_email()
    ids.create_user(email, PASSWORD)
    with pytest.raises(IdentityError, match="EMAIL_TAKEN"):
        ids.create_user(email.upper(), PASSWORD)
    assert ids.authenticate(email, "x" * 500) == FAILED


def test_old_hash_is_upgraded_at_login(ids):
    email = new_email()
    user = ids.create_user(email, PASSWORD)
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(PASSWORD)
    with connect_admin() as admin:
        admin.execute("UPDATE app.users SET password_hash = %s WHERE id = %s", (weak, user))
    assert ids.authenticate(email, PASSWORD).ok
    with connect_admin() as admin:
        now = admin.execute("SELECT password_hash FROM app.users WHERE id = %s", (user,)).fetchone()[0]
    assert now != weak and not passwords.needs_rehash(now)


def test_runtime_roles_cannot_read_users_at_all(env):
    load_env()
    for user, pw in (("nexus_app", os.environ["NEXUS_APP_PASSWORD"]), ("nexus_checkpoint", os.environ["NEXUS_CHECKPOINT_PASSWORD"]),
                     ("nexus_job_claim", os.environ["NEXUS_JOB_CLAIM_PASSWORD"])):
        with connect(user, pw) as c:
            c.autocommit = True
            with pytest.raises(Exception, match="permission denied"):
                c.execute("SELECT password_hash FROM app.users")


def test_identity_role_cannot_touch_tenant_data_or_checkpoints(env):
    load_env()
    with connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"]) as c:
        c.autocommit = True
        for stmt in ("SELECT * FROM app.documents", "SELECT * FROM app.jobs", "SELECT * FROM checkpoints.checkpoints"):
            with pytest.raises(Exception, match="permission denied"):
                c.execute(stmt)


def test_memberships_are_tenant_isolated_and_read_only_for_the_app_role(ids):
    t1, t2 = ids.create_tenant("One"), ids.create_tenant("Two")
    u1, u2 = ids.create_user(new_email(), PASSWORD), ids.create_user(new_email(), PASSWORD)
    ids.add_member(t1, u1, "EMPLOYEE")
    ids.add_member(t2, u2, "MANAGER")
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
        c.autocommit = True
        assert c.execute("SELECT count(*) FROM memberships").fetchone()[0] == 0, "no tenant context must see nothing"
        with c.transaction():
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(t1),))
            assert c.execute("SELECT user_id FROM memberships").fetchall() == [(u1,)]
            assert c.execute("SELECT id FROM tenants").fetchall() == [(t1,)]
        for stmt in ("UPDATE memberships SET role = 'ORG_ADMIN'", "INSERT INTO memberships (tenant_id, user_id, role) VALUES (gen_random_uuid(), gen_random_uuid(), 'ORG_ADMIN')", "DELETE FROM memberships"):
            with pytest.raises(Exception, match="permission denied"):
                c.execute(stmt)


def test_unknown_role_is_rejected(ids):
    with pytest.raises(IdentityError, match="ROLE_INVALID"):
        ids.add_member(ids.create_tenant("X"), ids.create_user(new_email(), PASSWORD), "SUPERUSER")
