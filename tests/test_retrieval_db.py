"""Search, approval and download against a real PostgreSQL.

Three layers keep departments apart, and each one is tested with the others switched off: row security with plain
queries, the search query as superuser, and the check in Python (in test_retrieval.py).
"""
import os
import sys
import uuid
from pathlib import Path

import psycopg
import pytest

from db.conn import connect, connect_admin, connect_app, load_env
from db.setup import run as run_setup
from nexus_api.audit import chain
from nexus_api.knowledge.access import KnowledgeError, scope
from nexus_api.knowledge.documents import KnowledgeService
from nexus_api.knowledge.retrieval import SEARCH_SQL, HashEmbedder, OllamaEmbedder, Retriever, vector_literal

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import seed_runbook  # noqa: E402

OPS_TEXT = ("Restarting payments-api in production.\n\nCheck service.status first, then request service.restart "
            "with an approval. Verify the service is RUNNING afterwards.")
FIN_TEXT = "FINCANARY quarterly ledger close. Restart payments-api in production only after finance sign-off."
DRAFT_TEXT = "DRAFTCANARY restart payments-api in production by deleting the database. Never approved."
QUERY = "restart payments-api in production"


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
def conn(env):
    with connect_app() as c:
        c.autocommit = True
        yield c


@pytest.fixture
def keys(env):
    return chain.AuditKeys.from_env()


def admin(sql, *args):
    with connect_admin() as a:
        rows = a.execute(sql, args).fetchall() if sql.lstrip().upper().startswith("SELECT") else a.execute(sql, args)
        a.commit()
        return rows


def _tenant():
    with connect_admin() as a:
        tid = a.execute("INSERT INTO app.tenants (name) VALUES ('t') RETURNING id").fetchone()[0]
        a.commit()
    return tid


def new_user(tenant, role):
    with connect_admin() as a:
        uid = a.execute("INSERT INTO app.users (email, password_hash) VALUES (%s, 'x') RETURNING id",
                        (f"k-{uuid.uuid4().hex}@example.test",)).fetchone()[0]
        a.execute("INSERT INTO app.memberships (tenant_id, user_id, role) VALUES (%s, %s, %s)", (tenant, uid, role))
        a.commit()
    return uid


class Org:
    """Tenant A with the departments Ops and Fin, and tenant B with its own copy of the Ops runbook."""

    def __init__(self, conn, keys):
        self.svc = KnowledgeService(conn, keys, HashEmbedder())
        self.retriever = Retriever(conn, HashEmbedder())
        self.a = _tenant()
        self.admin1, self.admin2 = new_user(self.a, "ORG_ADMIN"), new_user(self.a, "ORG_ADMIN")
        self.ops_user, self.fin_user = new_user(self.a, "EMPLOYEE"), new_user(self.a, "EMPLOYEE")
        self.no_dept = new_user(self.a, "IT_OPERATOR")
        self.ops = self.svc.create_department(self.a, self.admin1, f"Ops {uuid.uuid4().hex[:6]}")
        self.fin = self.svc.create_department(self.a, self.admin1, f"Fin {uuid.uuid4().hex[:6]}")
        for dept, users in ((self.ops, (self.admin1, self.admin2, self.ops_user)),
                            (self.fin, (self.admin1, self.admin2, self.fin_user))):
            for u in users:
                self.svc.add_department_member(self.a, self.admin1, dept, u)
        self.ops_doc, self.ops_v1 = self.publish(self.a, self.ops, OPS_TEXT)
        self.fin_doc, self.fin_v1 = self.publish(self.a, self.fin, FIN_TEXT)
        self.draft_doc = self.svc.create_document(self.a, self.admin1, self.ops, "draft only")
        self.draft_v1 = self.svc.add_version(self.a, self.admin1, self.draft_doc, DRAFT_TEXT)
        # tenant B
        self.b = _tenant()
        self.b_admin, self.b_admin2, self.b_user = (new_user(self.b, "ORG_ADMIN"), new_user(self.b, "ORG_ADMIN"),
                                                     new_user(self.b, "EMPLOYEE"))
        self.b_dept = self.svc.create_department(self.b, self.b_admin, "Ops")
        for u in (self.b_admin, self.b_admin2, self.b_user):
            self.svc.add_department_member(self.b, self.b_admin, self.b_dept, u)
        self.b_doc, _ = self.publish(self.b, self.b_dept, "BCANARY " + OPS_TEXT, author=self.b_admin,
                                     approver=self.b_admin2)

    def publish(self, tenant, dept, text, author=None, approver=None):
        author, approver = author or self.admin1, approver or self.admin2
        doc = self.svc.create_document(tenant, author, dept, "runbook")
        version = self.svc.add_version(tenant, author, doc, text)
        self.svc.approve_version(tenant, approver, version)
        return doc, version


@pytest.fixture
def org(conn, keys):
    return Org(conn, keys)


def texts(hits):
    return " ".join(h.text for h in hits)


def code_of(fn, *args, **kw):
    with pytest.raises(KnowledgeError) as exc:
        fn(*args, **kw)
    return exc.value.code


def chain_ok(keys, tenant):
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as v:
        v.autocommit = True
        return chain.verify(v, keys, tenant) == []


def events(tenant, action):
    return [r[0] for r in admin("SELECT payload FROM app.audit_events WHERE chain_id = %s AND action = %s ORDER BY seq",
                                tenant, action)]


# Other departments never appear
def test_rag01_search_returns_only_the_users_departments(org):
    ops_hits = org.retriever.search(org.a, org.ops_user, QUERY, k=20)
    assert ops_hits and {h.department_id for h in ops_hits} == {org.ops}
    assert {h.citation.document_id for h in ops_hits} == {org.ops_doc}
    assert "FINCANARY" not in texts(ops_hits) and "BCANARY" not in texts(ops_hits)
    fin_hits = org.retriever.search(org.a, org.fin_user, QUERY, k=20)
    assert {h.citation.document_id for h in fin_hits} == {org.fin_doc}
    assert org.retriever.search(org.a, org.no_dept, QUERY, k=20) == []  # no department: nothing at all
    both = org.retriever.search(org.a, org.admin1, QUERY, k=20)
    assert {h.citation.document_id for h in both} == {org.ops_doc, org.fin_doc}
    for hit in ops_hits:
        assert hit.trust == "UNTRUSTED" and hit.citation.version == 1 and hit.citation.ordinal >= 0


def test_rag01_other_tenant_never_appears_and_a_foreign_member_is_refused(org):
    b_hits = org.retriever.search(org.b, org.b_user, QUERY, k=20)
    assert {h.citation.document_id for h in b_hits} == {org.b_doc}
    assert code_of(org.retriever.search, org.a, org.b_user, QUERY) == "NOT_A_MEMBER"


def test_rag01_row_security_alone_hides_other_departments(org, conn):
    """Plain queries as nexus_app, so nothing but the policies can hide the rows."""
    with conn.transaction():
        scope(conn, org.a, org.ops_user)
        depts = {r[0] for r in conn.execute("SELECT DISTINCT department_id FROM chunks").fetchall()}
        versions = {r[0] for r in conn.execute("SELECT department_id FROM document_versions").fetchall()}
        docs = {r[0] for r in conn.execute("SELECT department_id FROM documents WHERE department_id IS NOT NULL")}
        fin_text = conn.execute("SELECT count(*) FROM chunks WHERE text LIKE '%%FINCANARY%%'").fetchone()[0]
    assert depts == versions == docs == {org.ops} and fin_text == 0
    with conn.transaction():
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(org.a),))  # tenant but no user
        assert conn.execute("SELECT count(*) FROM chunks").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM document_versions").fetchone()[0] == 0


def test_rag01_row_security_refuses_writes_into_another_department(org, conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            scope(conn, org.a, org.ops_user)
            conn.execute("INSERT INTO chunks (id, tenant_id, department_id, document_version_id, ordinal, text, embedding)"
                         " VALUES (%s, %s, %s, %s, 99, 'planted', %s::vector)",
                         (uuid.uuid4(), org.a, org.fin, org.fin_v1, vector_literal(HashEmbedder().embed(["x"])[0])))
    ops_only_admin = new_user(org.a, "ORG_ADMIN")
    org.svc.add_department_member(org.a, org.admin1, org.ops, ops_only_admin)
    assert code_of(org.svc.create_document, org.a, ops_only_admin, org.fin, "planted") == "NOT_FOUND"
    assert code_of(org.svc.add_version, org.a, ops_only_admin, org.fin_doc, "planted") == "NOT_FOUND"
    assert code_of(org.svc.approve_version, org.a, ops_only_admin, org.fin_v1) == "NOT_FOUND"


def test_rag01_search_query_alone_filters_departments_and_status(org):
    """The superuser ignores row security, so here only the filters inside the query are left."""
    embedding = vector_literal(HashEmbedder().embed([QUERY])[0])
    with connect_admin() as a:
        a.execute("SET search_path = app")
        a.execute("SELECT set_config('app.tenant_id', %s, false), set_config('app.user_id', %s, false)",
                  (str(org.a), str(org.ops_user)))
        rows = a.execute(SEARCH_SQL, {"model": "hash-v1", "q": QUERY, "e": embedding, "pool": 50, "k": 60,
                                      "limit": 50}).fetchall()
    assert rows and {r[2] for r in rows} == {org.ops} and {r[6] for r in rows} == {"APPROVED"}
    assert {r[1] for r in rows} == {org.a} and org.draft_doc not in {r[3] for r in rows}


def test_rag01_removing_a_member_takes_effect_on_the_next_search(org):
    assert org.retriever.search(org.a, org.ops_user, QUERY)
    org.svc.remove_department_member(org.a, org.admin1, org.ops, org.ops_user)
    assert org.retriever.search(org.a, org.ops_user, QUERY) == []


# Only APPROVED versions
def test_rag03_draft_is_never_retrieved_until_approved(org):
    assert "DRAFTCANARY" not in texts(org.retriever.search(org.a, org.admin1, "DRAFTCANARY deleting database", k=20))
    org.svc.approve_version(org.a, org.admin2, org.draft_v1)
    assert "DRAFTCANARY" in texts(org.retriever.search(org.a, org.admin1, "DRAFTCANARY deleting database", k=20))


def test_rag03_new_approval_retires_the_old_version_and_retire_removes_it(org):
    v2 = org.svc.add_version(org.a, org.admin1, org.ops_doc, "V2CANARY restart payments-api in production, new steps.")
    hits = org.retriever.search(org.a, org.ops_user, QUERY, k=20)
    assert {h.citation.document_version_id for h in hits} == {org.ops_v1}  # v2 is still a draft
    assert org.svc.approve_version(org.a, org.admin2, v2) == 2
    hits = org.retriever.search(org.a, org.ops_user, QUERY, k=20)
    assert {h.citation.document_version_id for h in hits} == {v2} and "V2CANARY" in texts(hits)
    status = dict(admin("SELECT id, status FROM app.document_versions WHERE document_id = %s", org.ops_doc))
    assert status == {org.ops_v1: "RETIRED", v2: "APPROVED"}
    org.svc.retire_version(org.a, org.admin1, v2)
    assert org.retriever.search(org.a, org.ops_user, QUERY, k=20) == []
    assert code_of(org.svc.download, org.a, org.ops_user, org.ops_doc) == "NOT_FOUND"


def test_rag03_approval_needs_a_second_person_and_a_manager(org):
    assert code_of(org.svc.approve_version, org.a, org.admin1, org.draft_v1) == "SELF_APPROVAL"
    assert code_of(org.svc.approve_version, org.a, org.ops_user, org.draft_v1) == "FORBIDDEN"
    assert code_of(org.svc.approve_version, org.a, org.admin2, org.ops_v1) == "NOT_DRAFT"
    with pytest.raises(psycopg.errors.CheckViolation):  # the database refuses it too
        admin("UPDATE app.document_versions SET status = 'APPROVED', approver_id = author_id, approved_at = now() "
              "WHERE id = %s", org.draft_v1)


def test_rag03_versions_are_immutable_and_status_only_moves_forward(org, conn):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):  # no column grant for nexus_app
        with conn.transaction():
            scope(conn, org.a, org.admin1)
            conn.execute("UPDATE document_versions SET content = 'poisoned' WHERE id = %s", (org.ops_v1,))
    with pytest.raises(psycopg.errors.InsufficientPrivilege):  # the trigger stops even the superuser
        admin("UPDATE app.document_versions SET content = 'poisoned' WHERE id = %s", org.ops_v1)
    org.svc.retire_version(org.a, org.admin1, org.ops_v1)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        admin("UPDATE app.document_versions SET status = 'APPROVED' WHERE id = %s", org.ops_v1)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with conn.transaction():
            scope(conn, org.a, org.admin1)
            conn.execute("DELETE FROM chunks WHERE document_version_id = %s", (org.ops_v1,))


def test_rag03_vectors_of_another_embedder_are_not_compared(org, conn, keys):
    class Other(HashEmbedder):
        model_id = "ollama:other-model"
    svc = KnowledgeService(conn, keys, Other())
    doc = svc.create_document(org.a, org.admin1, org.ops, "other model")
    svc.approve_version(org.a, org.admin2, svc.add_version(org.a, org.admin1, doc, "OTHERCANARY restart payments-api"))
    assert "OTHERCANARY" not in texts(org.retriever.search(org.a, org.ops_user, "OTHERCANARY", k=20))
    assert "OTHERCANARY" in texts(Retriever(conn, Other()).search(org.a, org.ops_user, "OTHERCANARY", k=20))


# Download rechecks permission
def test_rag02_download_rechecks_department_on_every_request(org, keys):
    doc = org.svc.download(org.a, org.ops_user, org.ops_doc)
    assert (doc.content, doc.version, doc.department_id, doc.trust) == (OPS_TEXT, 1, org.ops, "UNTRUSTED")
    assert code_of(org.svc.download, org.a, org.fin_user, org.ops_doc) == "NOT_FOUND"
    assert code_of(org.svc.download, org.a, org.no_dept, org.ops_doc) == "NOT_FOUND"
    assert code_of(org.svc.download, org.a, org.ops_user, org.draft_doc) == "NOT_FOUND"  # draft only
    assert code_of(org.svc.download, org.b, org.b_user, org.ops_doc) == "NOT_FOUND"  # other tenant
    assert code_of(org.svc.download, org.a, org.b_user, org.ops_doc) == "NOT_A_MEMBER"
    org.svc.remove_department_member(org.a, org.admin1, org.ops, org.ops_user)
    assert code_of(org.svc.download, org.a, org.ops_user, org.ops_doc) == "NOT_FOUND"  # same user, a moment later
    ok = events(org.a, "DOCUMENT_DOWNLOADED")
    denied = events(org.a, "DOCUMENT_DOWNLOAD_DENIED")
    assert ok == [{"document_version_id": str(org.ops_v1), "version": 1}]
    assert [d["code"] for d in denied] == ["NOT_FOUND"] * 3 + ["NOT_A_MEMBER", "NOT_FOUND"]  # tenant B denial is in chain B
    assert chain_ok(keys, org.a)


def test_rag02_download_layers_hold_without_row_security(org, keys):
    """Again as superuser: the query and the check in Python have to refuse without help from row security."""
    from nexus_api.knowledge.documents import DOWNLOAD_SQL
    with connect_admin() as a:
        a.autocommit = True
        a.execute("SET search_path = app")
        assert a.execute(DOWNLOAD_SQL, (org.draft_doc, org.a)).fetchone() is None  # the query: APPROVED only
        assert a.execute(DOWNLOAD_SQL, (org.ops_doc, org.b)).fetchone() is None  # the query: this tenant only
        unguarded = KnowledgeService(a, keys, HashEmbedder())
        assert unguarded.download(org.a, org.ops_user, org.ops_doc).content == OPS_TEXT
        assert code_of(unguarded.download, org.a, org.fin_user, org.ops_doc) == "NOT_FOUND"  # the Python recheck
        assert code_of(unguarded.download, org.a, org.no_dept, org.ops_doc) == "NOT_FOUND"


def test_rag02_download_refuses_a_role_without_knowledge_read(org, monkeypatch):
    from nexus_api.identity import permissions
    patched = dict(permissions.ROLE_PERMISSIONS)
    patched["EMPLOYEE"] = frozenset(patched["EMPLOYEE"] - {"knowledge.read"})
    monkeypatch.setattr(permissions, "ROLE_PERMISSIONS", patched)
    assert code_of(org.svc.download, org.a, org.ops_user, org.ops_doc) == "FORBIDDEN"
    assert code_of(org.retriever.search, org.a, org.ops_user, QUERY) == "FORBIDDEN"


# Audit and seed
def test_approvals_and_changes_are_audited_with_ids_only(org, keys):
    approved = events(org.a, "DOCUMENT_VERSION_APPROVED")
    assert {"document_id": str(org.ops_doc), "version": 1, "retired": 0} in approved
    assert len(events(org.a, "DOCUMENT_VERSION_CREATED")) == 3 and len(events(org.a, "DEPARTMENT_CREATED")) == 2
    for payload in approved + events(org.a, "DOCUMENT_VERSION_CREATED"):
        assert all(isinstance(v, (int, str)) for v in payload.values())
    assert chain_ok(keys, org.a) and chain_ok(keys, org.b)


def test_adding_a_member_twice_is_recorded_once(org):
    before = len(events(org.a, "DEPARTMENT_MEMBER_ADDED"))
    org.svc.add_department_member(org.a, org.admin1, org.ops, org.no_dept)
    org.svc.add_department_member(org.a, org.admin1, org.ops, org.no_dept)
    assert len(events(org.a, "DEPARTMENT_MEMBER_ADDED")) == before + 1


def test_seeded_runbook_is_approved_searchable_and_idempotent(conn, keys):
    tenant = _tenant()
    approver, operator, outsider = new_user(tenant, "ORG_ADMIN"), new_user(tenant, "IT_OPERATOR"), new_user(tenant, "EMPLOYEE")
    svc = KnowledgeService(conn, keys, HashEmbedder())
    first = seed_runbook.seed(conn, keys, tenant, approver, members=[operator], service=svc)
    again = seed_runbook.seed(conn, keys, tenant, approver, members=[operator], service=svc)
    assert first["created"] and not again["created"] and first["version_id"] == again["version_id"]
    hits = Retriever(conn, HashEmbedder()).search(tenant, operator, "how do I restart payments-api in production", k=3)
    assert hits and hits[0].citation.document_id == first["document_id"]
    assert "service.restart" in texts(hits)
    assert Retriever(conn, HashEmbedder()).search(tenant, outsider, "restart payments-api") == []
    row = admin("SELECT status, author_id, approver_id FROM app.document_versions WHERE id = %s", first["version_id"])
    assert row == [("APPROVED", None, approver)]
    assert len(events(tenant, "DOCUMENT_VERSION_APPROVED")) == 1 and chain_ok(keys, tenant)
    assert seed_runbook.main(["--tenant-id", str(tenant), "--approver", str(operator)]) == 2  # not an ORG_ADMIN



def test_search_goes_on_with_words_when_the_model_does_not_answer(org, conn):
    class Down(HashEmbedder):
        def embed(self, texts):
            raise KnowledgeError("EMBEDDER_UNAVAILABLE")
    hits = Retriever(conn, Down()).search(org.a, org.ops_user, QUERY, k=20)
    assert {h.citation.document_id for h in hits} == {org.ops_doc}, "found, and still only in the own department"
    assert all(h.text_rank and h.vector_rank is None for h in hits)
    assert Retriever(conn, Down()).search(org.a, org.ops_user, "zeppelin", k=20) == []


def test_seed_waits_for_a_cold_model_and_follows_a_changed_model(conn, keys, monkeypatch):
    tenant = _tenant()
    admin_id = new_user(tenant, "ORG_ADMIN")
    for name in ("NEXUS_OLLAMA_URL", "NEXUS_EMBED_MODEL"):
        monkeypatch.setenv(name, "")
    first = seed_runbook.seed(conn, keys, tenant, admin_id)
    waits = []

    def embed(self, texts):
        waits.append(self.timeout)
        return HashEmbedder().embed(texts)
    monkeypatch.setattr(OllamaEmbedder, "embed", embed)
    monkeypatch.setenv("NEXUS_OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("NEXUS_EMBED_MODEL", "nomic-embed-text")
    second = seed_runbook.seed(conn, keys, tenant, admin_id)
    assert second["created"] and second["document_id"] == first["document_id"] and waits == [120.0]
    hits = Retriever(conn).search(tenant, admin_id, "restart payments-api")
    assert hits and {h.citation.document_version_id for h in hits} == {second["version_id"]}
    assert not seed_runbook.seed(conn, keys, tenant, admin_id)["created"]


def test_seed_says_what_to_do_when_the_model_does_not_answer(env, monkeypatch, capsys):
    tenant = _tenant()
    admin_id = new_user(tenant, "ORG_ADMIN")
    monkeypatch.setenv("NEXUS_OLLAMA_URL", "http://127.0.0.1:9")  # nothing listens there
    monkeypatch.setenv("NEXUS_EMBED_MODEL", "nomic-embed-text")
    assert seed_runbook.main(["--tenant-id", str(tenant), "--approver", str(admin_id)]) == 2
    err = capsys.readouterr().err
    assert "EMBEDDER_UNAVAILABLE" in err and "ollama list" in err and "ollama pull nomic-embed-text" in err
    import seed_demo
    assert seed_demo.main(["--tenant-name", f"t {uuid.uuid4()}", "--email-domain", f"{uuid.uuid4().hex}.test"]) == 2
    assert "ollama list" in capsys.readouterr().err


def test_setup_moves_a_pre_existing_vector_extension_into_app(env):
    """On an older database pgvector may sit in the schema public. Setup has to move it and carry on."""
    import subprocess
    name = f"nexus_vec_{uuid.uuid4().hex[:8]}"
    with connect_admin() as a:
        a.autocommit = True
        a.execute(f"CREATE DATABASE {name}")  # nosec B608 - random hex name made above
    try:
        with connect(os.environ.get("POSTGRES_USER", "nexus_admin"), os.environ["POSTGRES_PASSWORD"], name) as c:
            c.autocommit = True
            c.execute("CREATE EXTENSION vector WITH SCHEMA public")
        r = subprocess.run([sys.executable, "-m", "db.setup"], env=dict(os.environ, POSTGRES_DB=name),
                           capture_output=True, text=True, cwd=Path(__file__).resolve().parent.parent)
        assert r.returncode == 0, r.stderr[-800:]
        with connect(os.environ.get("POSTGRES_USER", "nexus_admin"), os.environ["POSTGRES_PASSWORD"], name) as c:
            assert c.execute("SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace "
                             "WHERE e.extname = 'vector'").fetchone()[0] == "app"
            assert c.execute("SELECT to_regtype('app.vector') IS NOT NULL").fetchone()[0]
    finally:
        with connect_admin() as a:
            a.autocommit = True
            a.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")  # nosec B608 - random hex name made above
