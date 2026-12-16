"""Phase 3 MVP over HTTP: upload -> parse -> DRAFT version -> approval -> search (FILE-01, FILE-02, RAG-01 to 03).

Real PostgreSQL needed. Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import asyncio
import io
import uuid
import zipfile

import httpx
import pytest

from db.conn import connect_admin
from nexus_api.audit.chain import AuditKeys
from nexus_api.identity.mfa import totp
from nexus_api.knowledge.access import KnowledgeError
from nexus_api.knowledge.documents import KnowledgeService
from nexus_api.identity.sessions import digest
from nexus_api.knowledge import service as intake_service
from nexus_api.web.security import SESSION_COOKIE
from test_api_db import ORIGIN, PASSWORD, World, env, signed_in  # noqa: F401  (env is a fixture)

GOOD_TEXT = ("Restarting ledger-sync\n\nUPLOADCANARY: check service.status for ledger-sync first, then request "
             "service.restart with an approval.\n")
QUERY = "restart ledger-sync UPLOADCANARY"


def docx(document_xml: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types/>')
        z.writestr("word/document.xml", document_xml)
    return out.getvalue()


W = b'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
GOOD_DOCX = docx(b'<?xml version="1.0" encoding="UTF-8"?><w:document ' + W + b'><w:body><w:p><w:r><w:t>DOCXCANARY '
                 b'restart ledger-sync</w:t></w:r></w:p></w:body></w:document>')
XXE_DOCX = docx(b'<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
                b'<w:document ' + W + b'><w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>')


def admin_rows(sql, *args):
    with connect_admin() as a:
        return a.execute(sql, args).fetchall()


def audit(tenant, action):
    return [r[0] for r in admin_rows("SELECT payload FROM app.audit_events WHERE chain_id = %s AND action = %s "
                                     "ORDER BY seq", tenant, action)]


class Org:
    """Tenant A: department Ops (author, approver, reader) and an ORG_ADMIN outside it; tenant B with its own admin."""

    def __init__(self, w, tmp_path):
        self.w = w
        w.app.state.upload_dir = tmp_path
        self.dir = tmp_path
        self.author, self.author_id = signed_in(w, "ORG_ADMIN")
        self.approver, self.approver_id = signed_in(w, "ORG_ADMIN")
        self.reader, self.reader_id = signed_in(w, "EMPLOYEE", mfa=False)
        self.outsider, self.outsider_id = signed_in(w, "ORG_ADMIN")  # same tenant, not in the department
        other = w.svc.create_tenant("Beta")
        self.foreign, self.foreign_id = signed_in(w, "ORG_ADMIN", tenant=other)
        self.tenant, self.other = w.tenant, other
        r = self.author.send("POST", "/departments", {"name": f"Ops {uuid.uuid4().hex[:6]}"})
        assert r.status_code == 201, r.text
        self.dept = r.json()["department_id"]
        for uid in (self.author_id, self.approver_id, self.reader_id):
            r = self.author.send("POST", f"/departments/{self.dept}/members", {"user_id": str(uid)})
            assert r.status_code == 204, r.text
        r = self.author.send("POST", "/documents", {"department_id": self.dept, "title": "Ledger runbook"})
        assert r.status_code == 201, r.text
        self.doc = r.json()["document_id"]


def upload(b, doc, data: bytes, filename="runbook.md", headers=None):
    h = {"X-CSRF-Token": b.csrf, **(headers or {})}
    return b.c.post(f"/documents/{doc}/upload", params={"filename": filename}, content=data, headers=h)


def search(b, query=QUERY):
    r = b.send("POST", "/knowledge/search", {"query": query, "k": 5})
    assert r.status_code == 200, r.text
    return r.json()["results"]


@pytest.fixture
def org(env, tmp_path):
    return Org(World(), tmp_path)


def versions_of(doc):
    return admin_rows("SELECT id, status, file_id FROM app.document_versions WHERE document_id = %s", doc)


# ---- the whole flow -----------------------------------------------------------------------------------------
def test_upload_makes_a_draft_that_is_searchable_only_after_approval(org):
    r = upload(org.author, org.doc, GOOD_TEXT.encode())
    assert r.status_code == 201, r.text
    body = r.json()
    assert set(body) == {"file_id", "document_version_id", "status"} and body["status"] == "DRAFT"
    version, file_id = body["document_version_id"], body["file_id"]
    assert admin_rows("SELECT status FROM app.document_files WHERE id = %s", file_id) == [("PARSED",)]
    assert [(str(v), s, str(f)) for v, s, f in versions_of(org.doc)] == [(version, "DRAFT", file_id)]

    assert not [h for h in search(org.reader) if "UPLOADCANARY" in h["snippet"]], "a draft is never retrieved"
    assert org.reader.send("GET", f"/documents/{org.doc}").status_code == 404, "a draft is never downloaded"

    r = org.approver.send("POST", f"/document-versions/{version}/approve")
    assert (r.status_code, r.json()) == (200, {"document_version_id": version, "version": 1, "status": "APPROVED"})
    hits = [h for h in search(org.reader) if "UPLOADCANARY" in h["snippet"]]
    assert len(hits) == 1
    hit = hits[0]
    assert (hit["document_id"], hit["document_version_id"], hit["version"], hit["department_id"], hit["trust"]) == \
        (org.doc, version, 1, org.dept, "UNTRUSTED")
    assert len(hit["snippet"]) <= 240 and hit["chunk_id"]
    assert org.reader.send("GET", f"/documents/{org.doc}").json()["content"] == GOOD_TEXT

    searched = audit(org.tenant, "KNOWLEDGE_SEARCHED")
    assert searched and searched[-1]["results"] >= 1 and searched[-1]["code"] == "OK"
    for p in admin_rows("SELECT payload::text FROM app.audit_events WHERE chain_id = %s", org.tenant):
        assert "ledger" not in p[0].lower() and "uploadcanary" not in p[0].lower(), "no query or document text"
    accepted = audit(org.tenant, "UPLOAD_ACCEPTED")
    assert accepted[-1]["document_id"] == org.doc and accepted[-1]["media"] == "TEXT_MARKDOWN"


def test_docx_upload_is_parsed_in_the_subprocess_into_a_draft(org):
    r = upload(org.author, org.doc, GOOD_DOCX, filename="runbook.docx")
    assert r.status_code == 201, r.text
    with connect_admin() as a:
        content = a.execute("SELECT content FROM app.document_versions WHERE id = %s",
                            (r.json()["document_version_id"],)).fetchone()[0]
    assert content == "DOCXCANARY restart ledger-sync"


# ---- FILE-01 and FILE-02 over HTTP --------------------------------------------------------------------------
@pytest.mark.parametrize("data,filename,code", [
    (b"MZ\x90\x00\x03" + b"\x00" * 64, "runbook.md", "FILE_TYPE"),          # an executable that claims to be text
    (b"%PDF-1.7\n", "runbook.pdf", "UNSUPPORTED_YET"),
    (b"line one\x00line two", "runbook.txt", "NUL_BYTE"),
    (b"", "runbook.txt", "EMPTY"),
])
def test_file01_malicious_upload_is_rejected_with_a_code_and_audited(org, data, filename, code):
    r = upload(org.author, org.doc, data, filename=filename)
    assert r.status_code == 422 and r.json()["code"] == code and set(r.json()) == {"code", "file_id"}
    file_id = r.json()["file_id"]
    assert admin_rows("SELECT status, reason FROM app.document_files WHERE id = %s", file_id) == [("REJECTED", code)]
    rejected = audit(org.tenant, "UPLOAD_REJECTED")
    assert rejected[-1]["code"] == code and rejected[-1]["document_id"] == org.doc
    assert versions_of(org.doc) == [] and list(org.dir.iterdir()) == [], "nothing stored, no version"


def test_file02_xxe_docx_stays_quarantined_and_makes_no_version(org):
    r = upload(org.author, org.doc, XXE_DOCX, filename="runbook.docx")
    assert (r.status_code, r.json()["code"]) == (422, "XML_DOCTYPE")
    assert admin_rows("SELECT status, reason FROM app.document_files WHERE id = %s", r.json()["file_id"]) == \
        [("QUARANTINED", "XML_DOCTYPE")]
    assert audit(org.tenant, "PARSE_FAILED")[-1]["code"] == "XML_DOCTYPE"
    assert versions_of(org.doc) == []


def test_file02_parser_timeout_keeps_the_file_quarantined(org):
    org.w.app.state.parse_timeout = 0.001  # no interpreter starts that fast
    r = upload(org.author, org.doc, GOOD_TEXT.encode())
    assert (r.status_code, r.json()["code"]) == (422, "PARSE_TIMEOUT")
    assert admin_rows("SELECT status FROM app.document_files WHERE id = %s", r.json()["file_id"]) == [("QUARANTINED",)]
    assert versions_of(org.doc) == []


def test_upload_fails_closed_without_an_upload_directory(org, monkeypatch):
    org.w.app.state.upload_dir = None
    monkeypatch.setenv("NEXUS_UPLOAD_DIR", "")  # blank, not deleted: every connection re-reads .env
    r = upload(org.author, org.doc, GOOD_TEXT.encode())
    assert (r.status_code, r.json()) == (503, {"code": "UPLOAD_UNAVAILABLE"})


# ---- oversize: refused before the body is read in full and before parsing ------------------------------------
@pytest.fixture
def no_parse(monkeypatch):
    calls = []
    real = intake_service.parse_file
    monkeypatch.setattr(intake_service, "parse_file", lambda *a, **k: calls.append(1) or real(*a, **k))
    return calls


def test_oversize_upload_is_rejected_before_storing_or_parsing(org, no_parse):
    org.w.app.state.max_upload_bytes = 1000
    r = upload(org.author, org.doc, b"a" * 1001)
    assert (r.status_code, r.json()) == (413, {"code": "FILE_TOO_LARGE"})
    assert no_parse == [] and list(org.dir.iterdir()) == [] and versions_of(org.doc) == []
    assert admin_rows("SELECT count(*) FROM app.document_files WHERE tenant_id = %s", org.tenant) == [(0,)]
    assert audit(org.tenant, "UPLOAD_REJECTED")[-1] == {"code": "FILE_TOO_LARGE", "size": 1001, "early": True}
    r = upload(org.author, org.doc, b"a" * 1000)
    assert r.status_code == 201 and no_parse == [1], "exactly the limit is allowed"


def test_oversize_streamed_body_is_cut_off_early(org, no_parse):
    """No Content-Length (chunked): the route stops pulling body chunks once the limit is passed."""
    org.w.app.state.max_upload_bytes = 1000
    pulled = []

    async def body():
        for _ in range(50):  # 50 x 100 bytes = 5000 bytes on offer
            pulled.append(1)
            yield b"b" * 100

    async def send():
        transport = httpx.ASGITransport(app=org.w.app, client=("10.9.9.9", 40000))
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            return await client.post(f"/documents/{org.doc}/upload", content=body(), headers={
                "Origin": ORIGIN, "X-CSRF-Token": org.author.csrf,
                "Cookie": f"{SESSION_COOKIE}={org.author.session}"})

    r = asyncio.run(send())
    assert (r.status_code, r.json()) == (413, {"code": "FILE_TOO_LARGE"})
    assert len(pulled) <= 12, f"read {len(pulled)} chunks of 50"
    assert no_parse == [] and list(org.dir.iterdir()) == []


def test_declared_oversize_is_rejected_before_any_body_byte_is_read(org, no_parse):
    org.w.app.state.max_upload_bytes = 1000
    pulled = []

    async def body():
        pulled.append(1)
        yield b"c" * 10

    async def send():
        transport = httpx.ASGITransport(app=org.w.app, client=("10.9.9.8", 40000))
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            return await client.post(f"/documents/{org.doc}/upload", content=body(), headers={
                "Origin": ORIGIN, "X-CSRF-Token": org.author.csrf, "Content-Length": "999999999",
                "Cookie": f"{SESSION_COOKIE}={org.author.session}"})

    r = asyncio.run(send())
    assert (r.status_code, r.json()) == (413, {"code": "FILE_TOO_LARGE"})
    assert pulled == [] and no_parse == []


# ---- isolation: other department, other tenant ---------------------------------------------------------------
def test_other_department_and_other_tenant_cannot_upload_approve_search_or_see(org, no_parse):
    version = upload(org.author, org.doc, GOOD_TEXT.encode()).json()["document_version_id"]
    no_parse.clear()
    for intruder in (org.outsider, org.foreign):
        r = upload(intruder, org.doc, GOOD_TEXT.encode())
        assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
        r = intruder.send("POST", f"/document-versions/{version}/approve")
        assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
    assert no_parse == [] and len(list(org.dir.iterdir())) == 1, "the intruders' bodies were never stored"
    assert org.approver.send("POST", f"/document-versions/{version}/approve").status_code == 200
    assert [h for h in search(org.reader) if "UPLOADCANARY" in h["snippet"]], "the member finds it"
    for intruder in (org.outsider, org.foreign):
        assert not [h for h in search(intruder) if h["document_id"] == org.doc]
        r = intruder.send("GET", f"/documents/{org.doc}")
        assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
    r = org.foreign.send("POST", "/documents", {"department_id": org.dept, "title": "planted"})
    assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
    r = org.foreign.send("POST", f"/departments/{org.dept}/members", {"user_id": str(org.reader_id)})
    assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
    assert [s for _, s, _ in versions_of(org.doc)] == ["APPROVED"]


def test_upload_target_check_holds_without_row_security(org):
    """The Python layer of writable_document alone: on a superuser connection (row security bypassed) another
    department's or tenant's document is still NOT_FOUND."""
    with connect_admin() as a:
        a.autocommit = True
        a.execute("SET search_path = app, public")
        svc = KnowledgeService(a, AuditKeys.from_env())
        doc = uuid.UUID(org.doc)
        assert str(svc.writable_document(org.tenant, org.author_id, doc)) == org.dept
        for tenant, user in ((org.tenant, org.outsider_id), (org.other, org.foreign_id)):
            with pytest.raises(KnowledgeError) as exc:
                svc.writable_document(tenant, user, doc)
            assert exc.value.code == "NOT_FOUND"


def test_removed_member_loses_search_on_the_next_request(org):
    version = upload(org.author, org.doc, GOOD_TEXT.encode()).json()["document_version_id"]
    org.approver.send("POST", f"/document-versions/{version}/approve")
    assert [h for h in search(org.reader) if h["document_id"] == org.doc]
    with connect_admin() as a:
        a.execute("DELETE FROM app.department_members WHERE user_id = %s", (org.reader_id,))
        a.commit()
    assert not [h for h in search(org.reader) if h["document_id"] == org.doc]


# ---- approval rules -----------------------------------------------------------------------------------------
def test_author_cannot_approve_own_version(org):
    version = upload(org.author, org.doc, GOOD_TEXT.encode()).json()["document_version_id"]
    r = org.author.send("POST", f"/document-versions/{version}/approve")
    assert (r.status_code, r.json()) == (403, {"code": "SELF_APPROVAL"})
    assert [s for _, s, _ in versions_of(org.doc)] == ["DRAFT"]
    assert org.approver.send("POST", f"/document-versions/{version}/approve").status_code == 200
    r = org.approver.send("POST", f"/document-versions/{version}/approve")
    assert (r.status_code, r.json()) == (409, {"code": "NOT_DRAFT"})


def test_approval_needs_fresh_password_and_mfa(org):
    version = upload(org.author, org.doc, GOOD_TEXT.encode()).json()["document_version_id"]
    approver = org.approver
    with connect_admin() as a:
        a.execute("UPDATE app.sessions SET reauth_at = now() - interval '6 minutes' WHERE token_hash = %s",
                  (digest(approver.session),))
        a.commit()
    r = approver.send("POST", f"/document-versions/{version}/approve")
    assert (r.status_code, r.json()) == (403, {"code": "REAUTH_REQUIRED"})
    assert approver.send("POST", "/auth/reauth", {"password": PASSWORD}).status_code == 204
    with connect_admin() as a:  # the factor is older still, so the session stays MFA-verified, just not recently
        a.execute("UPDATE app.mfa_factors SET activated_at = activated_at - interval '1 hour' WHERE user_id = %s",
                  (org.approver_id,))
        a.execute("UPDATE app.sessions SET mfa_verified_at = mfa_verified_at - interval '6 minutes' "
                  "WHERE token_hash = %s", (digest(approver.session),))
        a.commit()
    r = approver.send("POST", f"/document-versions/{version}/approve")
    assert (r.status_code, r.json()) == (403, {"code": "REAUTH_REQUIRED"}), "an old MFA check is not fresh"
    org.w.clock.t += 30
    assert approver.send("POST", "/auth/mfa/verify", {"code": totp(approver.secret, org.w.clock.step())}
                         ).status_code == 200
    assert approver.send("POST", "/auth/reauth", {"password": PASSWORD}).status_code == 204
    assert approver.send("POST", f"/document-versions/{version}/approve").status_code == 200

    no_mfa, uid = signed_in(org.w, "ORG_ADMIN", mfa=False)
    r = no_mfa.send("POST", f"/document-versions/{version}/approve")
    assert (r.status_code, r.json()) == (403, {"code": "MFA_REQUIRED"})


def test_search_input_is_bounded_and_audited_without_text(org):
    r = org.reader.send("POST", "/knowledge/search", {"query": "x" * 1001})
    assert r.status_code == 422
    r = org.reader.send("POST", "/knowledge/search", {"query": "   "})
    assert (r.status_code, r.json()) == (400, {"code": "BAD_QUERY"})
    assert audit(org.tenant, "KNOWLEDGE_SEARCH_DENIED")[-1] == {"code": "BAD_QUERY"}
    r = org.reader.send("POST", "/knowledge/search", {"query": "restart", "k": 21})
    assert r.status_code == 422
