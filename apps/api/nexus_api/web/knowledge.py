"""Knowledge routes (Phase 3 MVP): departments, documents, upload -> parse -> DRAFT version, approval and search.

Each route declares exactly one policy (tests/test_api_db.py, AUTHZ-01). Behind the policy the knowledge services
re-read the role and the department under forced row security on every request (RAG-02), so a role or department
change takes effect on the next request. Responses carry ids, codes and numbers; search adds short snippets of
APPROVED text marked UNTRUSTED. Search requests and every upload outcome are audited with ids, codes and counts only.

Upload: the body is the raw file (no multipart). Its size is checked against the declared Content-Length and then
counted while it streams in, so an oversized body is refused before it is read in full and before anything is stored
or parsed. Parsing runs in a separate interpreter (knowledge/parse.py) with a timeout; any failure leaves the file
QUARANTINED and creates no version.
"""
import os
import uuid

from fastapi import Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from db.conn import connect
from nexus_api.audit import chain
from nexus_api.audit.chain import AuditKeys
from nexus_api.knowledge.access import KnowledgeError, scope
from nexus_api.knowledge.documents import KnowledgeService
from nexus_api.knowledge.intake import MAX_UPLOAD_BYTES, UploadConfigError, sanitize_filename
from nexus_api.knowledge.retrieval import MAX_QUERY_CHARS, MAX_RESULTS
from nexus_api.knowledge.service import FileIntake
from nexus_api.web.security import SESSION_COOKIE

SNIPPET_CHARS = 240
KNOWLEDGE_STATUS = {
    "FORBIDDEN": 403, "NOT_A_MEMBER": 404, "NOT_FOUND": 404, "SELF_APPROVAL": 403,
    "NOT_DRAFT": 409, "CONFLICT": 409, "NAME_TAKEN": 409, "FILE_TOO_LARGE": 413,
    "UPLOAD_UNAVAILABLE": 503, "BAD_LENGTH": 400, "EMBEDDER_UNAVAILABLE": 503, "LEAK_BLOCKED": 500,
}


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NameIn(Body):
    name: str = Field(max_length=100)


class MemberIn(Body):
    user_id: uuid.UUID


class DocumentIn(Body):
    department_id: uuid.UUID
    title: str = Field(max_length=200)


class SearchIn(Body):
    query: str = Field(max_length=MAX_QUERY_CHARS)  # sent in the body, never in the URL (URLs end up in logs)
    k: int = Field(default=5, ge=1, le=MAX_RESULTS)


def _fail(code: str, **extra) -> JSONResponse:
    return JSONResponse({"code": code, **{k: str(v) for k, v in extra.items()}},
                        status_code=KNOWLEDGE_STATUS.get(code, 422))


def register(app, policy) -> None:
    """Add the knowledge routes to `app`. `policy` is web.app.policy (passed in to avoid an import cycle)."""
    app.state.max_upload_bytes = MAX_UPLOAD_BYTES
    app.state.upload_dir = None  # None: NEXUS_UPLOAD_DIR, read on each upload (fails closed when unset)
    app.state.parse_timeout = None  # None: the parser's default

    @app.exception_handler(KnowledgeError)
    async def knowledge_error(request, exc):
        return JSONResponse({"code": exc.code}, status_code=KNOWLEDGE_STATUS.get(exc.code, 400))

    def keys() -> AuditKeys:
        if app.state.audit_keys is None:
            app.state.audit_keys = AuditKeys.from_env()
        return app.state.audit_keys

    def service(conn) -> KnowledgeService:
        return KnowledgeService(conn, keys(), embedder=app.state.embedder)

    def app_conn():
        conn = connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"])
        conn.autocommit = True
        return conn

    # ---- set-up (Org Admin) --------------------------------------------------------------------------------
    @app.post("/departments", status_code=201)
    def create_department(body: NameIn, info=Depends(policy("department.manage"))):
        with app_conn() as c:
            dept = service(c).create_department(info.tenant_id, info.user_id, body.name)
        return {"department_id": str(dept)}

    @app.post("/departments/{department_id}/members", status_code=204)
    def add_department_member(department_id: uuid.UUID, body: MemberIn, info=Depends(policy("department.manage"))):
        with app_conn() as c:
            service(c).add_department_member(info.tenant_id, info.user_id, department_id, body.user_id)
        return Response(status_code=204)

    @app.post("/documents", status_code=201)
    def create_document(body: DocumentIn, info=Depends(policy("document.manage"))):
        with app_conn() as c:
            doc = service(c).create_document(info.tenant_id, info.user_id, body.department_id, body.title)
        return {"document_id": str(doc)}

    # ---- upload -> parse -> DRAFT version ------------------------------------------------------------------
    def check_target(info, doc_id: uuid.UUID) -> None:
        with app_conn() as c:
            service(c).writable_document(info.tenant_id, info.user_id, doc_id)

    def audit_too_large(info, doc_id: uuid.UUID, size: int) -> None:
        with app_conn() as c, c.transaction():
            scope(c, info.tenant_id, info.user_id)
            chain.append(c, keys(), info.tenant_id, "UPLOAD_REJECTED", actor_id=info.user_id, target_type="document",
                         target_id=doc_id, payload={"code": "FILE_TOO_LARGE", "size": size, "early": True})

    def store_parse_and_version(info, doc_id: uuid.UUID, filename, data: bytes) -> JSONResponse:
        with app_conn() as c:
            try:
                intake = FileIntake(c, keys(), app.state.upload_dir)
            except UploadConfigError:
                return _fail("UPLOAD_UNAVAILABLE")
            accepted = intake.accept(info.tenant_id, info.user_id, filename, data, document_id=doc_id)
            if accepted.status != "QUARANTINED":
                return _fail(accepted.code, file_id=accepted.file_id)
            extra = {} if app.state.parse_timeout is None else {"timeout": app.state.parse_timeout}
            parsed = intake.parse(info.tenant_id, info.user_id, accepted.file_id, **extra)
            if not parsed.ok:
                return _fail(parsed.code, file_id=accepted.file_id)
            try:
                version = service(c).add_version(info.tenant_id, info.user_id, doc_id, parsed.text,
                                                 file_id=accepted.file_id)
            except KnowledgeError as exc:
                return _fail(exc.code, file_id=accepted.file_id)
        return JSONResponse({"file_id": str(accepted.file_id), "document_version_id": str(version),
                             "status": "DRAFT"}, status_code=201)

    @app.post("/documents/{doc_id}/upload", status_code=201)
    async def upload_document_file(doc_id: uuid.UUID, request: Request, filename: str = Query("upload.txt", max_length=255),
                                   info=Depends(policy("document.manage"))):
        # 1. May this user add a version to this document at all? Checked before a single body byte is read.
        await run_in_threadpool(check_target, info, doc_id)
        limit = app.state.max_upload_bytes
        # 2. The declared size, then the real size while streaming: never more than limit + 1 bytes in memory.
        declared = request.headers.get("content-length")
        if declared is not None:
            if not declared.isdigit():
                return _fail("BAD_LENGTH")
            if int(declared) > limit:
                await run_in_threadpool(audit_too_large, info, doc_id, int(declared))
                return _fail("FILE_TOO_LARGE")
        data = bytearray()
        async for piece in request.stream():
            data += piece
            if len(data) > limit:
                await run_in_threadpool(audit_too_large, info, doc_id, len(data))
                return _fail("FILE_TOO_LARGE")
        # 3. Validate, quarantine, parse in a subprocess, then store the text as a DRAFT version.
        return await run_in_threadpool(store_parse_and_version, info, doc_id, sanitize_filename(filename), bytes(data))

    # ---- approval ------------------------------------------------------------------------------------------
    @app.post("/document-versions/{version_id}/approve")
    def approve_document_version(version_id: uuid.UUID, request: Request, info=Depends(policy("document.manage"))):
        # Approval makes the text retrievable by every department member and by the agents (T15), so it needs a
        # password AND an MFA check in the last 5 minutes, like other sensitive actions (AUTHZ-02).
        info = app.state.svc.authorize(request.cookies[SESSION_COOKIE], "document.manage", fresh=True)
        with app_conn() as c:
            number = service(c).approve_version(info.tenant_id, info.user_id, version_id)
        return {"document_version_id": str(version_id), "version": number, "status": "APPROVED"}

    # ---- search --------------------------------------------------------------------------------------------
    @app.post("/knowledge/search")
    def search_knowledge(body: SearchIn, info=Depends(policy("knowledge.read"))):
        with app_conn() as c:
            hits = service(c).search(info.tenant_id, info.user_id, body.query, body.k)
        return {"results": [{
            "document_id": str(h.citation.document_id), "document_version_id": str(h.citation.document_version_id),
            "version": h.citation.version, "ordinal": h.citation.ordinal, "chunk_id": str(h.citation.chunk_id),
            "department_id": str(h.department_id), "score": round(h.score, 6),
            "snippet": h.text[:SNIPPET_CHARS], "trust": h.trust} for h in hits]}
