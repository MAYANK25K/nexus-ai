"""Departments, versioned documents, approval and download (RAG-02, RAG-03; T12, T15).

All writes go through nexus_app under forced row security, with the tenant and user context from access.scope(), and
each change commits together with its audit event (ids, codes and integers only). Permissions are re-read from
memberships inside the same transaction on every call; MFA for document.manage and department.manage is enforced by
SessionService.authorize() at the boundary, before these methods are called.

Rules:
- A version starts as DRAFT. Only an APPROVED version is searchable or downloadable. Approving a version retires the
  previous APPROVED one in the same transaction. The approver must differ from the author (also a database CHECK).
- Authors and approvers must belong to the document's department: the department policy refuses the rows otherwise.
- download() rechecks the role and the department on every request and audits both outcomes.
"""
import hashlib
import uuid
from dataclasses import dataclass

import psycopg

from nexus_api.audit import chain
from nexus_api.knowledge.access import KnowledgeError, departments_of, require, scope
from nexus_api.knowledge.retrieval import (EMBED_DIM, Embedder, Hit, Retriever, chunk_text, clean_text, default_embedder,
                                          vector_literal)

MAX_TITLE = 200
MAX_CONTENT_CHARS = 5 * 1024 * 1024


@dataclass(frozen=True)
class Download:
    document_id: uuid.UUID
    title: str
    department_id: uuid.UUID
    document_version_id: uuid.UUID
    version: int
    sha256: str
    content: str
    trust: str = "UNTRUSTED"  # shown as plain text, never rendered as markup (WEB-02)


# Row security already limits this to the user's departments; the query adds APPROVED only.
DOWNLOAD_SQL = ("SELECT d.id, d.title, d.department_id, v.id, v.version, v.sha256, v.content, v.status, d.tenant_id "
                "FROM documents d JOIN document_versions v ON v.tenant_id = d.tenant_id AND v.document_id = d.id "
                "AND v.department_id = d.department_id "
                "WHERE d.id = %s AND d.tenant_id = %s AND v.status = 'APPROVED'")


def check_download(row, tenant_id: uuid.UUID, departments: frozenset) -> "Download | None":
    """Second check, independent of row security and of the query: tenant, the user's own departments (read
    separately) and APPROVED. None means NOT_FOUND."""
    if row is None or row[8] != tenant_id or row[2] not in departments or row[7] != "APPROVED":
        return None
    return Download(*row[:7])


class KnowledgeService:
    def __init__(self, conn, keys: chain.AuditKeys, embedder: Embedder | None = None):
        """conn: a nexus_app connection with autocommit on."""
        self.conn, self.keys = conn, keys
        self.embedder = embedder or default_embedder()

    def _audit(self, tenant_id, action, actor_id, target_type, target_id, payload=None) -> None:
        chain.append(self.conn, self.keys, tenant_id, action, actor_id=actor_id, target_type=target_type,
                     target_id=target_id, payload=payload)

    # ---- departments ----------------------------------------------------------------------------------------
    def create_department(self, tenant_id: uuid.UUID, actor_id: uuid.UUID, name: str) -> uuid.UUID:
        name = clean_text(name).strip()
        if not 1 <= len(name) <= 100:
            raise KnowledgeError("BAD_NAME")
        dept = uuid.uuid4()
        try:
            with self.conn.transaction():
                scope(self.conn, tenant_id, actor_id)
                require(self.conn, tenant_id, actor_id, "department.manage")
                self.conn.execute("INSERT INTO departments (id, tenant_id, name) VALUES (%s, %s, %s)",
                                  (dept, tenant_id, name))
                self._audit(tenant_id, "DEPARTMENT_CREATED", actor_id, "department", dept)
        except psycopg.errors.UniqueViolation:
            raise KnowledgeError("NAME_TAKEN") from None
        return dept

    def add_department_member(self, tenant_id: uuid.UUID, actor_id: uuid.UUID, department_id: uuid.UUID,
                              user_id: uuid.UUID) -> None:
        try:
            with self.conn.transaction():
                scope(self.conn, tenant_id, actor_id)
                require(self.conn, tenant_id, actor_id, "department.manage")
                self.conn.execute(
                    "INSERT INTO department_members (tenant_id, department_id, user_id) VALUES (%s, %s, %s) "
                    "ON CONFLICT DO NOTHING", (tenant_id, department_id, user_id))
                self._audit(tenant_id, "DEPARTMENT_MEMBER_ADDED", actor_id, "user", user_id,
                            {"department_id": department_id})
        except psycopg.errors.ForeignKeyViolation:
            raise KnowledgeError("NOT_FOUND") from None  # unknown department or a user outside the tenant

    def remove_department_member(self, tenant_id: uuid.UUID, actor_id: uuid.UUID, department_id: uuid.UUID,
                                 user_id: uuid.UUID) -> None:
        with self.conn.transaction():
            scope(self.conn, tenant_id, actor_id)
            require(self.conn, tenant_id, actor_id, "department.manage")
            gone = self.conn.execute("DELETE FROM department_members WHERE tenant_id = %s AND department_id = %s "
                                     "AND user_id = %s", (tenant_id, department_id, user_id)).rowcount
            if gone:
                self._audit(tenant_id, "DEPARTMENT_MEMBER_REMOVED", actor_id, "user", user_id,
                            {"department_id": department_id})
        if not gone:
            raise KnowledgeError("NOT_FOUND")

    # ---- documents and versions -----------------------------------------------------------------------------
    def create_document(self, tenant_id: uuid.UUID, actor_id: uuid.UUID, department_id: uuid.UUID,
                        title: str) -> uuid.UUID:
        title = clean_text(title).strip()
        if not 1 <= len(title) <= MAX_TITLE:
            raise KnowledgeError("BAD_TITLE")
        doc = uuid.uuid4()
        try:
            with self.conn.transaction():
                scope(self.conn, tenant_id, actor_id)
                require(self.conn, tenant_id, actor_id, "document.manage")
                self.conn.execute("INSERT INTO documents (id, tenant_id, title, department_id) VALUES (%s, %s, %s, %s)",
                                  (doc, tenant_id, title, department_id))
                self._audit(tenant_id, "DOCUMENT_CREATED", actor_id, "document", doc, {"department_id": department_id})
        except (psycopg.errors.InsufficientPrivilege, psycopg.errors.ForeignKeyViolation):
            raise KnowledgeError("NOT_FOUND") from None  # not a member of that department, or no such department
        return doc

    def add_version(self, tenant_id: uuid.UUID, actor_id: uuid.UUID | None, document_id: uuid.UUID, text: str, *,
                    file_id: uuid.UUID | None = None, context_user: uuid.UUID | None = None) -> uuid.UUID:
        """Store a new DRAFT version with its chunks and embeddings. actor_id None means a platform import
        (tools/seed_runbook.py); then context_user names the department member whose context the rows are written in."""
        content = clean_text(text)
        if not content.strip() or len(content) > MAX_CONTENT_CHARS:
            raise KnowledgeError("BAD_CONTENT")
        chunks = chunk_text(content)
        vectors = self.embedder.embed(chunks)  # before the transaction: a slow embedder holds no locks
        if len(vectors) != len(chunks):
            raise KnowledgeError("BAD_EMBEDDING")
        literals = [vector_literal(v, EMBED_DIM) for v in vectors]
        user = actor_id if actor_id is not None else context_user
        if user is None:
            raise KnowledgeError("BAD_CONTEXT")
        version_id = uuid.uuid4()
        with self.conn.transaction():
            scope(self.conn, tenant_id, user)
            require(self.conn, tenant_id, user, "document.manage")
            row = self.conn.execute("SELECT department_id FROM documents WHERE id = %s FOR UPDATE",
                                    (document_id,)).fetchone()
            if row is None or row[0] is None:
                raise KnowledgeError("NOT_FOUND")  # another tenant's, another department's or a pre-Phase-3 document
            department = row[0]
            number = self.conn.execute("SELECT coalesce(max(version), 0) + 1 FROM document_versions "
                                       "WHERE document_id = %s", (document_id,)).fetchone()[0]
            self.conn.execute(
                "INSERT INTO document_versions (id, tenant_id, document_id, department_id, version, content, sha256, "
                "embedder, file_id, author_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (version_id, tenant_id, document_id, department, number, content,
                 hashlib.sha256(content.encode("utf-8")).hexdigest(), self.embedder.model_id, file_id, actor_id))
            with self.conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO chunks (id, tenant_id, department_id, document_version_id, ordinal, text, embedding) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s::vector)",
                    [(uuid.uuid4(), tenant_id, department, version_id, i, chunk, literal)
                     for i, (chunk, literal) in enumerate(zip(chunks, literals))])
            self._audit(tenant_id, "DOCUMENT_VERSION_CREATED", actor_id, "document_version", version_id,
                        {"document_id": document_id, "version": number, "chunks": len(chunks)})
        return version_id

    def approve_version(self, tenant_id: uuid.UUID, approver_id: uuid.UUID, version_id: uuid.UUID) -> int:
        """DRAFT -> APPROVED, retiring the current APPROVED version of the same document. Returns the version number."""
        try:
            with self.conn.transaction():
                scope(self.conn, tenant_id, approver_id)
                require(self.conn, tenant_id, approver_id, "document.manage")
                row = self.conn.execute(
                    "SELECT document_id, version, status, author_id FROM document_versions WHERE id = %s FOR UPDATE",
                    (version_id,)).fetchone()
                if row is None:
                    raise KnowledgeError("NOT_FOUND")
                document_id, number, status, author = row
                if status != "DRAFT":
                    raise KnowledgeError("NOT_DRAFT")
                if author == approver_id:
                    raise KnowledgeError("SELF_APPROVAL")  # T15: publication needs a second person
                retired = self.conn.execute(
                    "UPDATE document_versions SET status = 'RETIRED' WHERE document_id = %s AND status = 'APPROVED'",
                    (document_id,)).rowcount
                self.conn.execute("UPDATE document_versions SET status = 'APPROVED', approver_id = %s, "
                                  "approved_at = now() WHERE id = %s AND status = 'DRAFT'", (approver_id, version_id))
                self._audit(tenant_id, "DOCUMENT_VERSION_APPROVED", approver_id, "document_version", version_id,
                            {"document_id": document_id, "version": number, "retired": retired})
        except psycopg.errors.UniqueViolation:
            raise KnowledgeError("CONFLICT") from None  # a concurrent approval of the same document won
        return number

    def retire_version(self, tenant_id: uuid.UUID, actor_id: uuid.UUID, version_id: uuid.UUID) -> None:
        """Take an APPROVED version out of search and download (roll back a poisoned runbook, T15)."""
        with self.conn.transaction():
            scope(self.conn, tenant_id, actor_id)
            require(self.conn, tenant_id, actor_id, "document.manage")
            row = self.conn.execute("UPDATE document_versions SET status = 'RETIRED' WHERE id = %s "
                                    "AND status = 'APPROVED' RETURNING document_id, version", (version_id,)).fetchone()
            if row:
                self._audit(tenant_id, "DOCUMENT_VERSION_RETIRED", actor_id, "document_version", version_id,
                            {"document_id": row[0], "version": row[1]})
        if row is None:
            raise KnowledgeError("NOT_FOUND")

    def writable_document(self, tenant_id: uuid.UUID, actor_id: uuid.UUID, document_id: uuid.UUID) -> uuid.UUID:
        """Check, before an upload reads its body, that the actor may add a version to this document now: document.manage
        re-read from memberships, and the document visible under row security AND in one of the actor's departments
        (read separately). Another tenant's or department's document answers NOT_FOUND. Returns the department."""
        with self.conn.transaction():
            scope(self.conn, tenant_id, actor_id)
            require(self.conn, tenant_id, actor_id, "document.manage")
            row = self.conn.execute("SELECT department_id, tenant_id FROM documents WHERE id = %s",
                                    (document_id,)).fetchone()
            departments = departments_of(self.conn, tenant_id, actor_id)
        if row is None or row[0] is None or row[1] != tenant_id or row[0] not in departments:
            raise KnowledgeError("NOT_FOUND")
        return row[0]

    # ---- search (RAG-01, RAG-03) ----------------------------------------------------------------------------
    def search(self, tenant_id: uuid.UUID, user_id: uuid.UUID, query: str, k: int = 5) -> list[Hit]:
        """Retriever.search for this user, then one audit event with the outcome code and counts only. The query text
        is never stored: it may hold personal data or a secret typed by mistake."""
        try:
            hits = Retriever(self.conn, self.embedder).search(tenant_id, user_id, query, k)
        except KnowledgeError as denied:
            with self.conn.transaction():
                scope(self.conn, tenant_id, user_id)
                self._audit(tenant_id, "KNOWLEDGE_SEARCH_DENIED", user_id, None, None, {"code": denied.code})
            raise
        with self.conn.transaction():
            scope(self.conn, tenant_id, user_id)
            self._audit(tenant_id, "KNOWLEDGE_SEARCHED", user_id, None, None,
                        {"code": "OK", "k": k, "results": len(hits),
                         "documents": len({h.citation.document_id for h in hits})})
        return hits

    # ---- download (RAG-02) ----------------------------------------------------------------------------------
    def download(self, tenant_id: uuid.UUID, user_id: uuid.UUID, document_id: uuid.UUID) -> Download:
        """The current APPROVED version, after rechecking role and department now. Another tenant's or department's
        document, a draft-only document and a missing one all answer NOT_FOUND. Both outcomes are audited."""
        result, code = None, "OK"
        with self.conn.transaction():
            scope(self.conn, tenant_id, user_id)
            try:
                require(self.conn, tenant_id, user_id, "knowledge.read")
            except KnowledgeError as denied:
                code = denied.code
            if code == "OK":
                row = self.conn.execute(DOWNLOAD_SQL, (document_id, tenant_id)).fetchone()
                result = check_download(row, tenant_id, departments_of(self.conn, tenant_id, user_id))
                code = "OK" if result else "NOT_FOUND"
            if code == "OK":
                self._audit(tenant_id, "DOCUMENT_DOWNLOADED", user_id, "document", document_id,
                            {"document_version_id": result.document_version_id, "version": result.version})
            else:
                self._audit(tenant_id, "DOCUMENT_DOWNLOAD_DENIED", user_id, "document", document_id, {"code": code})
        if result is None:
            raise KnowledgeError(code)
        return result
