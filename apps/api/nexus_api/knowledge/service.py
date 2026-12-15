"""Upload flow: validate, quarantine, parse, record, audit. Tenant rows go through nexus_app under forced RLS; every
status change and its audit event commit in one transaction. Parsing runs outside any transaction (it can take up to
the timeout) and the status update only applies to a file that is still QUARANTINED."""
import hashlib
import uuid
from dataclasses import dataclass
from pathlib import Path

from nexus_api.audit import chain
from nexus_api.knowledge.intake import (MEDIA_CODES, IntakeRejected, storage_path, upload_dir, validate_upload,
                                        write_quarantined)
from nexus_api.knowledge.parse import DEFAULT_TIMEOUT, ParseResult, parse_file


@dataclass(frozen=True)
class UploadResult:
    file_id: uuid.UUID
    status: str  # QUARANTINED or REJECTED
    code: str  # "OK" or a rejection code


def _scope(conn, tenant_id: uuid.UUID) -> None:
    conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))


class FileIntake:
    def __init__(self, conn, keys: chain.AuditKeys, directory: Path | None = None):
        """conn: a nexus_app connection with autocommit on. directory defaults to NEXUS_UPLOAD_DIR (fails closed)."""
        self.conn, self.keys = conn, keys
        self.directory = Path(directory) if directory is not None else upload_dir()

    def accept(self, tenant_id: uuid.UUID, actor_id: uuid.UUID | None, filename, data: bytes, *,
               document_id: uuid.UUID | None = None) -> UploadResult:
        """document_id (optional) is recorded in the audit event, so an upload can be traced to the document it was for."""
        link = {"document_id": document_id} if document_id is not None else {}
        file_id = uuid.uuid4()
        sha = hashlib.sha256(data if isinstance(data, (bytes, bytearray)) else b"").hexdigest()
        size = len(data) if isinstance(data, (bytes, bytearray)) else 0
        try:
            accepted = validate_upload(data, filename)
        except IntakeRejected as rejected:
            with self.conn.transaction():
                _scope(self.conn, tenant_id)
                self.conn.execute(
                    "INSERT INTO document_files (id, tenant_id, sha256, size, status, reason) "
                    "VALUES (%s, %s, %s, %s, 'REJECTED', %s)", (file_id, tenant_id, sha, size, rejected.code))
                chain.append(self.conn, self.keys, tenant_id, "UPLOAD_REJECTED", actor_id=actor_id,
                             target_type="document_file", target_id=file_id,
                             payload={"code": rejected.code, "size": size, **link})
            return UploadResult(file_id, "REJECTED", rejected.code)
        path = write_quarantined(self.directory, file_id, bytes(data))  # file first: a row never points at nothing
        try:
            with self.conn.transaction():
                _scope(self.conn, tenant_id)
                self.conn.execute(
                    "INSERT INTO document_files (id, tenant_id, sha256, size, media_type, status) "
                    "VALUES (%s, %s, %s, %s, %s, 'QUARANTINED')",
                    (file_id, tenant_id, accepted.sha256, accepted.size, accepted.media_type))
                chain.append(self.conn, self.keys, tenant_id, "UPLOAD_ACCEPTED", actor_id=actor_id,
                             target_type="document_file", target_id=file_id,
                             payload={"media": MEDIA_CODES[accepted.media_type], "size": accepted.size, **link})
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return UploadResult(file_id, "QUARANTINED", "OK")

    def parse(self, tenant_id: uuid.UUID, actor_id: uuid.UUID | None, file_id: uuid.UUID, *,
              timeout: float = DEFAULT_TIMEOUT, command=None) -> ParseResult:
        """Parse a QUARANTINED file in a subprocess. On any failure the file stays QUARANTINED with a reason code."""
        with self.conn.transaction():
            _scope(self.conn, tenant_id)
            row = self.conn.execute("SELECT sha256, media_type, status FROM document_files WHERE id = %s",
                                    (file_id,)).fetchone()
        if row is None or row[2] != "QUARANTINED":
            return ParseResult(False, "NOT_QUARANTINED")
        sha, media_type, _ = row
        path = storage_path(self.directory, file_id)
        try:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            actual = None
        if actual != sha:
            result = ParseResult(False, "FILE_CHANGED")  # missing or altered since intake: never parse it
        else:
            result = parse_file(path, media_type, timeout=timeout, command=command)
        with self.conn.transaction():
            _scope(self.conn, tenant_id)
            if result.ok:
                updated = self.conn.execute(
                    "UPDATE document_files SET status = 'PARSED', reason = NULL, parsed_at = now() "
                    "WHERE id = %s AND status = 'QUARANTINED'", (file_id,)).rowcount
                action, payload = "PARSED", {"size": len(result.text.encode("utf-8"))}
            else:
                updated = self.conn.execute(
                    "UPDATE document_files SET reason = %s WHERE id = %s AND status = 'QUARANTINED'",
                    (result.code, file_id)).rowcount
                action, payload = "PARSE_FAILED", {"code": result.code}
            if updated:
                chain.append(self.conn, self.keys, tenant_id, action, actor_id=actor_id,
                             target_type="document_file", target_id=file_id, payload=payload)
        return result if updated else ParseResult(False, "NOT_QUARANTINED")
