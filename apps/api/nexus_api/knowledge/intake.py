"""The first check of an upload: may these bytes be stored at all?

We look at the bytes and do not believe the file name or the type the browser sends, because an attacker picks both.
Text and Word files (DOCX) are allowed. PDF is recognised and refused, since we have no parser for it.

A DOCX is a ZIP archive, so most of this file is about hostile archives: a tiny file that unpacks to gigabytes, names
like ../../etc/passwd, links, and archives inside archives.
"""
import hashlib
import io
import os
import re
import unicodedata
import uuid
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_ZIP_ENTRIES = 1000
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
RATIO_FLOOR_BYTES = 1024 * 1024  # below 1 MB a high ratio is normal and harmless
MAX_NAME_LENGTH = 100

CODES = ("EMPTY", "FILE_TOO_LARGE", "FILE_TYPE", "UNSUPPORTED_YET", "BAD_ENCODING", "NUL_BYTE", "ARCHIVE_BOMB",
         "PATH_TRICK", "TOO_MANY_ENTRIES", "NESTED_ARCHIVE", "ENCRYPTED", "BAD_ARCHIVE")
DOCX_MEDIA = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
MEDIA_CODES = {"text/plain": "TEXT_PLAIN", "text/markdown": "TEXT_MARKDOWN", DOCX_MEDIA: "DOCX"}
ARCHIVE_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"BZh",
                  b"\xfd7zXZ\x00")
BINARY_MAGICS = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x89PNG", b"\xff\xd8\xff", b"GIF8",
                 b"\xd0\xcf\x11\xe0", b"#!")  # executables, images, legacy Office, scripts
ARCHIVE_SUFFIXES =(".zip", ".jar", ".docx", ".xlsx", ".pptx", ".gz", ".tgz", ".tar", ".7z", ".rar", ".bz2", ".xz")
WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9._-]")


class IntakeRejected(Exception):
    """The upload was refused. `code` is one of CODES, never text from the file."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class UploadConfigError(RuntimeError):
    """NEXUS_UPLOAD_DIR is missing. Uploads stop instead of writing to some guessed folder."""


@dataclass(frozen=True)
class Accepted:
    media_type: str
    safe_name: str  # for display, never for a path
    size: int
    sha256: str


def sanitize_filename(name) -> str:
    """A harmless name for display. Files are stored under a random id instead, see storage_path()."""
    text = unicodedata.normalize("NFKC", str(name or ""))
    text = text.replace("\\", "/").rsplit("/", 1)[-1]
    text = UNSAFE_NAME_CHARS.sub("_", text).lstrip(".")
    return text[:MAX_NAME_LENGTH] or "upload"


def upload_dir() -> Path:
    raw = os.environ.get("NEXUS_UPLOAD_DIR", "").strip()
    if not raw:
        raise UploadConfigError("NEXUS_UPLOAD_DIR is not set")
    path = Path(raw)
    if not path.is_dir():
        raise UploadConfigError("NEXUS_UPLOAD_DIR is not a directory")
    return path


def storage_path(directory: Path, file_id: uuid.UUID) -> Path:
    """A random id plus a fixed ending. Nothing the user typed can reach the path."""
    if not isinstance(file_id, uuid.UUID):
        raise TypeError("file_id must be a UUID")
    return directory / f"{file_id}.quarantine"


def write_quarantined(directory: Path, file_id: uuid.UUID, data: bytes) -> Path:
    path = storage_path(directory, file_id)
    # O_EXCL refuses to overwrite an existing file, and 0o600 keeps other accounts out on Linux and Mac.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return path


def check_text(data: bytes) -> None:
    if b"\x00" in data:
        raise IntakeRejected("NUL_BYTE")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        raise IntakeRejected("BAD_ENCODING") from None


def check_zip_name(name: str) -> None:
    if (not name or name.startswith(("/", "\\")) or "\\" in name or WINDOWS_DRIVE.match(name)
            or any(ord(c) < 32 for c in name) or ".." in name.split("/")):
        raise IntakeRejected("PATH_TRICK")


def check_docx(data: bytes) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError):
        raise IntakeRejected("BAD_ARCHIVE") from None
    with archive:
        if len(infos) > MAX_ZIP_ENTRIES:
            raise IntakeRejected("TOO_MANY_ENTRIES")
        seen, total = set(), 0
        for info in infos:
            check_zip_name(info.filename)
            if info.filename in seen:
                raise IntakeRejected("PATH_TRICK")  # with two entries of one name, two programs may read different text
            seen.add(info.filename)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise IntakeRejected("PATH_TRICK")  # a symbolic link
            if info.flag_bits & 0x1:
                raise IntakeRejected("ENCRYPTED")
            # Word uses only these two. The others are a risk: older Python versions unpack bzip2 and LZMA without a limit,
            # so a few hundred bytes could fill the memory of the web server.
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise IntakeRejected("BAD_ARCHIVE")
            total += info.file_size
            if total > MAX_UNCOMPRESSED_BYTES:
                raise IntakeRejected("ARCHIVE_BOMB")
            if info.file_size >= RATIO_FLOOR_BYTES and info.file_size > MAX_COMPRESSION_RATIO * max(info.compress_size, 1):
                raise IntakeRejected("ARCHIVE_BOMB")
            if info.filename.lower().endswith(ARCHIVE_SUFFIXES):
                raise IntakeRejected("NESTED_ARCHIVE")
        if total >= RATIO_FLOOR_BYTES and total > MAX_COMPRESSION_RATIO * len(data):
            raise IntakeRejected("ARCHIVE_BOMB")
        if "[Content_Types].xml" not in seen or "word/document.xml" not in seen:
            raise IntakeRejected("FILE_TYPE")
        # The names can lie, so also look at the first bytes of every entry.
        for info in infos:
            if info.is_dir():
                continue
            try:
                with archive.open(info) as entry:
                    head = entry.read(8)
            except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
                raise IntakeRejected("BAD_ARCHIVE") from None
            if head.startswith(ARCHIVE_MAGICS):
                raise IntakeRejected("NESTED_ARCHIVE")


def validate_upload(data: bytes, filename=None) -> Accepted:
    """Say what the bytes are, or raise IntakeRejected. The file name only decides between plain text and markdown, and
    only for bytes that already passed as text."""
    if not isinstance(data, (bytes, bytearray)):
        raise IntakeRejected("FILE_TYPE")
    data = bytes(data)
    if not data:
        raise IntakeRejected("EMPTY")
    if len(data) > MAX_UPLOAD_BYTES:
        raise IntakeRejected("FILE_TOO_LARGE")
    safe_name = sanitize_filename(filename)
    if data.startswith(b"%PDF-"):
        raise IntakeRejected("UNSUPPORTED_YET")
    if data.startswith(b"PK\x03\x04"):
        check_docx(data)
        media = DOCX_MEDIA
    else:
        if data.startswith(ARCHIVE_MAGICS + BINARY_MAGICS):
            raise IntakeRejected("FILE_TYPE")
        check_text(data)
        media = "text/markdown" if safe_name.lower().endswith((".md", ".markdown")) else "text/plain"
    return Accepted(media, safe_name, len(data), hashlib.sha256(data).hexdigest())
