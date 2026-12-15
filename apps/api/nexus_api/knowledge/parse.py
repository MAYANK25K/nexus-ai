"""Quarantined parsing (FILE-02).

parse_file() never parses in the API process. It starts a fresh interpreter (`sys.executable -I`, so no PYTHONPATH,
no user site, no current directory on the path) that runs the worker half of this same file, with a wall-clock
timeout. Where the OS allows (POSIX), the worker also sets memory, CPU, output-size and file-count limits on itself.
Timeout, crash, a non-zero exit or too much output all end the same way: ok=False with a stable code, and the caller
leaves the file QUARANTINED. The worker uses only the standard library.

DOCX text comes from zipfile + xml.etree. Any DOCTYPE or ENTITY is refused before the XML parser sees the bytes, so
there are no external entities and no entity expansion (billion laughs).
"""
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass

MAX_TEXT_BYTES = 5 * 1024 * 1024  # extracted text above this is refused
MAX_XML_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT = 20.0
WORKER_REJECTED = 3  # exit status meaning "the content is unacceptable"; stdout then holds a short code
CODE = re.compile(r"^[A-Z0-9_]{1,40}$")
W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
DOCX_MEDIA = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


@dataclass(frozen=True)
class ParseResult:
    ok: bool
    code: str  # "OK" or PARSE_TIMEOUT, PARSE_CRASH, OUTPUT_TOO_LARGE, or a content code from the worker
    text: str = ""


def parse_file(path, media_type: str, *, timeout: float = DEFAULT_TIMEOUT, command=None) -> ParseResult:
    """Run the worker on one quarantined file. `command` replaces the interpreter prefix (tests inject a hanging or
    crashing program); the media type and path are appended as arguments."""
    prefix = list(command) if command else [sys.executable, "-I", __file__]
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.Popen(prefix + [media_type, str(path)], stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.DEVNULL, shell=False)
        except OSError:
            return ParseResult(False, "PARSE_CRASH")
        try:
            status = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            return ParseResult(False, "PARSE_TIMEOUT")
        size = out.seek(0, 2)
        if size > MAX_TEXT_BYTES:
            return ParseResult(False, "OUTPUT_TOO_LARGE")
        out.seek(0)
        output = out.read()
    if status == WORKER_REJECTED:
        code = output[:41].decode("ascii", "replace").strip()
        return ParseResult(False, code if CODE.match(code) else "PARSE_CRASH")
    if status != 0:
        return ParseResult(False, "PARSE_CRASH")
    try:
        return ParseResult(True, "OK", output.decode("utf-8"))
    except UnicodeDecodeError:
        return ParseResult(False, "PARSE_CRASH")


# ---------------------------------------------------------------- worker half (runs in the child interpreter)

class _Reject(Exception):
    pass


def _limit_resources() -> None:
    try:
        import resource
    except ImportError:  # Windows: no resource module; the wall-clock timeout is the only limit there
        return
    for name, value in (("RLIMIT_AS", 1024 * 1024 * 1024), ("RLIMIT_CPU", 30), ("RLIMIT_FSIZE", MAX_TEXT_BYTES * 2),
                        ("RLIMIT_NOFILE", 32), ("RLIMIT_CORE", 0)):
        limit = getattr(resource, name, None)
        if limit is not None:
            try:
                resource.setrlimit(limit, (value, value))
            except (ValueError, OSError):
                pass


def _read_text(path: str) -> str:
    with open(path, "rb") as handle:
        data = handle.read(MAX_TEXT_BYTES + 1)
    if len(data) > MAX_TEXT_BYTES:
        raise _Reject("OUTPUT_TOO_LARGE")
    if b"\x00" in data:
        raise _Reject("NUL_BYTE")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise _Reject("BAD_ENCODING") from None


def _safe_xml_root(xml: bytes):
    import xml.etree.ElementTree as ET  # noqa: PLC0415  (stdlib parser, only after the DOCTYPE/ENTITY refusal below)
    if b"\x00" in xml or xml.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise _Reject("XML_ENCODING")  # UTF-16 and friends could hide a DOCTYPE from the byte check
    try:
        text = xml.decode("utf-8")
    except UnicodeDecodeError:
        raise _Reject("XML_ENCODING") from None
    declared = re.match(r"^﻿?\s*<\?xml[^>]*?encoding\s*=\s*[\"']([^\"']+)[\"']", text)
    if declared and declared.group(1).lower().replace("_", "-") not in ("utf-8", "utf8"):
        raise _Reject("XML_ENCODING")
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise _Reject("XML_DOCTYPE")
    try:
        # DOCTYPE and ENTITY were refused above, so there is nothing to expand.
        return ET.fromstring(text.encode("utf-8"))  # nosec B314
    except ET.ParseError:
        raise _Reject("XML_INVALID") from None


def _docx_text(path: str) -> str:
    import zipfile  # noqa: PLC0415
    try:
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("word/document.xml")
            if info.file_size > MAX_XML_BYTES:
                raise _Reject("XML_TOO_LARGE")
            with archive.open(info) as entry:
                xml = entry.read(MAX_XML_BYTES + 1)  # bounded read: the declared size is not trusted
    except KeyError:
        raise _Reject("BAD_ARCHIVE") from None
    except (zipfile.BadZipFile, OSError, NotImplementedError, RuntimeError, EOFError):
        raise _Reject("BAD_ARCHIVE") from None
    if len(xml) > MAX_XML_BYTES:
        raise _Reject("XML_TOO_LARGE")
    root = _safe_xml_root(xml)
    paragraphs = []
    for para in root.iter(W_NS + "p"):
        parts = []
        for node in para.iter():
            if node.tag == W_NS + "t":
                parts.append(node.text or "")
            elif node.tag in (W_NS + "tab",):
                parts.append("\t")
            elif node.tag in (W_NS + "br", W_NS + "cr"):
                parts.append("\n")
        paragraphs.append("".join(parts))
    return "\n".join(paragraphs)


def _worker(argv) -> int:
    _limit_resources()
    if len(argv) != 3:
        return 2
    media_type, path = argv[1], argv[2]
    try:
        if media_type in ("text/plain", "text/markdown"):
            text = _read_text(path)
        elif media_type == DOCX_MEDIA:
            text = _docx_text(path)
        else:
            raise _Reject("FILE_TYPE")
        data = text.encode("utf-8")
        if len(data) > MAX_TEXT_BYTES:
            raise _Reject("OUTPUT_TOO_LARGE")
    except _Reject as rejected:
        sys.stdout.write(str(rejected))
        return WORKER_REJECTED
    sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(_worker(sys.argv))
