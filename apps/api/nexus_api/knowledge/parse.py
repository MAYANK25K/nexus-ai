"""Turn an uploaded file into plain text, in a separate process.

Parsers are where hostile files do their damage. So the web server never parses: parse_file() starts this same file as
a second Python program, gives it a time limit and reads only its output. If that program hangs, crashes or prints too
much, the upload simply failed and the file stays in quarantine.

This limits the damage, but it is not a real sandbox: the worker runs under the same user account as the server. Use
only the standard library here. The worker cannot import our own modules, because `python -I` ignores PYTHONPATH.
"""
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass

MAX_TEXT_BYTES = 5 * 1024 * 1024  # limit for the text we get out of a file
MAX_XML_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT = 20.0
WORKER_REJECTED = 3  # exit status for "I refuse this file"; the reason is then on stdout as a short code
CODE = re.compile(r"^[A-Z0-9_]{1,40}$")
W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
DOCX_MEDIA = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


@dataclass(frozen=True)
class ParseResult:
    ok: bool
    code: str  # OK, PARSE_TIMEOUT, PARSE_CRASH, OUTPUT_TOO_LARGE, or the reason the worker gave
    text: str = ""


def parse_file(path, media_type: str, *, timeout: float = DEFAULT_TIMEOUT, command=None) -> ParseResult:
    """Read one quarantined file in a separate process. Tests pass `command` to start a program that hangs or crashes
    instead of the real worker."""
    prefix = list(command) if command else [sys.executable, "-I", __file__]
    # The worker handles hostile files and needs no password, so it does not get our settings.
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith(("NEXUS_", "POSTGRES_"))}
    # The output goes to a file, not a pipe: a full pipe would block the worker and look like a hang.
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.Popen(prefix + [media_type, str(path)], stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.DEVNULL, shell=False, env=env)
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


# From here on: the worker, which runs in the separate process.

class _Reject(Exception):
    pass


def _limit_resources() -> None:
    try:
        import resource
    except ImportError:  # Windows has no such limits, so the timeout in parse_file() is all we have there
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
    import xml.etree.ElementTree as ET  # noqa: PLC0415  (only the worker needs it)
    if b"\x00" in xml or xml.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise _Reject("XML_ENCODING")  # in UTF-16 the search for DOCTYPE below would find nothing
    try:
        text = xml.decode("utf-8")
    except UnicodeDecodeError:
        raise _Reject("XML_ENCODING") from None
    declared = re.match(r"^﻿?\s*<\?xml[^>]*?encoding\s*=\s*[\"']([^\"']+)[\"']", text)
    if declared and declared.group(1).lower().replace("_", "-") not in ("utf-8", "utf8"):
        raise _Reject("XML_ENCODING")
    # A DOCTYPE can define entities: one kind reads local files, another grows a few bytes into gigabytes. Word never
    # writes one, so any file that has it is refused.
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise _Reject("XML_DOCTYPE")
    try:
        # Safe here, because DOCTYPE and ENTITY were refused above.
        return ET.fromstring(text.encode("utf-8"))  # nosec B314
    except ET.ParseError:
        raise _Reject("XML_INVALID") from None


def _own_nodes(node):
    """Everything in a paragraph except paragraphs inside it, such as a text box. Those get their own turn. Counting
    them again on every level let a file of 1 KB with 300 levels fill 300 MB of memory."""
    for child in node:
        if child.tag != W_NS + "p":
            yield child
            yield from _own_nodes(child)


def _docx_text(path: str) -> str:
    import zipfile  # noqa: PLC0415  (only the worker needs it)
    try:
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("word/document.xml")
            if info.file_size > MAX_XML_BYTES:
                raise _Reject("XML_TOO_LARGE")
            with archive.open(info) as entry:
                xml = entry.read(MAX_XML_BYTES + 1)  # the size in the archive can be a lie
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
        for node in _own_nodes(para):
            if node.tag == W_NS + "t":
                parts.append(node.text or "")
            elif node.tag in (W_NS + "tab",):
                parts.append("\t")
            elif node.tag in (W_NS + "br", W_NS + "cr"):
                parts.append("\n")
        paragraphs.append("".join(parts))
    return "\n\n".join(paragraphs)  # a blank line is how chunk_text() recognises a paragraph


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
