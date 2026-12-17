"""Upload checks and the separate parser, without a database.

The hostile files are built in memory. The parser tests start the real worker process.
"""
import io
import os
import struct
import sys
import time
import uuid
import zipfile

import pytest

from nexus_api.knowledge import intake
from nexus_api.knowledge.intake import IntakeRejected, validate_upload
from nexus_api.knowledge.parse import DOCX_MEDIA, MAX_TEXT_BYTES, parse_file
from nexus_api.knowledge.retrieval import chunk_text

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
DOC = f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{W}"><w:body>{{}}</w:body></w:document>'


def paragraph(text):
    return f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"


def make_zip(entries, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for item in entries:
            if isinstance(item, zipfile.ZipInfo):
                z.writestr(item, b"x")
            else:
                z.writestr(*item)
    return buf.getvalue()


def docx(body=None, extra=(), document=None):
    document = document if document is not None else DOC.format(body or paragraph("hello"))
    return make_zip([("[Content_Types].xml", "<Types/>"), ("word/document.xml", document), *extra])


def rejected(data, name="a.docx"):
    with pytest.raises(IntakeRejected) as err:
        validate_upload(data, name)
    return err.value.code


# Checking an upload
def test_file01_good_files_are_accepted_and_typed_from_bytes():
    assert validate_upload("héllo\nworld".encode(), "notes.txt").media_type == "text/plain"
    assert validate_upload(b"# Title", "runbook.md").media_type == "text/markdown"
    ok = validate_upload(docx(), "report.docx")
    assert ok.media_type == intake.DOCX_MEDIA and len(ok.sha256) == 64


def test_file01_the_client_name_cannot_change_the_detected_type():
    assert validate_upload(docx(), "x.txt").media_type == intake.DOCX_MEDIA  # a docx named .txt is still a docx
    assert rejected(b"MZ\x90\x00\x03" + b"\x00" * 60, "readme.txt") == "FILE_TYPE"  # a renamed exe
    assert rejected(b"\x7fELF\x02\x01\x01" + b"A" * 20, "notes.md") == "FILE_TYPE"
    assert rejected(b"\x89PNG\r\n\x1a\n" + b"A" * 20, "notes.txt") == "FILE_TYPE"
    assert rejected(b"#!/bin/sh\nrm -rf /\n", "notes.txt") == "FILE_TYPE"


def test_file01_pdf_is_detected_and_refused_for_now():
    assert rejected(b"%PDF-1.7\n%...", "a.txt") == "UNSUPPORTED_YET"


def test_file01_text_rules():
    assert rejected(b"abc\x00def", "a.txt") == "NUL_BYTE"
    assert rejected(b"caf\xe9", "a.txt") == "BAD_ENCODING"
    assert rejected("hi".encode("utf-16"), "a.txt") in ("NUL_BYTE", "BAD_ENCODING")
    assert rejected(b"", "a.txt") == "EMPTY"
    assert rejected(b"7z\xbc\xaf\x27\x1c" + b"0" * 30, "a.txt") == "FILE_TYPE"


def test_file01_oversize_is_refused(monkeypatch):
    monkeypatch.setattr(intake, "MAX_UPLOAD_BYTES", 100)
    assert rejected(b"a" * 101, "a.txt") == "FILE_TOO_LARGE"
    assert validate_upload(b"a" * 100, "a.txt").size == 100
    assert intake.MAX_UPLOAD_BYTES == 100


def test_file01_default_limit_is_20_mib():
    assert intake.MAX_UPLOAD_BYTES == 20 * 1024 * 1024


@pytest.mark.parametrize("name", ["../evil.xml", "word/../../evil.xml", "/etc/passwd", "C:/evil.xml",
                                  "c:evil.xml", "\\evil.xml"])
def test_file01_path_tricks_in_zip_entries(name):
    assert rejected(docx(extra=[(name, "x")])) == "PATH_TRICK"


@pytest.mark.skipif(os.sep == "\\", reason="zipfile rewrites backslashes to slashes when reading on Windows; runs in CI")
def test_file01_backslash_names_are_refused():
    info = zipfile.ZipInfo("placeholder")
    info.filename = "word\\evil.xml"
    assert rejected(docx(extra=[info])) == "PATH_TRICK"


def test_file01_ratio_checks_each_work_alone():
    # one big bomb entry next to incompressible padding: only the per-entry ratio can see it
    entry_only = docx(extra=[("word/pad.bin", os.urandom(2 * 1024 * 1024)), ("word/z.bin", b"\x00" * (5 * 1024 * 1024))])
    assert rejected(entry_only) == "ARCHIVE_BOMB"
    # many small entries, each under the per-entry floor: only the whole-archive ratio can see it
    total_only = docx(extra=[(f"word/z{i}.bin", b"\x00" * (900 * 1024)) for i in range(8)])
    assert rejected(total_only) == "ARCHIVE_BOMB"


def test_file01_symlink_entry():
    link = zipfile.ZipInfo("word/link")
    link.create_system = 3
    link.external_attr = (0o120777 << 16)
    assert rejected(docx(extra=[link])) == "PATH_TRICK"


def test_file01_duplicate_entry_names():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", DOC.format(paragraph("a")))
        with pytest.warns(UserWarning):
            z.writestr("word/document.xml", DOC.format(paragraph("b")))
    assert rejected(buf.getvalue()) == "PATH_TRICK"


def test_file01_zip_bomb_by_ratio():
    bomb = docx(extra=[("word/media/big.bin", b"\x00" * (50 * 1024 * 1024))])
    assert len(bomb) < 200 * 1024
    assert rejected(bomb) == "ARCHIVE_BOMB"


def test_file01_zip_bomb_by_total_size(monkeypatch):
    monkeypatch.setattr(intake, "MAX_UNCOMPRESSED_BYTES", 1000)
    assert rejected(docx(extra=[("word/a.xml", os.urandom(600)), ("word/b.xml", os.urandom(600))])) == "ARCHIVE_BOMB"


def test_file01_too_many_entries(monkeypatch):
    monkeypatch.setattr(intake, "MAX_ZIP_ENTRIES", 5)
    assert rejected(docx(extra=[(f"word/{i}.xml", "<a/>") for i in range(10)])) == "TOO_MANY_ENTRIES"


def test_file01_nested_archives():
    inner = make_zip([("a.txt", "hi")])
    assert rejected(docx(extra=[("word/embeddings/x.bin", inner)])) == "NESTED_ARCHIVE"  # by content
    assert rejected(docx(extra=[("word/embeddings/x.zip", "plain")])) == "NESTED_ARCHIVE"  # by name


def test_file01_encrypted_entry():
    data = bytearray(docx())
    # set the "encrypted" general-purpose flag bit in every local and central header
    for sig, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = 0
        while (at := data.find(sig, at)) != -1:
            flags = struct.unpack_from("<H", data, at + offset)[0] | 1
            struct.pack_into("<H", data, at + offset, flags)
            at += 4
    assert rejected(bytes(data)) == "ENCRYPTED"


def test_file01_zip_that_is_not_a_docx_or_is_broken():
    assert rejected(make_zip([("a.txt", "hi")])) == "FILE_TYPE"
    assert rejected(b"PK\x03\x04" + b"garbage" * 10) == "BAD_ARCHIVE"


def test_file01_damaged_docx_is_refused_and_not_a_server_error():
    broken = bytearray(docx())
    at = broken.find(b"word/document.xml") + len("word/document.xml")
    broken[at:at + 6] = b"\xff" * 6  # the compressed data itself is nonsense
    assert rejected(bytes(broken)) == "BAD_ARCHIVE"
    future = bytearray(docx())
    struct.pack_into("<H", future, future.find(b"PK\x01\x02") + 6, 99)  # claims to need ZIP version 9.9
    assert rejected(bytes(future)) == "BAD_ARCHIVE"


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_file01_only_the_compression_that_word_uses(method):
    data = make_zip([("[Content_Types].xml", "<Types/>"), ("word/document.xml", DOC.format(paragraph("hello")), method)])
    assert rejected(data) == "BAD_ARCHIVE"


def test_file01_filenames_are_sanitised():
    assert intake.sanitize_filename("../../etc/passwd") == "passwd"
    assert intake.sanitize_filename("C:\\Users\\x\\a b<>.docx") == "a_b__.docx"
    assert intake.sanitize_filename("..hidden") == "hidden"
    assert intake.sanitize_filename("") == "upload" and intake.sanitize_filename(None) == "upload"
    assert len(intake.sanitize_filename("a" * 500)) == intake.MAX_NAME_LENGTH
    assert intake.sanitize_filename("evil\x00\r\n.txt") == "evil___.txt"


def test_file01_storage_name_is_a_random_id_never_user_input(tmp_path):
    fid = uuid.uuid4()
    path = intake.write_quarantined(tmp_path, fid, b"data")
    assert path.parent == tmp_path and path.name == f"{fid}.quarantine" and path.read_bytes() == b"data"
    with pytest.raises(FileExistsError):
        intake.write_quarantined(tmp_path, fid, b"again")  # never overwrites
    with pytest.raises(TypeError):
        intake.storage_path(tmp_path, "../../x")


def test_file01_upload_dir_fails_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("NEXUS_UPLOAD_DIR", raising=False)
    with pytest.raises(intake.UploadConfigError):
        intake.upload_dir()
    monkeypatch.setenv("NEXUS_UPLOAD_DIR", str(tmp_path / "missing"))
    with pytest.raises(intake.UploadConfigError):
        intake.upload_dir()
    monkeypatch.setenv("NEXUS_UPLOAD_DIR", str(tmp_path))
    assert intake.upload_dir() == tmp_path


# Reading a file in a separate process
def stored(tmp_path, data):
    path = tmp_path / f"{uuid.uuid4()}.quarantine"
    path.write_bytes(data)
    return path


def test_file02_text_and_docx_parse_in_a_subprocess(tmp_path):
    assert parse_file(stored(tmp_path, "héllo\nworld".encode()), "text/plain").text == "héllo\nworld"
    body = paragraph("First") + "<w:p><w:r><w:t>Se</w:t></w:r><w:r><w:tab/><w:t>cond</w:t></w:r></w:p>"
    result = parse_file(stored(tmp_path, docx(body)), DOCX_MEDIA)
    assert result.ok and result.text == "First\n\nSe\tcond"


def test_file02_text_box_is_read_once(tmp_path):
    box = f"<w:r><w:pict><w:txbxContent>{paragraph('in the box')}</w:txbxContent></w:pict></w:r>"
    body = f"<w:p><w:r><w:t>before </w:t></w:r>{box}<w:r><w:t>after</w:t></w:r></w:p>"
    assert parse_file(stored(tmp_path, docx(body)), DOCX_MEDIA).text == "before after\n\nin the box"


def test_file02_paragraphs_inside_paragraphs_do_not_multiply_the_text(tmp_path):
    body = "<w:p>" * 100 + "<w:r><w:t>" + "x" * 100_000 + "</w:t></w:r>" + "</w:p>" * 100
    result = parse_file(stored(tmp_path, docx(body)), DOCX_MEDIA)  # once per level would be 10 MB, over the limit
    assert result.ok and result.text.count("x") == 100_000


def test_file02_word_paragraphs_are_not_cut_in_the_middle(tmp_path):
    sentence = "Step {} of the runbook ends with a full stop."
    text = parse_file(stored(tmp_path, docx("".join(paragraph(sentence.format(i)) for i in range(80)))), DOCX_MEDIA).text
    chunks = chunk_text(text)
    assert len(chunks) > 1 and all(c.startswith("Step ") and c.endswith("stop.") for c in chunks)


def test_file02_hanging_parser_times_out_and_is_killed(tmp_path):
    hang = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
    started = time.monotonic()
    result = parse_file(stored(tmp_path, b"x"), "text/plain", timeout=1, command=hang)
    assert (result.ok, result.code) == (False, "PARSE_TIMEOUT")
    assert time.monotonic() - started < 15


@pytest.mark.parametrize("program", ["raise SystemExit(1)", "import os; os._exit(139)", "1/0",
                                     "import sys; sys.stdout.write('partial'); raise SystemExit(7)"])
def test_file02_crash_or_nonzero_exit_is_a_failure(tmp_path, program):
    result = parse_file(stored(tmp_path, b"x"), "text/plain", command=[sys.executable, "-I", "-c", program])
    assert (result.ok, result.code, result.text) == (False, "PARSE_CRASH", "")


def test_file02_missing_program_is_a_failure(tmp_path):
    result = parse_file(stored(tmp_path, b"x"), "text/plain", command=[str(tmp_path / "no-such-program")])
    assert (result.ok, result.code) == (False, "PARSE_CRASH")


def test_file02_oversized_output_is_refused(tmp_path):
    flood = f"import sys; sys.stdout.write('a' * {MAX_TEXT_BYTES + 10})"
    result = parse_file(stored(tmp_path, b"x"), "text/plain", command=[sys.executable, "-I", "-c", flood])
    assert (result.ok, result.code, result.text) == (False, "OUTPUT_TOO_LARGE", "")


def test_file02_exit_zero_with_invalid_utf8_is_a_failure(tmp_path):
    prog = "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"
    assert parse_file(stored(tmp_path, b"x"), "text/plain", command=[sys.executable, "-I", "-c", prog]).code == "PARSE_CRASH"


def test_file02_worker_runs_isolated(tmp_path, monkeypatch):
    (tmp_path / "zipfile.py").write_text("raise SystemExit(0)")  # would replace the real module if PYTHONPATH counted
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    assert parse_file(stored(tmp_path, docx()), DOCX_MEDIA).text == "hello"


def test_file02_worker_gets_no_passwords_or_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("NEXUS_AUDIT_KEY", "not-for-the-parser")
    monkeypatch.setenv("POSTGRES_PASSWORD", "not-for-the-parser")
    prog = "import os; print(*(n for n in os.environ if n.upper().startswith(('NEXUS_', 'POSTGRES_'))), len(os.environ) > 0)"
    result = parse_file(stored(tmp_path, b"x"), "text/plain", command=[sys.executable, "-I", "-c", prog])
    assert result.ok and result.text.strip() == "True"


@pytest.mark.parametrize("xml, code", [
    ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]><w:document xmlns:w="%s">'
     '<w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>' % W, "XML_DOCTYPE"),
    ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
     '<w:document xmlns:w="%s"><w:body><w:p><w:r><w:t>&b;</w:t></w:r></w:p></w:body></w:document>' % W, "XML_DOCTYPE"),
    ('<?xml version="1.0"?><!doctype d><w:document xmlns:w="%s"/>' % W, "XML_DOCTYPE"),
    ('<?xml version="1.0"?><w:document xmlns:w="%s"><w:body></w:document>' % W, "XML_INVALID"),
    ('<?xml version="1.0" encoding="UTF-16"?><w:document xmlns:w="%s"/>' % W, "XML_ENCODING"),
])
def test_file02_docx_xml_attacks_are_rejected_before_parsing(tmp_path, xml, code):
    result = parse_file(stored(tmp_path, docx(document=xml)), DOCX_MEDIA)
    assert (result.ok, result.code, result.text) == (False, code, "")


def test_file02_utf16_xml_cannot_hide_a_doctype(tmp_path):
    xml = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE d [<!ENTITY x "y">]><w:document xmlns:w="%s"/>' % W)
    result = parse_file(stored(tmp_path, docx(document=xml.encode("utf-16"))), DOCX_MEDIA)
    assert (result.ok, result.code) == (False, "XML_ENCODING")


def test_file02_worker_refuses_what_intake_would_have_refused(tmp_path):
    assert parse_file(stored(tmp_path, b"a\x00b"), "text/plain").code == "NUL_BYTE"
    assert parse_file(stored(tmp_path, b"\xff\xfe"), "text/plain").code == "BAD_ENCODING"
    assert parse_file(stored(tmp_path, b"hi"), "application/pdf").code == "FILE_TYPE"
    assert parse_file(stored(tmp_path, b"not a zip"), DOCX_MEDIA).code == "BAD_ARCHIVE"


def test_file02_bare_entity_declaration_is_refused_as_doctype_class(tmp_path):
    xml = '<?xml version="1.0"?><!ENTITY x "y"><w:document xmlns:w="%s"/>' % W
    assert parse_file(stored(tmp_path, docx(document=xml)), DOCX_MEDIA).code == "XML_DOCTYPE"


def test_file02_utf16_without_bom_cannot_hide_a_doctype(tmp_path):
    xml = '<?xml version="1.0" encoding="UTF-16LE"?><!DOCTYPE d [<!ENTITY x "y">]><w:document xmlns:w="%s"/>' % W
    result = parse_file(stored(tmp_path, docx(document=xml.encode("utf-16-le"))), DOCX_MEDIA)
    assert (result.ok, result.code) == (False, "XML_ENCODING")


def test_file02_default_command_starts_an_isolated_interpreter(tmp_path, monkeypatch):
    from nexus_api.knowledge import parse as parse_mod
    seen = {}
    real = parse_mod.subprocess.Popen

    def spy(args, **kw):
        seen["args"], seen["shell"] = args, kw.get("shell")
        return real(args, **kw)

    monkeypatch.setattr(parse_mod.subprocess, "Popen", spy)
    assert parse_file(stored(tmp_path, b"hi"), "text/plain").ok
    assert seen["args"][:2] == [sys.executable, "-I"] and seen["shell"] is False
