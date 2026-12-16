"""Search without a database: cutting text, both embedders, and the last check in Python."""
import json
import math
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from nexus_api.knowledge import retrieval
from nexus_api.knowledge.access import KnowledgeError
from nexus_api.knowledge.retrieval import (EMBED_DIM, SEARCH_SQL, HashEmbedder, OllamaEmbedder, Retriever, Row,
                                           chunk_text, clean_text, default_embedder, enforce, vector_literal)

T, OPS, FIN = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()


def row(tenant=T, dept=OPS, status="APPROVED"):
    return Row(uuid.uuid4(), tenant, dept, uuid.uuid4(), uuid.uuid4(), 1, status, 0, "text", 1, 1, 0.03)


def code_of(fn, *args, **kw):
    with pytest.raises(KnowledgeError) as exc:
        fn(*args, **kw)
    return exc.value.code


# Chunking
def test_chunks_are_bounded_ordered_and_clean():
    text = "Title\r\n\r\n" + "\n\n".join(f"Paragraph {i} " + "word " * 50 for i in range(30)) + "\x00\x07end"
    chunks = chunk_text(text, max_chars=400)
    assert len(chunks) > 5 and all(0 < len(c) <= 400 for c in chunks)
    assert chunks[0].startswith("Title") and chunks[-1].endswith("end")
    assert not any("\x00" in c or "\x07" in c or "\r" in c for c in chunks)
    assert chunk_text("x" * 1000, max_chars=300) == ["x" * 300] * 3 + ["x" * 100]  # an enormous word is cut
    assert chunk_text("  \n\n ") == []


def test_chunking_refuses_absurd_documents(monkeypatch):
    monkeypatch.setattr(retrieval, "MAX_CHUNKS", 3)
    assert code_of(chunk_text, "\n\n".join(["word " * 20] * 10), max_chars=60) == "TOO_MANY_CHUNKS"
    with pytest.raises(ValueError):
        chunk_text("x", max_chars=10)
    assert code_of(clean_text, b"bytes") == "BAD_TEXT"


# Embedders
def cosine(a, b):
    return sum(x * y for x, y in zip(a, b))


def test_hash_embedder_is_deterministic_normalised_and_word_sensitive():
    e = HashEmbedder()
    a, b, c, empty = e.embed(["restart payments-api in production", "Restart payments-api in PRODUCTION",
                              "quarterly ledger close", ""])
    assert len(a) == EMBED_DIM and a == b and math.isclose(math.sqrt(cosine(a, a)), 1.0)
    assert cosine(a, b) > cosine(a, c)
    assert math.isclose(math.sqrt(cosine(empty, empty)), 1.0)  # never a zero vector (NaN distance)
    assert e.model_id == "hash-v1"


def test_vector_literal_refuses_bad_vectors():
    assert vector_literal([0.5] * EMBED_DIM).startswith("[0.5,")
    assert code_of(vector_literal, [0.5] * 3) == "BAD_EMBEDDING"
    assert code_of(vector_literal, [float("nan")] * EMBED_DIM) == "BAD_EMBEDDING"


class FakeOllama(BaseHTTPRequestHandler):
    reply = None

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.seen = body
        data = json.dumps(FakeOllama.reply(body)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def ollama():
    server = HTTPServer(("127.0.0.1", 0), FakeOllama)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_ollama_embedder_uses_api_embed_and_checks_every_vector(ollama):
    FakeOllama.reply = lambda body: {"embeddings": [[3.0, 4.0] + [0.0] * (EMBED_DIM - 2) for _ in body["input"]]}
    e = OllamaEmbedder(ollama, "nomic-embed-text")
    out = e.embed(["a\x00b", "c"])
    assert FakeOllama.seen == {"model": "nomic-embed-text", "input": ["ab", "c"]}
    assert len(out) == 2 and out[0][:2] == [0.6, 0.8] and e.model_id == "ollama:nomic-embed-text"
    for bad in ({"embeddings": [[1.0] * 10]}, {"embeddings": []}, {"nope": 1}, {"embeddings": [["x"] * EMBED_DIM]}):
        FakeOllama.reply = lambda body, bad=bad: bad
        assert code_of(e.embed, ["a"]) == "EMBEDDER_UNAVAILABLE"
    assert code_of(OllamaEmbedder("http://127.0.0.1:9", "m", timeout=1).embed, ["a"]) == "EMBEDDER_UNAVAILABLE"


@pytest.mark.parametrize("answer", [b"220 mail.example.test ESMTP\r\n", b"",
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{\"embeddings\": [[1.0",
                                    b"HTTP/1.1 200 OK\r\n\r\n{\"embeddings\": [[1" + b"0" * 400 + b", 0" * (EMBED_DIM - 1) + b"]]}",
                                    b"HTTP/1.1 200 OK\r\n\r\n" + b"[" * 200_000])
def test_ollama_nonsense_answers_never_escape_as_another_error(ollama, monkeypatch, answer):
    monkeypatch.setattr(FakeOllama, "do_POST", lambda self: self.wfile.write(answer))
    assert code_of(OllamaEmbedder(ollama, "m", timeout=5).embed, ["a"]) == "EMBEDDER_UNAVAILABLE"


def test_ollama_that_is_too_slow_is_given_up(ollama):
    FakeOllama.reply = lambda body: time.sleep(1.5) or {"embeddings": [[1.0] * EMBED_DIM]}
    assert code_of(OllamaEmbedder(ollama, "m", timeout=0.3).embed, ["a"]) == "EMBEDDER_UNAVAILABLE"
    assert len(OllamaEmbedder(ollama, "m", timeout=10).embed(["a"])) == 1


def test_web_requests_wait_less_than_the_setup_tools(monkeypatch):
    monkeypatch.setenv("NEXUS_OLLAMA_URL", "http://127.0.0.1:11434")
    monkeypatch.setenv("NEXUS_EMBED_MODEL", "nomic-embed-text")
    assert default_embedder().timeout == 30 and default_embedder(retrieval.COLD_START_SECONDS).timeout == 120


def test_ollama_is_off_unless_configured_and_refuses_odd_urls(monkeypatch):
    monkeypatch.delenv("NEXUS_OLLAMA_URL", raising=False)
    monkeypatch.delenv("NEXUS_EMBED_MODEL", raising=False)
    assert OllamaEmbedder.from_env() is None and isinstance(default_embedder(), HashEmbedder)
    monkeypatch.setenv("NEXUS_OLLAMA_URL", "http://127.0.0.1:11434")
    assert OllamaEmbedder.from_env() is None  # the model is required too
    monkeypatch.setenv("NEXUS_EMBED_MODEL", "nomic-embed-text")
    assert isinstance(default_embedder(), OllamaEmbedder)
    for url in ("file:///etc/passwd", "ftp://host/x", "http://", "http://h/?q=1"):
        with pytest.raises(ValueError):
            OllamaEmbedder(url, "m")
    with pytest.raises(ValueError):
        OllamaEmbedder("http://h", "Bad Model!")


# The last check in Python
def test_rag01_enforce_fails_closed_on_another_department_or_tenant():
    good = row()
    hits = enforce([good], T, frozenset({OPS}))
    assert hits[0].citation.chunk_id == good.chunk_id and hits[0].trust == "UNTRUSTED"
    assert code_of(enforce, [good, row(dept=FIN)], T, frozenset({OPS})) == "LEAK_BLOCKED"
    assert code_of(enforce, [row(tenant=uuid.uuid4())], T, frozenset({OPS})) == "LEAK_BLOCKED"
    assert code_of(enforce, [good], T, frozenset()) == "LEAK_BLOCKED"


def test_rag03_enforce_fails_closed_on_an_unapproved_version():
    for status in ("DRAFT", "RETIRED"):
        assert code_of(enforce, [row(status=status)], T, frozenset({OPS})) == "LEAK_BLOCKED"


def test_search_sql_carries_both_filters_and_no_free_formatting():
    visible = SEARCH_SQL.split("fts AS")[0]
    assert "v.status = 'APPROVED'" in visible and "JOIN department_members dm" in visible
    assert "current_setting('app.user_id', true)" in visible and "{" not in SEARCH_SQL


def test_search_validates_input_before_touching_the_database():
    r = Retriever(conn=None, embedder=HashEmbedder())
    assert code_of(r.search, T, uuid.uuid4(), "") == "BAD_QUERY"
    assert code_of(r.search, T, uuid.uuid4(), "\x00 \x07") == "BAD_QUERY"  # nothing is left after cleaning
    assert code_of(r.search, T, uuid.uuid4(), "x" * 1001) == "BAD_QUERY"
    assert code_of(r.search, T, uuid.uuid4(), "ok", k=0) == "BAD_LIMIT"
    assert code_of(r.search, T, uuid.uuid4(), "ok", k=21) == "BAD_LIMIT"


def test_rag02_check_download_fails_closed_on_department_tenant_or_status():
    from nexus_api.knowledge.documents import check_download
    doc, ver = uuid.uuid4(), uuid.uuid4()

    def dl_row(tenant=T, dept=OPS, status="APPROVED"):
        return (doc, "runbook", dept, ver, 1, "0" * 64, "text", status, tenant)
    assert check_download(dl_row(), T, frozenset({OPS})).document_version_id == ver
    assert check_download(None, T, frozenset({OPS})) is None
    assert check_download(dl_row(dept=FIN), T, frozenset({OPS})) is None
    assert check_download(dl_row(tenant=uuid.uuid4()), T, frozenset({OPS})) is None
    for status in ("DRAFT", "RETIRED"):
        assert check_download(dl_row(status=status), T, frozenset({OPS})) is None
