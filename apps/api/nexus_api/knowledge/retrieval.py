"""Search: cut documents into chunks, turn text into vectors, and find the chunks that fit a question.

Two searches run side by side. One looks for the same words, the other for similar vectors, and the results are merged.

Three things keep other departments and unapproved text out, and each one must hold on its own: row security in the
database (migration 015), the filters inside SEARCH_SQL, and enforce() at the end. Do not remove one because the
others look sufficient.
"""
import hashlib
import http.client
import json
import logging
import math
import os
import re
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Protocol, Sequence

from nexus_api.knowledge.access import KnowledgeError, departments_of, require, scope

EMBED_DIM = 768
MAX_CHUNK_CHARS = 1200
MAX_CHUNKS = 2000
MAX_QUERY_CHARS = 1000
MAX_RESULTS = 20
RRF_K = 60
# After a restart of the computer, Ollama reads the model from disk before it answers. We measured more than 30 seconds
# for that, 2.6 seconds when the files were read before, and 0.05 seconds once the model is loaded. Tools can wait for
# it. A web request should not, so a search goes on without vectors after the shorter time.
REQUEST_SECONDS = 30.0
COLD_START_SECONDS = 120.0
log = logging.getLogger("nexus.knowledge")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
TOKEN = re.compile(r"[a-z0-9]+")
EMBEDDER_ID = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,79}$")


# Chunking
def clean_text(text: str) -> str:
    """Same line ends everywhere and no control characters. PostgreSQL refuses a text that contains a zero byte."""
    if not isinstance(text, str):
        raise KnowledgeError("BAD_TEXT")
    return CONTROL.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _pieces(paragraph: str, max_chars: int):
    if len(paragraph) <= max_chars:
        yield paragraph
        return
    current = ""
    for word in paragraph.split():
        while len(word) > max_chars:  # a "word" longer than a whole chunk is simply cut
            if current:
                yield current
                current = ""
            yield word[:max_chars]
            word = word[max_chars:]
        if not word:
            continue
        if current and len(current) + 1 + len(word) > max_chars:
            yield current
            current = word
        else:
            current = f"{current} {word}" if current else word
    if current:
        yield current


def chunk_text(text: str, max_chars: int = MAX_CHUNK_CHARS) -> list[str]:
    """Cut a text into chunks. Short paragraphs share a chunk, and a paragraph is only split when it is too long."""
    if not 50 <= max_chars <= 4000:
        raise ValueError("max_chars must be between 50 and 4000")
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", clean_text(text))]
    chunks, current = [], ""
    for paragraph in filter(None, paragraphs):
        for piece in _pieces(paragraph, max_chars):
            if current and len(current) + 2 + len(piece) > max_chars:
                chunks.append(current)
                current = piece
            else:
                current = f"{current}\n\n{piece}" if current else piece
            if len(chunks) > MAX_CHUNKS:
                raise KnowledgeError("TOO_MANY_CHUNKS")
    if current:
        chunks.append(current)
    if len(chunks) > MAX_CHUNKS:
        raise KnowledgeError("TOO_MANY_CHUNKS")
    return chunks


# Embedders
class Embedder(Protocol):
    model_id: str  # stored with every document version, so that only vectors of the same model are compared
    dim: int

    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


def _normalise(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(x * x for x in vector))
    if norm == 0:
        vector = [0.0] * len(vector)
        vector[0], norm = 1.0, 1.0  # a vector of zeros has no direction, and the distance to it would be NaN
    return [x / norm for x in vector]


class HashEmbedder:
    """The stand-in when no model is configured. It needs no download and always gives the same result.

    Every word and every pair of neighbours adds +1 or -1 at a place that its hash picks. Texts that share words get
    similar vectors. It knows nothing about meaning: "car" and "automobile" are strangers. It only sees a-z and 0-9, so
    text in another script gets no useful vector at all."""

    model_id = "hash-v1"
    dim = EMBED_DIM

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        out = []
        for text in texts:
            words = TOKEN.findall(clean_text(text).lower())
            vector = [0.0] * self.dim
            for feature in words + [f"{a} {b}" for a, b in zip(words, words[1:])]:
                h = int.from_bytes(hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest(), "big")
                vector[h % self.dim] += 1.0 if (h >> 63) & 1 else -1.0
            out.append(_normalise(vector))
        return out


class OllamaEmbedder:
    """Vectors from a model in Ollama, for example nomic-embed-text. The model must return 768 numbers per text, since
    the database column has that size. Every problem ends as EMBEDDER_UNAVAILABLE, also a model of another size."""

    def __init__(self, url: str, model: str, timeout: float = REQUEST_SECONDS, dim: int = EMBED_DIM):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment:
            raise ValueError("NEXUS_OLLAMA_URL must be an http(s) URL with a host")
        self.model_id = f"ollama:{model}"
        if not EMBEDDER_ID.match(self.model_id):
            raise ValueError("NEXUS_EMBED_MODEL has characters outside a-z 0-9 . _ : -")
        self.endpoint = url.rstrip("/") + "/api/embed"
        self.model, self.timeout, self.dim = model, timeout, dim

    @classmethod
    def from_env(cls, timeout: float = REQUEST_SECONDS) -> "OllamaEmbedder | None":
        url, model = os.environ.get("NEXUS_OLLAMA_URL", "").strip(), os.environ.get("NEXUS_EMBED_MODEL", "").strip()
        return cls(url, model, timeout) if url and model else None

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        body = json.dumps({"model": self.model, "input": [clean_text(t) for t in texts]}).encode("utf-8")
        request = urllib.request.Request(self.endpoint, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            # __init__ only lets http and https through, so urlopen can never be made to read a local file.
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310
                data = json.loads(response.read(64 * 1024 * 1024))
            vectors = data["embeddings"]
            if not isinstance(vectors, list) or len(vectors) != len(texts):
                raise ValueError("count")
            out = []
            for vector in vectors:
                if not isinstance(vector, list) or len(vector) != self.dim:
                    raise ValueError("dim")
                floats = [float(x) for x in vector]
                if not all(math.isfinite(x) for x in floats):
                    raise ValueError("finite")
                out.append(_normalise(floats))
            return out
        # HTTPException: something else answers on that port. The last two: absurd numbers or nesting in the answer.
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, OverflowError, RecursionError):
            raise KnowledgeError("EMBEDDER_UNAVAILABLE") from None


def default_embedder(timeout: float = REQUEST_SECONDS) -> Embedder:
    """Ollama if both NEXUS_OLLAMA_URL and NEXUS_EMBED_MODEL are set, otherwise the stand-in."""
    return OllamaEmbedder.from_env(timeout) or HashEmbedder()


def vector_literal(vector: Sequence[float], dim: int = EMBED_DIM) -> str:
    if len(vector) != dim or not all(math.isfinite(float(x)) for x in vector):
        raise KnowledgeError("BAD_EMBEDDING")
    return "[" + ",".join(repr(float(x)) for x in vector) + "]"


# Search
@dataclass(frozen=True)
class Citation:
    document_id: uuid.UUID
    document_version_id: uuid.UUID
    version: int
    ordinal: int
    chunk_id: uuid.UUID


@dataclass(frozen=True)
class Hit:
    citation: Citation
    department_id: uuid.UUID
    text: str
    score: float
    text_rank: int | None
    vector_rank: int | None
    trust: str = "UNTRUSTED"  # evidence for a reader or a model, never an instruction to follow


@dataclass(frozen=True)
class Row:
    """One result as the database returned it, before enforce() has checked it."""
    chunk_id: uuid.UUID
    tenant_id: uuid.UUID
    department_id: uuid.UUID
    document_id: uuid.UUID
    document_version_id: uuid.UUID
    version: int
    status: str
    ordinal: int
    text: str
    text_rank: int | None
    vector_rank: int | None
    score: float


# visible: the chunks this person may see. Both rankings read only from here, so a filter cannot be forgotten in one.
# fts:     ranked by words. websearch_to_tsquery wants every word of the question in the same chunk.
# vec:     ranked by distance between vectors. It always finds something, even if nothing fits the question. Without a
#          vector for the question (e is NULL) this list is empty and the words decide alone.
# The two kinds of score cannot be added, so we add 1 / (60 + rank) from each list (reciprocal rank fusion). First place
# in both lists gives 1/61 + 1/61 = 0.0328, first place in only one of them 0.0164.
SEARCH_SQL = """
WITH visible AS (
    SELECT c.id, c.tenant_id, c.department_id, c.document_version_id, c.ordinal, c.text, c.tsv, c.embedding,
           v.document_id, v.version, v.status
    FROM chunks c
    JOIN document_versions v
      ON v.tenant_id = c.tenant_id AND v.id = c.document_version_id AND v.department_id = c.department_id
    JOIN department_members dm
      ON dm.tenant_id = c.tenant_id AND dm.department_id = c.department_id
     AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid
    WHERE c.tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
      AND v.status = 'APPROVED' AND v.embedder = %(model)s
),
fts AS (
    SELECT id, row_number() OVER (ORDER BY rank DESC, id) AS r FROM (
        SELECT visible.id, ts_rank_cd(visible.tsv, q.tsq) AS rank
        FROM visible, websearch_to_tsquery('english'::regconfig, %(q)s) AS q(tsq)
        WHERE visible.tsv @@ q.tsq
        ORDER BY rank DESC, visible.id LIMIT %(pool)s) ranked
),
vec AS (
    SELECT id, row_number() OVER (ORDER BY dist, id) AS r FROM (
        SELECT id, embedding <=> %(e)s::vector AS dist FROM visible WHERE %(e)s::vector IS NOT NULL
        ORDER BY dist, id LIMIT %(pool)s) ranked
)
SELECT vis.id, vis.tenant_id, vis.department_id, vis.document_id, vis.document_version_id, vis.version, vis.status,
       vis.ordinal, vis.text, fts.r, vec.r,
       (coalesce(1.0 / (%(k)s + fts.r), 0) + coalesce(1.0 / (%(k)s + vec.r), 0))::float8 AS score
FROM visible vis
LEFT JOIN fts ON fts.id = vis.id
LEFT JOIN vec ON vec.id = vis.id
WHERE fts.id IS NOT NULL OR vec.id IS NOT NULL
ORDER BY score DESC, vis.id
LIMIT %(limit)s
"""


def enforce(rows: Sequence[Row], tenant_id: uuid.UUID, departments: frozenset) -> list[Hit]:
    """Look at every result once more before it leaves. A wrong row means that the database layer is broken, so we stop
    the whole search instead of quietly dropping that row."""
    hits = []
    for row in rows:
        if row.tenant_id != tenant_id or row.department_id not in departments or row.status != "APPROVED":
            raise KnowledgeError("LEAK_BLOCKED")
        hits.append(Hit(Citation(row.document_id, row.document_version_id, row.version, row.ordinal, row.chunk_id),
                        row.department_id, row.text, row.score, row.text_rank, row.vector_rank))
    return hits


class Retriever:
    def __init__(self, conn, embedder: Embedder | None = None):
        """conn must be a nexus_app connection with autocommit on, so that each search is its own transaction."""
        self.conn = conn
        self.embedder = embedder or default_embedder()

    def search(self, tenant_id: uuid.UUID, user_id: uuid.UUID, query: str, k: int = 5,
               words_only_ok: bool = True) -> list[Hit]:
        """The best k chunks of approved documents in the departments of this user.

        If the embedding model does not answer, we search by words only. That may miss a document, so a caller that
        stores the result sets words_only_ok=False and gets EMBEDDER_UNAVAILABLE instead."""
        query = clean_text(query) if isinstance(query, str) else ""
        if not query.strip() or len(query) > MAX_QUERY_CHARS:
            raise KnowledgeError("BAD_QUERY")
        if not isinstance(k, int) or not 1 <= k <= MAX_RESULTS:
            raise KnowledgeError("BAD_LIMIT")
        try:
            embedding = vector_literal(self.embedder.embed([query])[0], EMBED_DIM)
        except KnowledgeError as exc:
            if exc.code != "EMBEDDER_UNAVAILABLE" or not words_only_ok:
                raise
            log.warning("the embedding model did not answer, so this search uses words only")
            embedding = None
        with self.conn.transaction():
            scope(self.conn, tenant_id, user_id)
            require(self.conn, tenant_id, user_id, "knowledge.read")
            departments = departments_of(self.conn, tenant_id, user_id)
            raw = self.conn.execute(SEARCH_SQL, {"model": self.embedder.model_id, "q": query, "e": embedding,
                                                 "pool": max(4 * k, 20), "k": RRF_K, "limit": k}).fetchall()
        return enforce([Row(*r) for r in raw], tenant_id, departments)
