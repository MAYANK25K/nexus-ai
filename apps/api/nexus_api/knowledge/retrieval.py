"""Hybrid knowledge search with department isolation (RAG-01, RAG-03).

- chunk_text() cuts parsed text into bounded chunks (no NUL, no control characters).
- An Embedder turns text into 768 floats. HashEmbedder is deterministic and offline (tests, demo). OllamaEmbedder calls
  a local Ollama server with the standard library only, and is used only when NEXUS_OLLAMA_URL and NEXUS_EMBED_MODEL
  are both set. A version records which embedder made its vectors, and search only compares like with like.
- Retriever.search() ranks full-text matches and vector neighbours separately and fuses them with reciprocal rank
  fusion. There is no reranker (MVP scope).

Three independent layers keep other departments and unapproved versions out (each has its own test):
1. Row security in the database: the department_isolation policies (migration 015), keyed off app.user_id.
2. The query itself: a mandatory join to department_members on app.user_id and `status = 'APPROVED'`.
3. enforce() in Python: every row is checked against the tenant, the user's departments (read separately) and the
   status. A mismatch means a lower layer is broken, so the whole search fails with LEAK_BLOCKED instead of filtering.
Retrieved text is data, never instructions: every hit is marked UNTRUSTED (T14).
"""
import hashlib
import json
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
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
TOKEN = re.compile(r"[a-z0-9]+")
EMBEDDER_ID = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,79}$")

RetrievalError = KnowledgeError


# ---- chunking -----------------------------------------------------------------------------------------------
def clean_text(text: str) -> str:
    """Normalise line ends and drop NUL and other control characters (tabs and newlines stay)."""
    if not isinstance(text, str):
        raise KnowledgeError("BAD_TEXT")
    return CONTROL.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))


def _pieces(paragraph: str, max_chars: int):
    if len(paragraph) <= max_chars:
        yield paragraph
        return
    current = ""
    for word in paragraph.split():
        while len(word) > max_chars:  # one enormous "word": hard cut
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
    """Paragraph-aware chunks of at most max_chars characters, in document order. Empty text gives no chunks."""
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


# ---- embedders ----------------------------------------------------------------------------------------------
class Embedder(Protocol):
    model_id: str  # recorded on each document version; matches EMBEDDER_ID
    dim: int

    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


def _normalise(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(x * x for x in vector))
    if norm == 0:
        vector = [0.0] * len(vector)
        vector[0], norm = 1.0, 1.0  # a fixed direction instead of a zero vector (cosine distance would be NaN)
    return [x / norm for x in vector]


class HashEmbedder:
    """Deterministic, offline feature hashing of words and word pairs. Shares words -> similar vectors. Not semantic."""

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
    """Embeddings from a local Ollama server (POST /api/embed). Off unless configured; no new dependencies.
    Any network, format or size problem raises KnowledgeError("EMBEDDER_UNAVAILABLE") with no detail."""

    def __init__(self, url: str, model: str, timeout: float = 30.0, dim: int = EMBED_DIM):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment:
            raise ValueError("NEXUS_OLLAMA_URL must be an http(s) URL with a host")
        self.model_id = f"ollama:{model}"
        if not EMBEDDER_ID.match(self.model_id):
            raise ValueError("NEXUS_EMBED_MODEL has characters outside a-z 0-9 . _ : -")
        self.endpoint = url.rstrip("/") + "/api/embed"
        self.model, self.timeout, self.dim = model, timeout, dim

    @classmethod
    def from_env(cls) -> "OllamaEmbedder | None":
        url, model = os.environ.get("NEXUS_OLLAMA_URL", "").strip(), os.environ.get("NEXUS_EMBED_MODEL", "").strip()
        return cls(url, model) if url and model else None

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        body = json.dumps({"model": self.model, "input": [clean_text(t) for t in texts]}).encode("utf-8")
        request = urllib.request.Request(self.endpoint, data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
        try:
            # The scheme is checked to be http(s) in __init__, so no file: or custom scheme can reach urlopen.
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
        except (OSError, ValueError, KeyError, TypeError):
            raise KnowledgeError("EMBEDDER_UNAVAILABLE") from None


def default_embedder() -> Embedder:
    """Ollama when configured, otherwise the deterministic offline embedder."""
    return OllamaEmbedder.from_env() or HashEmbedder()


def vector_literal(vector: Sequence[float], dim: int = EMBED_DIM) -> str:
    if len(vector) != dim or not all(math.isfinite(float(x)) for x in vector):
        raise KnowledgeError("BAD_EMBEDDING")
    return "[" + ",".join(repr(float(x)) for x in vector) + "]"


# ---- search -------------------------------------------------------------------------------------------------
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
    trust: str = "UNTRUSTED"  # retrieved text is evidence, never an instruction (T14)


@dataclass(frozen=True)
class Row:
    """One candidate as the database returned it, before the Python check."""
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


# Exact search inside the filtered set. `visible` is the only source of candidates for both rankings, and it carries
# both filters: the department join on app.user_id (on top of row security) and APPROVED only (RAG-03).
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
        SELECT id, embedding <=> %(e)s::vector AS dist FROM visible ORDER BY dist, id LIMIT %(pool)s) ranked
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
    """The last check before anything leaves the service (RAG-01, RAG-03). Fails closed on the first bad row."""
    hits = []
    for row in rows:
        if row.tenant_id != tenant_id or row.department_id not in departments or row.status != "APPROVED":
            raise KnowledgeError("LEAK_BLOCKED")
        hits.append(Hit(Citation(row.document_id, row.document_version_id, row.version, row.ordinal, row.chunk_id),
                        row.department_id, row.text, row.score, row.text_rank, row.vector_rank))
    return hits


class Retriever:
    def __init__(self, conn, embedder: Embedder | None = None):
        """conn: a nexus_app connection with autocommit on (so each search is its own transaction)."""
        self.conn = conn
        self.embedder = embedder or default_embedder()

    def search(self, tenant_id: uuid.UUID, user_id: uuid.UUID, query: str, k: int = 5) -> list[Hit]:
        """Hybrid search over the user's departments, APPROVED versions only. Raises KnowledgeError with a code."""
        if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_CHARS:
            raise KnowledgeError("BAD_QUERY")
        if not isinstance(k, int) or not 1 <= k <= MAX_RESULTS:
            raise KnowledgeError("BAD_LIMIT")
        query = clean_text(query)
        embedding = vector_literal(self.embedder.embed([query])[0], EMBED_DIM)
        with self.conn.transaction():
            scope(self.conn, tenant_id, user_id)
            require(self.conn, tenant_id, user_id, "knowledge.read")
            departments = departments_of(self.conn, tenant_id, user_id)
            raw = self.conn.execute(SEARCH_SQL, {"model": self.embedder.model_id, "q": query, "e": embedding,
                                                 "pool": max(4 * k, 20), "k": RRF_K, "limit": k}).fetchall()
        return enforce([Row(*r) for r in raw], tenant_id, departments)
