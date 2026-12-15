"""The retrieval baseline tool runs on a real database and computes its numbers (not a quality threshold).

Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import json
import sys
from pathlib import Path

import pytest

from db.conn import connect_admin
from test_api_db import env  # noqa: F401  (fixture)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import retrieval_baseline as rb  # noqa: E402


class FakeHit:
    def __init__(self, doc):
        self.citation = type("C", (), {"document_id": doc})()


def test_rank_counts_each_document_once_and_metrics_follow_the_ranks():
    hits = [FakeHit("a"), FakeHit("a"), FakeHit("b"), FakeHit("c")]
    assert rb.first_relevant_rank(hits, {"b"}) == 2
    assert rb.first_relevant_rank(hits, {"z"}) is None
    m = rb.metrics([1, 2, None, 4])
    assert m == {"recall_at_1": 0.25, "recall_at_3": 0.5, "recall_at_5": 0.75, "mrr": round((1 + 0.5 + 0.25) / 4, 4)}


def test_baseline_runs_on_the_database_and_writes_a_dated_file(env, tmp_path):
    assert rb.main(["--out", str(tmp_path), "--date", "2026-01-02"]) == 0
    path = tmp_path / "retrieval_baseline_2026-01-02.json"
    result = json.loads(path.read_text(encoding="utf-8"))
    assert result["embedder"] == "hash-v1" and result["questions"] == len(rb.QUESTIONS) == len(result["per_question"])
    assert result["corpus_documents"] == len(rb.CORPUS)
    ranks = [q["rank"] for q in result["per_question"]]
    assert all(r is None or 1 <= r <= result["k"] for r in ranks)
    assert {k: result[k] for k in ("recall_at_1", "recall_at_3", "recall_at_5", "mrr")} == rb.metrics(ranks)
    assert 0 < result["recall_at_5"], "the search found something at all"
    assert set(result["by_group"]) == {"keyword", "paraphrase"}
    with connect_admin() as a:
        approved = a.execute("SELECT count(*) FROM app.document_versions v JOIN app.tenants t ON t.id = v.tenant_id "
                             "WHERE t.name LIKE 'Retrieval baseline %%' AND v.status = 'APPROVED'").fetchone()[0]
    assert approved >= len(rb.CORPUS)


def test_baseline_refuses_a_date_that_is_not_a_date(env, tmp_path):
    with pytest.raises(ValueError):
        rb.main(["--out", str(tmp_path), "--date", "../../evil"])
