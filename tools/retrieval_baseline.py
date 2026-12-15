"""Record one retrieval baseline (Phase 3 MVP): recall@k and MRR of the hybrid search on a tiny fixed corpus.

    python tools/retrieval_baseline.py [--out docs/release] [--date YYYY-MM-DD]

It creates a FRESH tenant (name "Retrieval baseline <time>"), three accounts with random throwaway passwords that are
never printed (two Org Admins to author and approve, one Employee to search), one department and the fixed corpus
below, every version approved by the second admin. Then it asks the fixed questions as the Employee through
Retriever.search (the same path as POST /knowledge/search) and writes retrieval_baseline_<date>.json to --out.

The numbers describe the embedder that was used (recorded in the file): the default offline word-hash embedder is not
semantic, so this is a reference point for later changes, not a quality claim and not a gate. The baseline tenant
stays in the database; it holds only this public test corpus.

Connects as nexus_auth (accounts) and nexus_app (knowledge): NEXUS_AUTH_PASSWORD, NEXUS_APP_PASSWORD, NEXUS_AUDIT_KEY.
"""
import argparse
import datetime
import json
import secrets
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

from db.conn import connect_app, load_env  # noqa: E402
from nexus_api.audit.chain import AuditKeys  # noqa: E402
from nexus_api.identity.service import IdentityService  # noqa: E402
from nexus_api.knowledge.documents import KnowledgeService  # noqa: E402
from nexus_api.knowledge.retrieval import Embedder, HashEmbedder, Retriever  # noqa: E402

KS = (1, 3, 5)
CORPUS = {
    "restart-payments": "Restarting payments-api in production. Check service.status first. Request service.restart "
                        "with an approval from a Manager. Verify the service is RUNNING afterwards.",
    "disk-full": "Disk full on a database host. Find the largest log files, rotate the logs and remove old archives. "
                 "Never delete database data files to free space.",
    "vpn-access": "VPN access problems. Ask the employee to reconnect the VPN client, check the certificate expiry "
                  "and reset the VPN profile if the tunnel still fails.",
    "password-reset": "Password reset for an employee account. Send the reset link from the identity portal; never "
                      "read a password over the phone. The link expires after thirty minutes.",
    "certificate-renewal": "TLS certificate renewal. Renew the certificate thirty days before expiry, deploy it to the "
                           "load balancer and confirm the new expiry date in the browser.",
    "backup-restore": "Restore a database backup. Decrypt the backup with the offline private key, restore into a "
                      "fresh database and run the restore drill checks before switching traffic.",
    "printer-queue": "Printer queue stuck. Clear the print spooler, restart the spooler service on the print server "
                     "and ask the user to send the job again.",
    "high-cpu": "High CPU on an application server. Find the busiest process, capture a thread dump and scale out "
                "before restarting anything in production.",
}
QUESTIONS = [
    ("q01", "how do I restart payments-api in production", {"restart-payments"}),
    ("q02", "database host disk is full", {"disk-full"}),
    ("q03", "employee cannot connect to the VPN", {"vpn-access"}),
    ("q04", "reset a forgotten password", {"password-reset"}),
    ("q05", "renew an expiring TLS certificate", {"certificate-renewal"}),
    ("q06", "restore the database from a backup", {"backup-restore"}),
    ("q07", "print jobs are stuck in the queue", {"printer-queue"}),
    ("q08", "application server CPU is very high", {"high-cpu"}),
    ("q09", "free space on a full disk by rotating logs", {"disk-full"}),
    ("q10", "certificate expiry on the load balancer", {"certificate-renewal"}),
    ("q11", "spooler service on the print server", {"printer-queue"}),
    ("q12", "who approves a production service restart", {"restart-payments"}),
    # Paraphrases with few shared words: these measure meaning, which the offline word-hash embedder cannot see.
    ("p01", "working from home I cannot reach the office network", {"vpn-access"}),
    ("p02", "storage exhausted on the db machine", {"disk-full"}),
    ("p03", "browser warns the site's security cert is out of date", {"certificate-renewal"}),
    ("p04", "the app box is overloaded and sluggish", {"high-cpu"}),
    ("p05", "I forgot how to sign in to my account", {"password-reset"}),
    ("p06", "bring the data back after we lost the server", {"backup-restore"}),
]


def first_relevant_rank(hits, relevant_docs: set) -> int | None:
    """Rank (1-based) of the first relevant DOCUMENT, counting each document once in hit order."""
    seen = []
    for hit in hits:
        doc = hit.citation.document_id
        if doc not in seen:
            seen.append(doc)
            if doc in relevant_docs:
                return len(seen)
    return None


def group_of(qid: str) -> str:
    """q.. questions share words with their answer; p.. questions are paraphrases."""
    return "paraphrase" if qid.startswith("p") else "keyword"


def metrics(ranks: list) -> dict:
    n = len(ranks)
    out = {f"recall_at_{k}": round(sum(1 for r in ranks if r is not None and r <= k) / n, 4) for k in KS}
    out["mrr"] = round(sum(1.0 / r for r in ranks if r is not None) / n, 4)
    return out


def _accounts(identity: IdentityService, tenant: uuid.UUID) -> tuple:
    ids = []
    for role in ("ORG_ADMIN", "ORG_ADMIN", "EMPLOYEE"):
        uid = identity.create_user(f"baseline-{uuid.uuid4().hex[:12]}@baseline.nexus.test", secrets.token_urlsafe(32))
        identity.add_member(tenant, uid, role)
        ids.append(uid)
    return tuple(ids)


def run_baseline(conn, keys: AuditKeys, identity: IdentityService, embedder: Embedder | None = None) -> dict:
    """Seed a fresh tenant, ask the questions, return the result (also the JSON written by main)."""
    embedder = embedder or HashEmbedder()
    stamp = datetime.datetime.now(datetime.timezone.utc)
    tenant = identity.create_tenant(f"Retrieval baseline {stamp:%Y%m%d%H%M%S}")
    author, approver, reader = _accounts(identity, tenant)
    svc = KnowledgeService(conn, keys, embedder)
    dept = svc.create_department(tenant, author, "Baseline")
    for uid in (author, approver, reader):
        svc.add_department_member(tenant, author, dept, uid)
    doc_of = {}
    for name, text in CORPUS.items():
        doc = svc.create_document(tenant, author, dept, name)
        svc.approve_version(tenant, approver, svc.add_version(tenant, author, doc, text))
        doc_of[name] = doc
    retriever = Retriever(conn, embedder)
    per_question, ranks = [], []
    for qid, question, relevant in QUESTIONS:
        hits = retriever.search(tenant, reader, question, k=max(KS))
        rank = first_relevant_rank(hits, {doc_of[r] for r in relevant})
        ranks.append(rank)
        per_question.append({"id": qid, "rank": rank})
    return {"date": stamp.date().isoformat(), "embedder": embedder.model_id, "search": "hybrid fts + vector, RRF k=60",
            "corpus_documents": len(CORPUS), "questions": len(QUESTIONS), "k": max(KS), **metrics(ranks),
            "by_group": {group: metrics([q["rank"] for q in per_question if group_of(q["id"]) == group])
                         for group in ("keyword", "paraphrase")},
            "per_question": per_question,
            "note": "Reference point on a tiny fixed corpus; not a quality claim. Offline word-hash embedder is "
                    "not semantic."}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Record a retrieval baseline (recall@k, MRR).")
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "release")
    parser.add_argument("--date", help="date in the file name (default: today, UTC)")
    args = parser.parse_args(argv)
    if args.date is not None:
        datetime.date.fromisoformat(args.date)  # refuses anything that is not a date (it becomes part of a path)
    load_env()
    with connect_app() as conn:
        conn.autocommit = True
        result = run_baseline(conn, AuditKeys.from_env(), IdentityService())
    date = args.date or result["date"]
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"retrieval_baseline_{date}.json"
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{path.name}: " + " ".join(f"{k}={result[k]}" for k in ("recall_at_1", "recall_at_3", "recall_at_5", "mrr")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
