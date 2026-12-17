"""Put the demo runbook into a department of a tenant, already approved.

    python tools/seed_runbook.py --tenant-id UUID --approver UUID [--department NAME] [--member UUID ...]

The approver must be an Org Admin of the tenant. A missing department is created, and the approver and every --member
join it. The runbook has no author, because this tool imports it, so the rule "nobody approves their own text" still
holds. Running it again changes nothing, unless NEXUS_EMBED_MODEL has changed. Search only finds text whose vectors
come from the current model, so then the runbook is stored again.
"""
import argparse
import hashlib
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

from db.conn import connect_app, load_env  # noqa: E402
from nexus_api.audit.chain import AuditKeys  # noqa: E402
from nexus_api.knowledge.access import KnowledgeError, scope  # noqa: E402
from nexus_api.knowledge.documents import KnowledgeService  # noqa: E402
from nexus_api.knowledge.retrieval import COLD_START_SECONDS, clean_text, default_embedder  # noqa: E402

DEFAULT_DEPARTMENT = "Platform Operations"
TITLE = "Runbook: Restarting payments-api in production"
RUNBOOK = """Restarting payments-api in production

When to use: payments-api in production reports DEGRADED (high error rate or failing health checks) and the
investigation found no data or dependency fault that a restart would hide.

Before the restart
1. Check the current state with the service.status tool for payments-api in PRODUCTION. Record the state in the incident.
2. Confirm that no deployment of payments-api is running.
3. Request the action service.restart for payments-api in PRODUCTION. A production restart is HIGH risk and needs an
approval from a Manager with recent MFA. Never restart without an approved request.

During the restart
4. After approval, the executor runs the restart once. Do not repeat it by hand; a second request needs a second approval.

After the restart
5. Verify with service.status that payments-api in PRODUCTION is RUNNING and healthy.
6. If it is still DEGRADED after one restart, do not restart again: escalate to the payments on-call engineer.
7. Close the incident with the evidence: status before, approval id, status after.
"""


def seed(conn, keys: AuditKeys, tenant_id: uuid.UUID, approver_id: uuid.UUID, department: str = DEFAULT_DEPARTMENT,
         members=(), service: KnowledgeService | None = None) -> dict:
    """Safe to run again. Returns the ids and whether a new version was created."""
    svc = service or KnowledgeService(conn, keys, default_embedder(COLD_START_SECONDS))
    with conn.transaction():
        scope(conn, tenant_id, approver_id)
        row = conn.execute("SELECT id FROM departments WHERE tenant_id = %s AND name = %s",
                           (tenant_id, department)).fetchone()
    dept = row[0] if row else svc.create_department(tenant_id, approver_id, department)
    for user in (approver_id, *members):
        svc.add_department_member(tenant_id, approver_id, dept, user)
    with conn.transaction():
        scope(conn, tenant_id, approver_id)
        row = conn.execute("SELECT id FROM documents WHERE tenant_id = %s AND department_id = %s AND title = %s",
                           (tenant_id, dept, TITLE)).fetchone()
        doc = row[0] if row else None
        current = None
        if doc:
            current = conn.execute("SELECT id FROM document_versions WHERE document_id = %s AND status = 'APPROVED' "
                                   "AND sha256 = %s AND embedder = %s",
                                   (doc, hashlib.sha256(clean_text(RUNBOOK).encode()).hexdigest(),
                                    svc.embedder.model_id)).fetchone()
    if current:
        return {"department_id": dept, "document_id": doc, "version_id": current[0], "created": False}
    if doc is None:
        doc = svc.create_document(tenant_id, approver_id, dept, TITLE)
    version = svc.add_version(tenant_id, None, doc, RUNBOOK, context_user=approver_id)
    svc.approve_version(tenant_id, approver_id, version)
    return {"department_id": dept, "document_id": doc, "version_id": version, "created": True}


def explain(code: str) -> str:
    """The code, and for a missing model also what to do about it."""
    if code != "EMBEDDER_UNAVAILABLE":
        return code
    return (f"{code}\nThe embedding model did not answer. Is Ollama running? Try: ollama list\n"
            "Is the model from NEXUS_EMBED_MODEL in that list? If not: ollama pull nomic-embed-text\n"
            "Then run the same command again. Or remove NEXUS_EMBED_MODEL from .env to work without a model.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Seed the approved payments-api restart runbook.")
    parser.add_argument("--tenant-id", type=uuid.UUID, required=True)
    parser.add_argument("--approver", type=uuid.UUID, required=True, help="user id of an ORG_ADMIN of the tenant")
    parser.add_argument("--department", default=DEFAULT_DEPARTMENT)
    parser.add_argument("--member", type=uuid.UUID, action="append", default=[], help="user id to add to the department")
    args = parser.parse_args(argv)
    load_env()
    with connect_app() as conn:
        conn.autocommit = True
        try:
            out = seed(conn, AuditKeys.from_env(), args.tenant_id, args.approver, args.department, args.member)
        except KnowledgeError as exc:
            print(f"seed refused: {explain(exc.code)}", file=sys.stderr)
            return 2
    print(" ".join(f"{k}={v}" for k, v in out.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
