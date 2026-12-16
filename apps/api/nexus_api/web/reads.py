"""Reads shared by the portals' JSON API (web/portals.py) and the plain HTML screens (web/screens.py).

Fixed statements only, run as nexus_app under forced row security with the tenant (and the user, for the department
predicate on chunks) set in the transaction.
"""
import os
from contextlib import contextmanager

from db.conn import connect
from nexus_api.audit import chain
from nexus_api.audit.chain import AuditKeys

SNIPPET_CHARS = 240
INCIDENT_TEXT = "SELECT title, description, created_at FROM incidents WHERE id = %s"
CITED = ("SELECT c.id, d.title, c.text FROM chunks c "
         "JOIN document_versions v ON v.tenant_id = c.tenant_id AND v.id = c.document_version_id "
         "JOIN documents d ON d.tenant_id = v.tenant_id AND d.id = v.document_id "
         "WHERE c.id = ANY(%s)")


@contextmanager
def tenant_tx(info, snapshot: bool = False):
    """snapshot=True: every statement sees the same moment, so a check cannot mistake a new event for a broken one."""
    with connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"]) as c:
        c.autocommit = True
        with c.transaction():
            if snapshot:
                c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            c.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.user_id', %s, true)",
                      (str(info.tenant_id), str(info.user_id)))
            yield c


def audit_keys(app) -> AuditKeys:
    if app.state.audit_keys is None:
        app.state.audit_keys = AuditKeys.from_env()
    return app.state.audit_keys


def cited(app, info, view) -> list[tuple]:
    """[(chunk id, document title or None, snippet or None)] in the order of the run. None: another department's
    runbook, so the id only and never its text. Showing runbook text is a read of knowledge, so it is audited with ids
    and counts only."""
    if not view.citations:
        return []
    with tenant_tx(info) as c:
        rows = c.execute(CITED, (list(view.citations),)).fetchall()
        chain.append(c, audit_keys(app), info.tenant_id, "CITATIONS_READ", actor_id=info.user_id,
                     target_type="workflow_run", target_id=view.run_id,
                     payload={"cited": len(view.citations), "shown": len(rows)})
    found = {r[0]: r for r in rows}
    out = []
    for cid in view.citations:
        row = found.get(cid)
        if row is None:
            out.append((cid, None, None))
        else:
            out.append((cid, row[1], row[2] if len(row[2]) <= SNIPPET_CHARS else row[2][:SNIPPET_CHARS] + "..."))
    return out
