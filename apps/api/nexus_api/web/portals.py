"""JSON routes that the React website reads from: the incident list and detail, the service list, the people list for
the Org Admin and the audit record for the Auditor. Changes still go through the older routes; the only write here is
the audit check, which just records that it ran.

Two rules to keep when you add a route: give it exactly one policy(...), and think about what an Employee must not see.
An Employee gets their own incidents and the state only, never the findings, the people or the proposed action.
"""
import os
import uuid
from datetime import datetime, timezone

from fastapi import Depends, Query, Request

from nexus_api.approvals.service import DECIDE_PERMISSION
from nexus_api.audit import chain
from nexus_api.audit.signing import AnchorKeyError, fingerprint, load_trust_list
from nexus_api.audit.verifier import read_anchor_dir, verify_against_anchors
from nexus_api.identity import permissions
from nexus_api.web.reads import INCIDENT_TEXT, audit_keys, cited, tenant_tx
from nexus_api.web.security import SESSION_COOKIE

# Incidents that wait for a decision come first, so an old one cannot fall off the end of the 50 rows.
LIST = ("SELECT i.id, i.title, i.status, r.state, i.created_at, r.updated_at, i.reporter_id, r.service, r.environment, "
        "r.recommendation, a.risk, a.created_at, a.expires_at, a.requested_by, a.status "
        "FROM incidents i JOIN workflow_runs r ON r.tenant_id = i.tenant_id AND r.incident_id = i.id "
        "LEFT JOIN approval_requests a ON a.tenant_id = r.tenant_id AND a.id = r.approval_id "
        "WHERE %s::uuid IS NULL OR i.reporter_id = %s "
        "ORDER BY (r.state = 'AWAITING_APPROVAL') DESC, i.created_at DESC, i.id LIMIT 50")
APPROVAL = ("SELECT requested_by, created_at, decided_by, decided_at, expires_at <= now() FROM approval_requests "
            "WHERE id = %s")
# The only audit events an incident page may show: the code and the time. Never the payload or who did it.
TIMELINE_ACTIONS = ("INCIDENT_REPORTED", "WORKFLOW_ROUTED", "WORKFLOW_INVESTIGATED", "WORKFLOW_AWAITING_APPROVAL",
                    "WORKFLOW_EXECUTING", "EXECUTION_STARTED", "WORKFLOW_VERIFIED", "WORKFLOW_FAILED",
                    "WORKFLOW_UNKNOWN", "WORKFLOW_REJECTED", "WORKFLOW_EXPIRED", "WORKFLOW_STOPPED")
TIMELINE = ("SELECT action, occurred_at FROM audit_events WHERE chain_id = %s AND target_id = ANY(%s) "
            "AND action = ANY(%s) ORDER BY seq LIMIT 50")
RECORD = ("SELECT seq, occurred_at, actor_id, action, target_type, target_id, payload, event_hash FROM audit_events "
          "WHERE chain_id = %s AND (%s::bigint IS NULL OR seq < %s) ORDER BY seq DESC LIMIT %s")
MAX_FINDINGS = 20  # the check lists at most this many problems; finding_count still has the full number


def _iso(value) -> str | None:
    return value.astimezone(timezone.utc).isoformat() if isinstance(value, datetime) else None


def _str(value) -> str | None:
    return None if value is None else str(value)


def register(app, policy, *, run_json, full_view):
    def raw_of(request: Request) -> str:
        return request.cookies[SESSION_COOKIE]

    @app.get("/incidents")
    def incidents(info=Depends(policy("incident.read_own"))):
        everyone = full_view(info)
        own = None if everyone else info.user_id
        with tenant_tx(info) as c:
            rows = c.execute(LIST, (own, own)).fetchall()
        people = app.state.svc.emails_in(info.tenant_id, {r[6] for r in rows} | {r[13] for r in rows}) if everyone else {}
        out = []
        for r in rows:
            item = {"incident_id": str(r[0]), "title": r[1], "incident_status": r[2], "state": r[3],
                    "created_at": _iso(r[4]), "updated_at": _iso(r[5])}
            if everyone:
                item.update({"reporter": people.get(r[6]), "service": r[7], "environment": r[8],
                             "recommendation": r[9], "risk": r[10], "requested_at": _iso(r[11]),
                             "expires_at": _iso(r[12]), "requested_by": people.get(r[13]), "approval_status": r[14]})
            out.append(item)
        return {"incidents": out, "everyone": everyone}

    @app.get("/incidents/{incident_id}/detail")
    def incident_detail(incident_id: uuid.UUID, request: Request, info=Depends(policy("incident.read_own"))):
        # status() is the access check. Another company's incident, or another employee's, looks like a missing one.
        view = app.state.workflow.status(raw_of(request), incident_id)
        full = full_view(info)
        targets = [t for t in (view.incident_id, view.run_id, view.approval_id, view.execution_id) if t]
        with tenant_tx(info) as c:
            title, description, created = c.execute(INCIDENT_TEXT, (view.incident_id,)).fetchone()
            events = c.execute(TIMELINE, (info.tenant_id, targets, list(TIMELINE_ACTIONS))).fetchall()
            approval = c.execute(APPROVAL, (view.approval_id,)).fetchone() if full and view.approval_id else None
        out = {**run_json(view, full), "title": title, "description": description, "created_at": _iso(created),
               "timeline": [{"code": e[0], "at": _iso(e[1])} for e in events]}
        if not full:
            return out
        ids = {view.reporter_id} | (set(approval[0:1]) | {approval[2]} if approval else set())
        people = app.state.svc.emails_in(info.tenant_id, ids)
        out["reporter"] = people.get(view.reporter_id)
        out["sources"] = [{"id": str(i), "title": t, "text": s} for i, t, s in cited(app, info, view)]
        if approval:
            requested_by, requested_at, decided_by, decided_at, expired = approval
            # Tells the page why the buttons are off. The approvals service checks it all again on the real decision.
            block = None
            if DECIDE_PERMISSION[view.environment] not in permissions.ROLE_PERMISSIONS.get(info.role, ()):
                block = "FORBIDDEN"
            elif requested_by == info.user_id:
                block = "SELF_APPROVAL"
            elif view.approval_status != "PENDING":
                block = "NOT_PENDING"
            elif expired:
                block = "EXPIRED"
            out["approval"].update({"requested_by": people.get(requested_by), "requested_at": _iso(requested_at),
                                    "decided_by": people.get(decided_by), "decided_at": _iso(decided_at),
                                    "can_decide": block is None, "blocked_by": block})
        return out

    @app.get("/services")
    def services(_=Depends(policy("incident.investigate"))):
        return {"simulated": True,
                "targets": [{"service": s, "environment": e} for s, e in app.state.mcp_server.targets()]}

    # Org Admin
    @app.get("/admin/users")
    def users(request: Request, _=Depends(policy("user.manage"))):
        return {"users": [{**m, "user_id": str(m["user_id"]), "reset_id": _str(m["reset_id"]),
                           "reset_effective_at": _iso(m["reset_effective_at"])}
                          for m in app.state.svc.list_members(raw_of(request))]}

    # Auditor
    @app.get("/audit/events")
    def audit_events(before: int | None = Query(default=None, ge=1), limit: int = Query(default=50, ge=1, le=200),
                     info=Depends(policy("audit.read"))):
        with tenant_tx(info) as c:
            rows = c.execute(RECORD, (info.tenant_id, before, before, limit)).fetchall()
            last = c.execute("SELECT last_seq FROM audit_chain_heads WHERE chain_id = %s", (info.tenant_id,)).fetchone()
        people = app.state.svc.emails_in(info.tenant_id, {r[2] for r in rows})
        return {"total": last[0] if last else 0, "events": [
            {"seq": r[0], "at": _iso(r[1]), "actor": people.get(r[2]), "actor_id": _str(r[2]), "action": r[3],
             "target_type": r[4], "target_id": _str(r[5]), "payload": r[6], "event_hash": r[7]} for r in rows]}

    @app.post("/audit/check")
    def audit_check(info=Depends(policy("audit.read"))):
        """Rebuild this company's audit chain and compare it with the signed copies kept outside the database. If it
        could not look (no trust list, no anchor folder), `anchors` says why instead of saying everything is fine."""
        keys = audit_keys(app)
        anchors, records, rejected, trusted = "OK", [], [], {}
        try:
            trusted = load_trust_list(os.environ.get("NEXUS_AUDIT_TRUST_LIST") or "")
            records, rejected = read_anchor_dir(os.environ.get("NEXUS_AUDIT_ANCHOR_DIR") or "no-anchor-folder-set")
        except AnchorKeyError as exc:
            anchors = exc.code
        except OSError:
            anchors = "ANCHORS_UNREADABLE"
        # One snapshot, so an event written while we check is not mistaken for a broken one.
        with tenant_tx(info, snapshot=True) as c:
            report = verify_against_anchors(c, records, trusted, keys, info.tenant_id, rejected)
        mine = next((s for s in report.chains if s.chain_id == info.tenant_id), None)
        # Every check leaves a mark in the chain, so it shows who looked and when.
        with tenant_tx(info) as c:
            chain.append(c, keys, info.tenant_id, "AUDIT_CHECKED", actor_id=info.user_id,
                         payload={"findings": len(report.findings), "anchors": report.trusted_anchors})
        if anchors == "OK" and (mine is None or mine.last_anchored_seq is None):
            # The files could be read but none of them covers this company yet.
            anchors = "NOT_ANCHORED"
        return {"checked_at": _iso(datetime.now(timezone.utc)), "events": mine.events if mine else 0,
                "chain_ok": not report.findings, "anchors": anchors,
                "findings": [{"seq": f.seq, "code": f.code} for f in report.findings[:MAX_FINDINGS]],
                "finding_count": len(report.findings),
                "last_anchored_seq": mine.last_anchored_seq if mine else None,
                "unanchored_events": mine.unanchored_events if mine else 0,
                "last_anchor_at": _iso(report.last_anchor), "rejected_anchors": len(report.rejected),
                "key_fingerprints": [fingerprint(k.export_key(format="raw")) for k in trusted.values()]}
