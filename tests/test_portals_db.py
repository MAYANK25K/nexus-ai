"""Phase 6: the read API behind the React portals (decision D-38). AUTHZ-01, AUTHZ-03, AUD-07 on the Audit portal.

Who may open which route is proven by the route matrix in tests/test_api_db.py. Here: what each answer contains, and
above all what it must not contain. Real PostgreSQL needed; must run in CI (REQUIRE_DB=1).
"""
import json
import uuid

import pytest

from db.conn import connect
from nexus_api.audit.anchor import DirectoryAnchorStore, run_anchor
from nexus_api.audit.chain import AuditKeys
from nexus_api.audit.signing import AnchorSigner
from nexus_api.identity.service import IdentityError
from test_api_db import PASSWORD, env, signed_in  # noqa: F401  (env is a fixture)
from test_execution_db import anchor_healthy, queue  # noqa: F401  (fixtures)
from test_mfa_db import admin_sql
from test_screens_db import Screens

XSS = "<img src=x onerror=alert(1)>"


@pytest.fixture
def w(env, queue):  # noqa: F811
    world = Screens()
    world.queue = queue
    return world


def api(w, role, mfa=True, tenant=None):
    """A browser that uses the JSON API, as the portals do."""
    from test_api_db import Browser
    w.browser = lambda ip=None: Browser(w, "10.9.8.7")
    b, uid = signed_in(w, role, mfa=mfa, tenant=tenant)
    b.uid = uid
    return b


def report(b, title="Checkout fails", description="HTTP 503 since 10:00."):
    r = b.send("POST", "/incidents", {"title": title, "description": description})
    assert r.status_code == 201, r.text
    return r.json()["incident_id"]


def detail(b, iid):
    r = b.send("GET", f"/incidents/{iid}/detail")
    assert r.status_code == 200, r.text
    return r.json()


def requested(w):
    emp, op, mgr = api(w, "EMPLOYEE", mfa=False), api(w, "IT_OPERATOR"), api(w, "MANAGER")
    w.seed(op.uid, mgr.uid)
    iid = report(emp, title=XSS, description="line 1\nline 2 " + XSS)
    r = op.send("POST", f"/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    assert r.status_code == 200, r.text
    assert op.send("POST", f"/incidents/{iid}/request-action").status_code == 200
    return emp, op, mgr, iid


def test_portal_journey_shows_each_role_what_it_needs(w):
    emp, op, mgr, iid = requested(w)
    item = next(i for i in mgr.send("GET", "/incidents").json()["incidents"] if i["incident_id"] == iid)
    assert (item["state"], item["risk"], item["service"], item["requested_by"]) == \
        ("AWAITING_APPROVAL", "HIGH", "payments-api", op.email)
    d = detail(mgr, iid)
    assert d["title"] == XSS and d["reporter"] == emp.email, "text comes back as a plain string"
    a = d["approval"]
    assert (a["can_decide"], a["blocked_by"], a["requested_by"], a["decided_by"]) == (True, None, op.email, None)
    assert a["action"]["args"] == {"service": "payments-api", "environment": "PRODUCTION"}
    assert d["sources"] and all(s["title"] and s["text"] for s in d["sources"])
    blocked = detail(op, iid)["approval"]
    assert (blocked["can_decide"], blocked["blocked_by"]) == (False, "FORBIDDEN")

    r = mgr.send("POST", f"/incidents/{iid}/decision", {"approve": True, "action_hash": a["action_hash"]})
    assert r.status_code == 200, r.text
    assert w.worker().run_once().outcome == "SUCCEEDED"
    d = detail(op, iid)
    assert d["state"] == "VERIFIED" and d["approval"]["decided_by"] == mgr.email
    codes = [e["code"] for e in d["timeline"]]
    assert codes == ["INCIDENT_REPORTED", "WORKFLOW_ROUTED", "WORKFLOW_INVESTIGATED", "WORKFLOW_AWAITING_APPROVAL",
                     "WORKFLOW_EXECUTING", "EXECUTION_STARTED", "WORKFLOW_VERIFIED"]
    assert [e["at"] for e in d["timeline"]] == sorted(e["at"] for e in d["timeline"])
    assert all(set(e) == {"code", "at"} for e in d["timeline"]), "no payload and no actor"


def test_portal_requester_who_is_also_a_decider_is_told_why_not(w):
    op, colleague = api(w, "IT_OPERATOR"), api(w, "IT_OPERATOR")
    w.seed(op.uid, colleague.uid)
    w.server._state[("payments-api", "NONPROD")] = "DEGRADED"
    iid = report(op)
    r = op.send("POST", f"/incidents/{iid}/investigate", {"service": "payments-api", "environment": "NONPROD"})
    assert r.json()["recommendation"] == "RESTART", r.text
    assert op.send("POST", f"/incidents/{iid}/request-action").status_code == 200
    a = detail(op, iid)["approval"]
    assert (a["can_decide"], a["blocked_by"]) == (False, "SELF_APPROVAL")
    r = op.send("POST", f"/incidents/{iid}/decision", {"approve": True, "action_hash": a["action_hash"]})
    assert r.json() == {"code": "SELF_APPROVAL"}, "the server refuses too, whatever the portal shows"
    assert detail(colleague, iid)["approval"]["can_decide"] is True


def test_portal_employee_sees_only_own_incidents_and_only_the_state(w):
    emp, op, mgr, iid = requested(w)
    nosy = api(w, "EMPLOYEE", mfa=False)
    theirs = report(nosy, title="Printer")
    mine = emp.send("GET", "/incidents").json()
    assert [i["incident_id"] for i in mine["incidents"]] == [iid] and mine["everyone"] is False
    assert set(mine["incidents"][0]) == {"incident_id", "title", "incident_status", "state", "created_at", "updated_at"}
    assert set(detail(emp, iid)) == {"incident_id", "state", "incident_status", "title", "description", "created_at",
                                     "timeline"}
    r = emp.send("GET", f"/incidents/{theirs}/detail")
    assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
    for role in ("ORG_ADMIN", "AUDITOR"):  # they hold incident.read_own only
        assert api(w, role).send("GET", "/incidents").json()["incidents"] == []


def test_authz03_portal_reads_never_cross_the_organisation(w):
    _, _, _, iid = requested(w)
    other = w.svc.create_tenant("Beta")
    mgr_b, admin_b, aud_b = (api(w, r, tenant=other) for r in ("MANAGER", "ORG_ADMIN", "AUDITOR"))
    assert mgr_b.send("GET", "/incidents").json()["incidents"] == []
    assert mgr_b.send("GET", f"/incidents/{iid}/detail").status_code == 404
    assert {u["email"] for u in admin_b.send("GET", "/admin/users").json()["users"]} == \
        {mgr_b.email, admin_b.email, aud_b.email}
    events = aud_b.send("GET", "/audit/events?limit=200").json()["events"]
    assert events and iid not in json.dumps(events)
    assert aud_b.send("POST", "/audit/check").json()["events"] == aud_b.send("GET", "/audit/events").json()["total"] - 1
    _, stranger = w.user("EMPLOYEE")  # a member of the first organisation
    assert w.svc.emails_in(other, [stranger, mgr_b.uid]) == {mgr_b.uid: mgr_b.email}


def test_pending_requests_are_listed_before_fifty_newer_incidents(w):
    emp, _, mgr, iid = requested(w)
    with connect_admin_rows() as c:
        for n in range(55):
            new = uuid.uuid4()
            c.execute("INSERT INTO app.incidents (id, tenant_id, reporter_id, title, description) "
                      "VALUES (%s, %s, %s, %s, '')", (new, w.tenant, emp.uid, f"later {n}"))
            c.execute("INSERT INTO app.workflow_runs (id, tenant_id, incident_id) VALUES (%s, %s, %s)",
                      (uuid.uuid4(), w.tenant, new))
    rows = mgr.send("GET", "/incidents").json()["incidents"]
    assert len(rows) == 50 and rows[0]["incident_id"] == iid


def connect_admin_rows():
    from db.conn import connect_admin
    c = connect_admin()
    c.autocommit = True
    return c


def test_portal_citation_reads_are_audited_and_hidden_text_is_not_sent(w):
    emp, op, mgr, iid = requested(w)
    outsider = api(w, "MANAGER")  # same organisation, not in the runbook's department
    d = detail(outsider, iid)
    assert d["sources"] and all(s["title"] is None and s["text"] is None for s in d["sources"])
    with connect_admin_rows() as c:
        row = c.execute("SELECT payload FROM app.audit_events WHERE chain_id = %s AND action = 'CITATIONS_READ' "
                        "AND actor_id = %s", (w.tenant, outsider.uid)).fetchone()
    assert row[0] == {"cited": len(d["sources"]), "shown": 0}


def test_admin_people_list_shows_codes_resets_and_no_secrets(w):
    admin, mgr = api(w, "ORG_ADMIN"), api(w, "MANAGER")
    email, uid = w.user("EMPLOYEE")
    r = admin.send("POST", f"/admin/users/{mgr.uid}/mfa-reset")
    assert r.status_code == 202, r.text
    people = {u["email"]: u for u in admin.send("GET", "/admin/users").json()["users"]}
    assert people[admin.email]["you"] and people[admin.email]["mfa"]
    assert people[mgr.email]["reset_id"] == r.json()["reset_id"] and people[mgr.email]["reset_effective_at"]
    assert (people[email]["role"], people[email]["mfa"], people[email]["you"]) == ("EMPLOYEE", False, False)
    assert set(people[email]) == {"user_id", "email", "role", "status", "mfa", "reset_id", "reset_effective_at", "you"}
    with pytest.raises(IdentityError, match="FORBIDDEN"):
        w.svc.list_members(mgr.session)  # the service checks too, not only the route


# ---- Audit portal ---------------------------------------------------------------------------------------------
@pytest.fixture
def anchors(tmp_path, monkeypatch):
    """A signed anchor folder and the trust list for its key. Returns a function that writes one anchor now."""
    from Crypto.PublicKey import ECC
    signer = AnchorSigner.from_pem(ECC.generate(curve="ed25519").export_key(format="PEM").encode())
    (tmp_path / "anchors").mkdir()
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps({"version": 1, "keys": [signer.trust_entry()]}), encoding="utf-8")
    monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_DIR", str(tmp_path / "anchors"))
    monkeypatch.setenv("NEXUS_AUDIT_TRUST_LIST", str(trust))

    def write():
        import os
        with connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"]) as c:
            c.autocommit = True
            assert run_anchor(c, AuditKeys.from_env(), DirectoryAnchorStore.from_env(), None, signer=signer).ok
    write.fingerprint = signer.trust_entry()["fingerprint"]
    return write


def test_audit_record_pages_backwards_without_gaps(w):
    aud = api(w, "AUDITOR")
    for _ in range(3):
        report(aud)
    first = aud.send("GET", "/audit/events?limit=3").json()
    second = aud.send("GET", f"/audit/events?limit=3&before={first['events'][-1]['seq']}").json()
    seqs = [e["seq"] for e in first["events"] + second["events"]]
    assert seqs == list(range(first["total"], first["total"] - 6, -1))
    assert any(e["actor"] == aud.email for e in first["events"])
    for bad in ("limit=0", "limit=201", "before=0", "before=x"):
        assert aud.send("GET", f"/audit/events?{bad}").status_code == 422


def test_aud07_portal_check_finds_a_changed_event_and_says_what_is_anchored(w, anchors):
    aud = api(w, "AUDITOR")
    report(aud)
    anchors()
    r = aud.send("POST", "/audit/check").json()
    assert (r["chain_ok"], r["anchors"], r["findings"]) == (True, "OK", []), r
    assert r["last_anchored_seq"] == r["events"] and r["unanchored_events"] == 0
    assert r["key_fingerprints"] == [anchors.fingerprint] and r["last_anchor_at"]
    r = aud.send("POST", "/audit/check").json()
    assert r["chain_ok"] and r["unanchored_events"] == 1, "the check itself was recorded, and is not anchored yet"
    top = aud.send("GET", "/audit/events?limit=1").json()["events"][0]
    assert (top["action"], top["actor"]) == ("AUDIT_CHECKED", aud.email)

    admin_sql("ALTER TABLE app.audit_events DISABLE TRIGGER USER")
    try:
        admin_sql("UPDATE app.audit_events SET action = 'ROLE_CHANGED' WHERE chain_id = %s AND seq = 2", w.tenant)
        bad = aud.send("POST", "/audit/check").json()
    finally:
        admin_sql("DELETE FROM app.audit_events WHERE chain_id = %s", w.tenant)
        admin_sql("DELETE FROM app.audit_chain_heads WHERE chain_id = %s", w.tenant)
        admin_sql("ALTER TABLE app.audit_events ENABLE TRIGGER USER")
    assert bad["chain_ok"] is False and {"seq": 2, "code": "HASH_MISMATCH"} in bad["findings"]


def test_audit_check_never_claims_outside_proof_it_does_not_have(w, anchors, monkeypatch, tmp_path):
    aud = api(w, "AUDITOR")
    check = lambda: aud.send("POST", "/audit/check").json()  # noqa: E731
    r = check()
    assert (r["anchors"], r["last_anchored_seq"]) == ("NOT_ANCHORED", None)
    monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_DIR", str(tmp_path / "gone"))
    assert check()["anchors"] == "ANCHORS_UNREADABLE"
    monkeypatch.setenv("NEXUS_AUDIT_TRUST_LIST", "")
    r = check()
    assert (r["anchors"], r["key_fingerprints"], r["last_anchored_seq"]) == ("TRUST_LIST_UNREADABLE", [], None)


def test_me_names_the_person_and_the_organisation(w):
    b = api(w, "EMPLOYEE", mfa=False)
    me = b.send("GET", "/me").json()
    assert (me["email"], me["organisation"], me["simulated"]) == (b.email, "Acme", True)
    assert PASSWORD not in json.dumps(me)
