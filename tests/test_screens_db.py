"""Phase 6 MVP: the plain HTML screens over HTTP (decision D-34). WEB-01 on forms, WEB-02, WEB-03 on pages, AUTHZ-01.

Each role's journey runs end to end through the pages (sign in, MFA, report, investigate, request, decide, follow);
the execution worker step is called directly, as in tests/test_slice_db.py. Every HTML answer is checked by
`Pages._keep`: the page security headers, nothing that could run (no script, style or frame element, no on*
attribute, no javascript: or data: URL) and the accessibility basics (lang, one h1, headings in order, a label for
every input, every aria-describedby pointing at an element).

Real PostgreSQL needed. Skipped on a laptop without the database; must run in CI (REQUIRE_DB=1).
"""
import base64
import re
import secrets
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from db.conn import connect_app
from nexus_api.audit.chain import AuditKeys
from nexus_api.execution.executor import SimulatedRestartExecutor
from nexus_api.execution.worker import ExecutionWorker
from nexus_api.identity.mfa import totp
from nexus_api.tools.simulated_mcp import SimulatedMcpServer
from nexus_api.web.app import create_app
from nexus_api.web.security import (
    MAX_FORM_BYTES, PAGE_CSP, PAGE_HEADERS, SECURITY_HEADERS, SESSION_COOKIE, WebSettings,
)
from test_api_db import GOLDEN_ROUTES, ORIGIN, PASSWORD, World, code_of, env  # noqa: F401  (env is a fixture)
from test_approvals_db import chain_ok
from test_execution_db import anchor_healthy, queue  # noqa: F401  (fixtures)
from test_mfa_db import admin_sql


sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import seed_runbook  # noqa: E402

PAYLOADS = [
    "<script>alert('x1')</script>",
    "\"><img src=x onerror=alert('x2')>",
    "javascript:alert('x3')",
    "</textarea><script>alert('x4')</script>",
    "' onmouseover='alert(5)' x='",
    "<a href=\"javascript:alert('x6')\">click</a>",
    "<svg onload=alert('x7')>",
    "<style>body{display:none}</style>",
]
PAYLOAD = " ".join(PAYLOADS)[:115]  # one line that fits the 120-character title
# The reviewed page policy (D-34), written out here so a change to the constant fails this test.
EXPECTED_PAGE_CSP = ("default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; "
                     "base-uri 'none'")
FORM_POSTS = sorted(path for (method, path) in GOLDEN_ROUTES if method == "POST" and path.startswith("/ui/"))


# ---- what every page must satisfy ---------------------------------------------------------------------------
class PageAudit(HTMLParser):
    FORBIDDEN_TAGS = {"script", "style", "iframe", "frame", "object", "embed", "img", "svg", "math", "base", "applet"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.problems, self.ids, self.label_for, self.controls, self.described, self.headings = [], set(), set(), [], [], []
        self.lang = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in self.FORBIDDEN_TAGS:
            self.problems.append(f"element <{tag}>")
        if tag == "meta" and "http-equiv" in a:
            self.problems.append("meta http-equiv")
        if tag == "link" and (a.get("rel"), a.get("href")) != ("stylesheet", "/ui/static/app.css"):
            self.problems.append(f"link {a}")
        for name, value in attrs:
            if name.startswith("on") or name in ("style", "srcdoc", "formaction"):
                self.problems.append(f"attribute {name}")
            if name in ("href", "src", "action") and value and \
                    re.sub(r"\s", "", value).lower().startswith(("javascript:", "data:", "vbscript:")):
                self.problems.append(f"url {value}")
            if name in ("href", "action") and value and not value.startswith(("/ui/", "#")):
                self.problems.append(f"foreign url {value}")
        if tag == "html":
            self.lang = a.get("lang")
        if "id" in a:
            if a["id"] in self.ids:
                self.problems.append(f"duplicate id {a['id']}")
            self.ids.add(a["id"])
        if tag == "label" and a.get("for"):
            self.label_for.add(a["for"])
        if tag in ("input", "select", "textarea") and a.get("type") != "hidden":
            self.controls.append(a.get("id"))
        if a.get("aria-describedby"):
            self.described.extend(a["aria-describedby"].split())
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))

    def check(self) -> list[str]:
        out = list(self.problems)
        if self.lang != "en":
            out.append("html lang")
        out += [f"input without label: {c}" for c in self.controls if c is None or c not in self.label_for]
        out += [f"aria-describedby to nothing: {d}" for d in self.described if d not in self.ids]
        if self.headings.count(1) != 1 or not self.headings or self.headings[0] != 1:
            out.append(f"h1 {self.headings}")
        out += [f"heading jump {a}->{b}" for a, b in zip(self.headings, self.headings[1:]) if b > a + 1]
        return out


def audit_page(text: str) -> list[str]:
    p = PageAudit()
    p.feed(text)
    p.close()
    return p.check()


class Pages:
    """A browser that uses the HTML screens only: forms, the hidden CSRF field, the Origin header, redirects."""

    def __init__(self, world, ip):
        self.w, self.csrf, self.secret = world, None, None
        self.c = TestClient(world.app, base_url="https://testserver", client=(ip, 40000), headers={"Origin": ORIGIN})
        self.seen = []

    def _keep(self, r):
        for resp in [*r.history, r]:
            for name, value in PAGE_HEADERS.items():
                assert resp.headers.get(name) == value, (resp.request.url, name)
        if r.headers.get("content-type", "").startswith("text/html"):
            problems = audit_page(r.text)
            assert not problems, (r.request.url, problems)
            found = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', r.text)
            if found:
                self.csrf = found.group(1)
            self.seen.append(r)
        return r

    def get(self, path, **kw):
        return self._keep(self.c.get(path, **kw))

    def post(self, path, data=None, csrf=True, headers=None, **kw):
        data = dict(data or {})
        if csrf and self.csrf:
            data.setdefault("csrf_token", self.csrf)
        return self._keep(self.c.post(path, data=data, headers=headers, **kw))

    @property
    def session(self):
        return self.c.cookies.get(SESSION_COOKIE)

    def code(self):
        self.w.clock.t += 30  # each code works once: the next one is from a newer step
        return totp(self.secret, self.w.clock.step())


class Screens(World):
    def __init__(self):
        super().__init__()
        self.server = SimulatedMcpServer()
        self.app = create_app(WebSettings(origin=ORIGIN, csrf_key=secrets.token_bytes(32), environment="ci"),
                              svc=self.svc, mcp_server=self.server)

    def pages(self):
        return Pages(self, f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250)}")

    def seed(self, *members):
        _, admin = self.user("ORG_ADMIN")
        with connect_app() as c:
            c.autocommit = True
            return seed_runbook.seed(c, AuditKeys.from_env(), self.tenant, admin, members=members)

    def worker(self):
        return ExecutionWorker(self.queue, self.app.state.workflow._approvals,
                               SimulatedRestartExecutor(self.server, timeout_seconds=5), "screens-w1", lease_seconds=30)


@pytest.fixture
def w(env, queue):  # noqa: F811
    world = Screens()
    world.queue = queue
    return world


def sign_in(w, role, mfa=True):
    """A new account of `role` signed in through the pages; with mfa, its authenticator is set up there too."""
    email, uid = w.user(role)
    p = w.pages()
    p.email, p.uid = email, uid
    r = p.post("/ui/login", {"email": email, "password": PASSWORD})
    assert r.status_code == 200 and r.url.path == "/ui/mfa", r.text
    if mfa:
        assert "Set up an authenticator" in r.text
        r = p.post("/ui/mfa/enroll")
        assert r.status_code == 200, r.text
        b32 = re.search(r'id="secret">([A-Z2-7 ]+)<', r.text).group(1).replace(" ", "")
        p.secret = base64.b32decode(b32 + "=" * (-len(b32) % 8))
        before = p.session
        r = p.post("/ui/mfa/enroll/confirm", {"code": p.code()})
        assert r.status_code == 200 and "Recovery codes" in r.text, r.text
        assert p.session != before and w.svc.validate(before) is None, "the session rotates (SESS-01)"
    return p


def incident_id(r) -> str:
    return re.fullmatch(r"/ui/incidents/([0-9a-f-]{36})", r.url.path).group(1)


def state_on(r) -> str:
    return re.search(r'<dd id="state">([A-Z_]+)</dd>', r.text).group(1)


def action_hash(r) -> str:
    return re.search(r'name="action_hash" value="([0-9a-f]{64})"', r.text).group(1)


def report(p, title="Checkout fails", description="HTTP 503 since 10:00."):
    r = p.post("/ui/incidents", {"title": title, "description": description})
    assert r.status_code == 200 and r.history and r.history[0].status_code == 303, r.text
    return incident_id(r), r


# ---- the three journeys, end to end ----------------------------------------------------------------------------
def test_screens_employee_operator_manager_journey_to_a_verified_restart(w):
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    op = sign_in(w, "IT_OPERATOR")
    mgr = sign_in(w, "MANAGER")
    w.seed(op.uid, mgr.uid)

    # Employee: home, report, see the state only
    home = emp.get("/ui/")
    assert home.status_code == 200 and "Report an incident" in home.text and "Pending decisions" not in home.text
    assert emp.get("/ui/incidents/new").status_code == 200
    iid, r = report(emp)
    assert state_on(r) == "REPORTED" and "Checkout fails" in r.text and "Investigate" not in r.text
    assert "Citations" not in r.text and "Action hash" not in r.text, "the reporter sees the state only"
    assert iid in emp.get("/ui/incidents").text

    # IT Operator: verify the sign-in code, list, investigate, request
    r = op.post("/ui/mfa", {"code": op.code()})
    assert r.url.path == "/ui/" and "Your sign-in code is verified" in r.text
    assert iid in op.get("/ui/incidents").text
    r = op.get(f"/ui/incidents/{iid}")
    assert "<h2>Investigate</h2>" in r.text
    r = op.post(f"/ui/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    assert r.status_code == 200 and state_on(r) == "INVESTIGATED", r.text
    assert "DEGRADED" in r.text and "RESTART" in r.text and seed_runbook.TITLE in r.text, "citation with its source"
    r = op.post(f"/ui/incidents/{iid}/request-action")
    assert state_on(r) == "AWAITING_APPROVAL"

    # Manager: the pending decision shows the action plainly; a decision needs a NEW code every time
    r = mgr.get("/ui/approvals")
    for text in ("service.restart", "payments-api", "PRODUCTION", "HIGH", seed_runbook.TITLE):
        assert text in r.text, text
    h = action_hash(r)
    r = mgr.post(f"/ui/incidents/{iid}/decision", {"code": "000000" if mgr.code() != "000000" else "111111",
                                                     "action_hash": h, "decision": "approve"})
    assert r.status_code == 400 and code_of(r) is None and "MFA_INVALID" in r.text
    assert 'aria-invalid="true"' in r.text and f'id="d-{iid}-code-error"' in r.text, "the error is tied to the field"
    r = mgr.post(f"/ui/incidents/{iid}/decision", {"code": mgr.code(), "action_hash": "0" * 64, "decision": "approve"})
    assert r.status_code == 409 and "HASH_MISMATCH" in r.text
    before = mgr.session
    r = mgr.post(f"/ui/incidents/{iid}/decision", {"code": mgr.code(), "action_hash": h, "decision": "approve"})
    assert r.status_code == 200 and state_on(r) == "EXECUTING", r.text
    assert mgr.session != before and w.svc.validate(before) is None, "the code rotated the session"
    assert "Nothing is waiting for a decision" in mgr.get("/ui/approvals").text

    done = w.worker().run_once()
    assert (done.outcome, done.code) == ("SUCCEEDED", "VERIFIED")
    r = emp.get(f"/ui/incidents/{iid}")
    assert state_on(r) == "VERIFIED" and "CLOSED" in r.text
    assert w.server.restart_count("payments-api", "PRODUCTION") == 1
    assert chain_ok(w.tenant)

    # sign out: the session is gone and the pages answer 401 with a sign-in link
    r = emp.post("/ui/logout")
    assert r.url.path == "/ui/login"
    r = emp.get("/ui/")
    assert (r.status_code, code_of(r)) == (401, "SESSION_INVALID") and 'href="/ui/login"' in r.text


def test_screens_manager_rejects_and_nothing_runs(w):
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    op, mgr = sign_in(w, "IT_OPERATOR"), sign_in(w, "MANAGER")
    w.seed(op.uid, mgr.uid)
    iid, _ = report(emp)
    op.post("/ui/mfa", {"code": op.code()})
    op.post(f"/ui/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    r = op.post(f"/ui/incidents/{iid}/request-action")
    # the requester cannot decide a production restart, from any page
    r = op.post(f"/ui/incidents/{iid}/decision", {"code": op.code(), "action_hash": action_hash(r), "decision": "approve"})
    assert r.status_code == 403 and "FORBIDDEN" in r.text and state_on(r) == "AWAITING_APPROVAL"
    r = mgr.get(f"/ui/incidents/{iid}")
    r = mgr.post(f"/ui/incidents/{iid}/decision", {"code": mgr.code(), "action_hash": action_hash(r), "decision": "reject"})
    assert state_on(r) == "REJECTED"
    assert w.worker().run_once() is None and w.server.restart_count("payments-api", "PRODUCTION") == 0


def test_screens_sign_in_mfa_verify_tenant_choice_and_errors(w):
    p = sign_in(w, "MANAGER")
    p.post("/ui/logout")
    r = p.post("/ui/login", {"email": p.email, "password": "wrong password!!"})
    assert r.status_code == 401 and "INVALID_CREDENTIALS" in r.text and 'aria-invalid="true"' in r.text
    r = p.post("/ui/login", {"email": p.email, "password": PASSWORD})
    assert r.url.path == "/ui/mfa" and "Verify your sign-in" in r.text
    r = p.get("/ui/approvals")
    assert r.status_code == 200, "incident.read needs no MFA; deciding does"
    r = p.post("/ui/mfa", {"code": "12345x"})
    assert r.status_code == 400 and "MFA_INVALID" in r.text and 'id="mfa-code-error"' in r.text
    r = p.post("/ui/mfa", {"code": p.code()})
    assert r.url.path == "/ui/" and "verified" in r.text
    r = p.post("/ui/mfa/enroll")
    assert r.status_code == 409 and "MFA_ALREADY_ENROLLED" in r.text

    email, uid = w.user("EMPLOYEE")
    other = w.svc.create_tenant("Other")
    w.svc.add_member(other, uid, "AUDITOR")
    q = w.pages()
    r = q.post("/ui/login", {"email": email, "password": PASSWORD})
    assert r.status_code == 400 and "TENANT_REQUIRED" in r.text and str(other) in r.text and q.session is None
    r = q.post("/ui/login", {"email": email, "password": PASSWORD, "tenant_id": str(other)})
    assert r.url.path == "/ui/mfa" and q.session is not None
    assert q.get("/ui/").text.count("AUDITOR") == 1


def test_screens_mfa_codes_are_rate_limited_on_the_page(w):
    p = sign_in(w, "MANAGER")
    for _ in range(5):
        assert "MFA_INVALID" in p.post("/ui/mfa", {"code": "000000"}).text
    r = p.post("/ui/mfa", {"code": p.code()})
    assert (r.status_code, code_of(r)) == (429, "RATE_LIMITED") and int(r.headers["Retry-After"]) > 0


# ---- WEB-02: payloads render inert -------------------------------------------------------------------------
def test_web02_incident_text_is_escaped_on_every_page_that_shows_it(w):
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    op = sign_in(w, "IT_OPERATOR")
    mgr = sign_in(w, "MANAGER")
    w.seed(op.uid, mgr.uid)
    description = "\n".join(PAYLOADS)
    iid, r = report(emp, PAYLOAD, description)
    assert admin_sql("SELECT title, description FROM app.incidents WHERE id = %s", iid).fetchone() == \
        (PAYLOAD, description), "stored as given"
    op.post("/ui/mfa", {"code": op.code()})
    op.post(f"/ui/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    op.post(f"/ui/incidents/{iid}/request-action")
    pages = [r, emp.get(f"/ui/incidents/{iid}"), emp.get("/ui/incidents"), op.get("/ui/incidents"),
             op.get(f"/ui/incidents/{iid}"), mgr.get("/ui/approvals"), mgr.get(f"/ui/incidents/{iid}")]
    for page in pages:
        for payload in PAYLOADS:
            assert payload not in page.text, (page.request.url, payload)
        assert "&lt;script&gt;alert(&#x27;x1&#x27;)&lt;/script&gt;" in page.text, page.request.url
        assert not audit_page(page.text)
    assert "&lt;/textarea&gt;&lt;script&gt;" in pages[1].text


def test_web02_rejected_input_is_shown_back_escaped_in_the_form(w):
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    long_title = PAYLOAD + "x" * 10  # over 120 characters: refused, and shown back in the form
    r = emp.post("/ui/incidents", {"title": long_title, "description": "</textarea><script>alert('d')</script>"})
    assert r.status_code == 400 and "INPUT_INVALID" in r.text
    assert long_title not in r.text and "</textarea><script>" not in r.text
    assert 'value="&lt;script&gt;alert(&#x27;x1&#x27;)' in r.text and "&lt;/textarea&gt;&lt;script&gt;" in r.text
    assert 'aria-describedby="report-title-hint report-title-error"' in r.text
    assert admin_sql("SELECT count(*) FROM app.incidents WHERE tenant_id = %s", w.tenant).fetchone()[0] == 0
    q = w.pages()
    r = q.post("/ui/login", {"email": PAYLOADS[1], "password": "x"})
    assert r.status_code == 401 and PAYLOADS[1] not in r.text and 'value="&quot;&gt;&lt;img' in r.text


def test_web02_runbook_text_in_citations_and_tool_errors_render_inert(w, monkeypatch):
    evil_title = "Runbook <script>alert('t')</script>"
    monkeypatch.setattr(seed_runbook, "TITLE", evil_title)
    monkeypatch.setattr(seed_runbook, "RUNBOOK", "<img src=x onerror=alert('cite')> <script>alert('c')</script> "
                        + seed_runbook.RUNBOOK)
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    op = sign_in(w, "IT_OPERATOR")
    outsider = sign_in(w, "MANAGER")  # not in the runbook's department
    w.seed(op.uid)
    iid, _ = report(emp)
    op.post("/ui/mfa", {"code": op.code()})
    r = op.post(f"/ui/incidents/{iid}/investigate", {"service": "<script>alert(1)</script>", "environment": "PRODUCTION"})
    assert r.status_code == 400 and "TOOL_ARGS_INVALID" in r.text and "<script>alert(1)" not in r.text
    r = op.post(f"/ui/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    assert state_on(r) == "INVESTIGATED"
    assert "&lt;img src=x onerror=alert(&#x27;cite&#x27;)&gt;" in r.text and "<img" not in r.text
    assert "Runbook &lt;script&gt;" in r.text and evil_title not in r.text
    # a Manager outside the department sees that a source exists, never its text (RAG-02 on the page)
    r = outsider.get(f"/ui/incidents/{iid}")
    assert "you may not read this source" in r.text and "onerror" not in r.text and "Runbook" not in r.text
    reads = admin_sql("SELECT count(*) FROM app.audit_events WHERE chain_id = %s AND action = 'CITATIONS_READ'",
                      w.tenant).fetchone()[0]
    assert reads >= 2 and chain_ok(w.tenant)


# ---- WEB-01: CSRF token and Origin on every form POST --------------------------------------------------------
def concrete(path, iid):
    return path.replace("{incident_id}", iid)


def test_web01_every_page_form_needs_the_token_and_the_origin(w):
    p = sign_in(w, "IT_OPERATOR")
    other = sign_in(w, "IT_OPERATOR")
    iid, _ = report(p)
    assert FORM_POSTS and "/ui/incidents" in FORM_POSTS and "/ui/incidents/{incident_id}/decision" in FORM_POSTS
    for path in FORM_POSTS:
        url = concrete(path, iid)
        attempts = [
            p.c.post(url, data={"csrf_token": p.csrf, "title": "x"}, headers={"Origin": "https://evil.test"}),
            p.c.post(url, data={"csrf_token": p.csrf, "title": "x"}, headers={"Origin": "null"}),
        ]
        if path != "/ui/login":  # signing in acts without the current session: the Origin check alone
            attempts += [
                p.c.post(url, data={"title": "x"}),                                     # no token
                p.c.post(url, data={"csrf_token": "0" * 64, "title": "x"}),             # wrong token
                p.c.post(url, data={"csrf_token": other.csrf, "title": "x"}),           # another session's token
            ]
        for r in attempts:
            assert (r.status_code, r.json()) == (403, {"code": "CSRF_FAILED"}), (path, r.status_code)
            for name, value in PAGE_HEADERS.items():
                assert r.headers.get(name) == value
    del p.c.headers["Origin"]
    r = p.c.post("/ui/incidents", data={"csrf_token": p.csrf, "title": "x"})
    assert (r.status_code, r.json()) == (403, {"code": "CSRF_FAILED"}), "a missing Origin is refused"
    p.c.headers["Origin"] = ORIGIN
    assert admin_sql("SELECT count(*) FROM app.incidents WHERE tenant_id = %s", w.tenant).fetchone()[0] == 1
    assert p.get("/ui/").status_code == 200, "nothing above signed the user out"
    # the token works as a header too (the JSON API's way), and the sign-in form needs the Origin only
    r = p.c.post("/ui/incidents", data={"title": "via header"}, headers={"X-CSRF-Token": p.csrf})
    assert r.status_code == 200 and r.history[0].status_code == 303
    email, _ = w.user("EMPLOYEE")
    r = w.pages().c.post("/ui/login", data={"email": email, "password": PASSWORD}, headers={"Origin": "https://evil.test"})
    assert (r.status_code, r.json()) == (403, {"code": "CSRF_FAILED"}) and SESSION_COOKIE not in r.cookies


def test_web01_page_forms_must_declare_a_small_size(w):
    p = sign_in(w, "EMPLOYEE", mfa=False)
    big = {"title": "x", "description": "y" * (MAX_FORM_BYTES + 1)}
    r = p.c.post("/ui/incidents", data={**big, "csrf_token": p.csrf})
    assert (r.status_code, r.json()) == (413, {"code": "FORM_TOO_LARGE"})
    assert admin_sql("SELECT count(*) FROM app.incidents WHERE tenant_id = %s", w.tenant).fetchone()[0] == 0


# ---- access: pages follow the same policies as the API ----------------------------------------------------------
def test_screens_pages_are_not_reachable_without_the_right_role(w):
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    colleague = sign_in(w, "EMPLOYEE", mfa=False)
    admin = sign_in(w, "ORG_ADMIN")
    mgr = sign_in(w, "MANAGER")
    iid, _ = report(emp)
    for path in ("/ui/approvals",):
        r = emp.get(path)
        assert (r.status_code, code_of(r)) == (403, "FORBIDDEN") and 'href="/ui/"' in r.text
    for p in (emp, admin):
        r = p.post(f"/ui/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
        assert (r.status_code, code_of(r)) == (403, "FORBIDDEN")
    r = mgr.post(f"/ui/incidents/{iid}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    assert (r.status_code, code_of(r)) == (403, "FORBIDDEN")
    r = mgr.post(f"/ui/incidents/{iid}/request-action")
    assert (r.status_code, code_of(r)) == (403, "FORBIDDEN")
    r = colleague.get(f"/ui/incidents/{iid}")
    assert (r.status_code, code_of(r)) == (404, "NOT_FOUND"), "another employee's incident is like a missing one"
    assert iid not in colleague.get("/ui/incidents").text
    assert "Investigate" not in mgr.get(f"/ui/incidents/{iid}").text, "no form the role cannot use"
    assert admin_sql("SELECT state FROM app.workflow_runs WHERE incident_id = %s", iid).fetchone()[0] == "REPORTED"
    anon = w.pages()
    for (method, path), p in GOLDEN_ROUTES.items():
        if path.startswith("/ui/") and p != "public":
            r = anon.c.request(method, concrete(path, iid), data={})
            assert (r.status_code, code_of(r)) == (401, "SESSION_INVALID"), (method, path)


def test_screens_another_tenant_sees_nothing(w):
    emp = sign_in(w, "EMPLOYEE", mfa=False)
    iid, _ = report(emp)
    other = w.svc.create_tenant("Beta")
    email, _ = w.user("IT_OPERATOR", tenant=other)
    p = w.pages()
    p.post("/ui/login", {"email": email, "password": PASSWORD})
    r = p.get(f"/ui/incidents/{iid}")
    assert (r.status_code, code_of(r)) == (404, "NOT_FOUND")
    assert iid not in p.get("/ui/incidents").text


# ---- WEB-03 on pages -----------------------------------------------------------------------------------------
def test_web03_pages_have_the_page_csp_and_headers_and_the_api_keeps_its_own(w):
    assert PAGE_CSP == EXPECTED_PAGE_CSP
    assert "unsafe-inline" not in PAGE_CSP and "unsafe-eval" not in PAGE_CSP and "script-src" not in PAGE_CSP
    assert "default-src 'none'" in PAGE_CSP and "form-action 'self'" in PAGE_CSP and "frame-ancestors 'none'" in PAGE_CSP
    anon = w.pages()
    for path in ("/ui/login", "/ui/static/app.css", "/ui/", "/ui/incidents/new", "/ui/nope"):
        r = anon.c.get(path)
        for name, value in PAGE_HEADERS.items():
            assert r.headers.get(name) == value, (path, name)
        assert r.headers["Content-Security-Policy"] == EXPECTED_PAGE_CSP
    css = anon.c.get("/ui/static/app.css")
    assert css.headers["content-type"].startswith("text/css") and "<" not in css.text
    assert anon.c.get("/ui/login").headers["Referrer-Policy"] == "same-origin", \
        "with no-referrer a same-origin form POST carries Origin: null and the Origin check would refuse it"
    api = anon.c.get("/health")
    for name, value in SECURITY_HEADERS.items():
        assert api.headers.get(name) == value
    # every page a journey saw passed the audit in Pages._keep; check that there were many
    p = sign_in(w, "IT_OPERATOR")
    for path in ("/ui/", "/ui/incidents", "/ui/incidents/new", "/ui/approvals", "/ui/mfa"):
        assert p.get(path).status_code == 200
    assert len(p.seen) >= 8


def test_page_audit_catches_what_it_should():
    """The checker itself: each bad page below must be flagged."""
    good = ('<!DOCTYPE html><html lang="en"><body><h1>T</h1><label for="a">A</label><input id="a" name="a">'
            '<h2>S</h2></body></html>')
    assert audit_page(good) == []
    bad = [good.replace("<h2>S</h2>", "<script>alert(1)</script>"),
           good.replace('name="a"', 'name="a" onfocus="x()"'),
           good.replace("<h2>S</h2>", '<a href=" javascript:alert(1)">x</a>'),
           good.replace('<label for="a">A</label>', ""),
           good.replace('lang="en"', ""),
           good.replace("<h2>S</h2>", "<h3>S</h3>"),
           good.replace("<h2>S</h2>", "<img src=x>"),
           good.replace('name="a"', 'name="a" aria-describedby="missing"')]
    for page in bad:
        assert audit_page(page), page
