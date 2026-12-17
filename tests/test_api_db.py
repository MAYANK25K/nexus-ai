"""Sign-in, access rules and browser protection, tested through real HTTP requests against a real database.

When you add a route, put it into GOLDEN_ROUTES and SAMPLE below. The ids in the test names (auth04, web01) are
explained in docs/SECURITY_TEST_PLAN.md. Without a database these tests are skipped, unless REQUIRE_DB=1 is set.
"""
import base64
import os
import re
import secrets
import time
import uuid

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from db.conn import connect_admin, connect_app, load_env
from db.setup import run as run_setup
from nexus_api.identity import permissions
from nexus_api.identity.mfa import MfaService, totp
from nexus_api.identity.sessions import digest
from nexus_api.web.app import AUTHENTICATED, PUBLIC, create_app
from nexus_api.web.security import MAX_FORM_BYTES, SECURITY_HEADERS, SESSION_COOKIE, WebSettings

ORIGIN = "https://app.nexus.test"
PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another long passphrase 42"

# Every route and who may call it, written by hand. If the program and this list differ, a test fails.
GOLDEN_ROUTES = {
    ("GET", "/health"): PUBLIC,
    ("POST", "/auth/login"): PUBLIC,
    ("POST", "/auth/password/reset/request"): PUBLIC,
    ("POST", "/auth/password/reset/confirm"): PUBLIC,
    ("GET", "/me"): AUTHENTICATED,
    ("POST", "/auth/logout"): AUTHENTICATED,
    ("POST", "/auth/mfa/verify"): AUTHENTICATED,
    ("POST", "/auth/mfa/enroll/begin"): AUTHENTICATED,
    ("POST", "/auth/mfa/enroll/confirm"): AUTHENTICATED,
    ("POST", "/auth/mfa/recovery"): AUTHENTICATED,
    ("POST", "/auth/password/change"): AUTHENTICATED,
    ("POST", "/auth/reauth"): AUTHENTICATED,
    ("POST", "/auth/mfa-reset/{reset_id}/cancel"): AUTHENTICATED,
    ("POST", "/admin/users/{user_id}/mfa-reset"): "user.manage",
    ("PUT", "/admin/users/{user_id}/role"): "role.manage",
    ("GET", "/documents/{doc_id}"): "knowledge.read",
    ("POST", "/incidents"): "incident.report",
    ("GET", "/incidents/{incident_id}"): "incident.read_own",
    ("POST", "/incidents/{incident_id}/investigate"): "incident.investigate",
    ("POST", "/incidents/{incident_id}/request-action"): "action.request",
    ("POST", "/incidents/{incident_id}/decision"): "incident.read",  # the approvals service checks the rest
    ("POST", "/departments"): "department.manage",
    ("POST", "/departments/{department_id}/members"): "department.manage",
    ("POST", "/documents"): "document.manage",
    ("POST", "/documents/{doc_id}/upload"): "document.manage",  # and a member of the document's department
    ("POST", "/document-versions/{version_id}/approve"): "document.manage",  # and a fresh code, and not the author
    ("POST", "/knowledge/search"): "knowledge.read",
    # the website and what it reads, see tests/test_portals_db.py
    ("GET", "/"): PUBLIC,
    ("GET", "/app/{path:path}"): PUBLIC,
    ("GET", "/incidents"): "incident.read_own",
    ("GET", "/incidents/{incident_id}/detail"): "incident.read_own",
    ("GET", "/services"): "incident.investigate",
    ("GET", "/admin/users"): "user.manage",
    ("GET", "/audit/events"): "audit.read",
    ("POST", "/audit/check"): "audit.read",
    # the plain pages, see tests/test_screens_db.py
    ("GET", "/ui/static/app.css"): PUBLIC,
    ("GET", "/ui/login"): PUBLIC,
    ("POST", "/ui/login"): PUBLIC,
    ("POST", "/ui/logout"): AUTHENTICATED,
    ("GET", "/ui/mfa"): AUTHENTICATED,
    ("POST", "/ui/mfa"): AUTHENTICATED,
    ("POST", "/ui/mfa/enroll"): AUTHENTICATED,
    ("POST", "/ui/mfa/enroll/confirm"): AUTHENTICATED,
    ("GET", "/ui/"): AUTHENTICATED,
    ("GET", "/ui/incidents/new"): "incident.report",
    ("POST", "/ui/incidents"): "incident.report",
    ("GET", "/ui/incidents"): "incident.read_own",
    ("GET", "/ui/incidents/{incident_id}"): "incident.read_own",
    ("POST", "/ui/incidents/{incident_id}/investigate"): "incident.investigate",
    ("POST", "/ui/incidents/{incident_id}/request-action"): "action.request",
    ("POST", "/ui/incidents/{incident_id}/decision"): "incident.read",  # and a fresh code
    ("GET", "/ui/approvals"): "incident.read",
}
# A well-formed body for each route, so that a refusal in the tests can only come from the access rules.
SAMPLE = {
    "/health": None, "/auth/login": {"email": "x@example.test", "password": "x"},
    "/auth/password/reset/request": {"email": "x@example.test"},
    "/auth/password/reset/confirm": {"token": "t" * 43, "new_password": NEW_PASSWORD},
    "/me": None, "/auth/logout": None, "/auth/mfa/verify": {"code": "000000"}, "/auth/mfa/enroll/begin": None,
    "/auth/mfa/enroll/confirm": {"code": "000000"}, "/auth/mfa/recovery": {"code": "AAAAA-BBBBB-CCCCC-DDDDD"},
    "/auth/password/change": {"old_password": "wrong password here", "new_password": NEW_PASSWORD},
    "/admin/users/{user_id}/role": {"role": "EMPLOYEE"}, "/documents/{doc_id}": None,
    "/auth/reauth": {"password": "wrong password here"}, "/auth/mfa-reset/{reset_id}/cancel": None,
    "/admin/users/{user_id}/mfa-reset": None,
    "/incidents": {"title": "Printer on fire", "description": "matrix test"}, "/incidents/{incident_id}": None,
    "/incidents/{incident_id}/investigate": {"service": "payments-api", "environment": "PRODUCTION"},
    "/incidents/{incident_id}/request-action": None,
    "/incidents/{incident_id}/decision": {"approve": True, "action_hash": "0" * 64},
    "/departments": {"name": "Matrix department"}, "/departments/{department_id}/members": {"user_id": str(uuid.uuid4())},
    "/documents": {"department_id": str(uuid.uuid4()), "title": "Matrix document"},
    "/documents/{doc_id}/upload": None, "/document-versions/{version_id}/approve": None,
    "/knowledge/search": {"query": "restart payments-api"},
    "/incidents/{incident_id}/detail": None, "/services": None, "/admin/users": None, "/audit/events": None,
    "/audit/check": None,
    # pages expect a form and treat anything else as an empty one, which is enough to test access
    "/ui/static/app.css": None, "/ui/login": None, "/ui/logout": None, "/ui/mfa": None, "/ui/mfa/enroll": None,
    "/ui/mfa/enroll/confirm": None, "/ui/": None, "/ui/incidents/new": None, "/ui/incidents": None,
    "/ui/incidents/{incident_id}": None, "/ui/incidents/{incident_id}/investigate": None,
    "/ui/incidents/{incident_id}/request-action": None, "/ui/incidents/{incident_id}/decision": None,
    "/ui/approvals": None,
}


def code_of(r):
    """The error code in a JSON answer or on an HTML error page."""
    if r.headers.get("content-type", "").startswith("application/json"):
        return r.json().get("code") if isinstance(r.json(), dict) else None
    found = re.search(r'id="error-code">([A-Z0-9_]+)<', r.text)
    return found.group(1) if found else None


class Clock:
    """A clock the tests turn by hand, so nobody has to wait 30 seconds for the next phone code."""

    def __init__(self):
        self.t = float(int(time.time()) // 30 * 30 + 5)

    def __call__(self):
        return self.t

    def step(self):
        return int(self.t) // 30


@pytest.fixture(scope="module")
def env():
    load_env()
    try:
        run_setup()
        with connect_admin():
            pass
    except Exception as exc:
        if os.environ.get("REQUIRE_DB") == "1":
            raise
        pytest.skip(f"database not available: {exc}")


class World:
    """One running app with an organisation. `mail` collects the reset links that would have been sent."""

    def __init__(self, env_name="ci"):
        self.clock = Clock()
        self.svc = MfaService(mfa_key=secrets.token_bytes(32), clock=self.clock)
        self.mail = []
        self.app = create_app(WebSettings(origin=ORIGIN, csrf_key=secrets.token_bytes(32), environment=env_name),
                              svc=self.svc, mailer=lambda email, token: self.mail.append((email, token)))
        self.tenant = self.svc.create_tenant("Acme")

    def user(self, role, tenant=None):
        email = f"u-{uuid.uuid4().hex[:10]}@example.test"
        uid = self.svc.create_user(email, PASSWORD)
        self.svc.add_member(tenant or self.tenant, uid, role)
        return email, uid

    def browser(self, ip=None):
        return Browser(self, ip or f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250)}")


class Browser:
    """Keeps the cookie and the CSRF token like the real website does. Each one has its own IP address, because the
    rate limit counts per address."""

    def __init__(self, world, ip):
        self.w, self.csrf = world, None
        self.c = TestClient(world.app, base_url="https://testserver", client=(ip, 40000), headers={"Origin": ORIGIN})

    def _keep(self, r):
        if r.headers.get("content-type", "").startswith("application/json") and isinstance(r.json(), dict) and "csrf_token" in r.json():
            self.csrf = r.json()["csrf_token"]
        return r

    def send(self, method, path, json=None, csrf=True, headers=None):
        h = dict(headers or {})
        if csrf and self.csrf:
            h.setdefault("X-CSRF-Token", self.csrf)
        return self._keep(self.c.request(method, path, json=json, headers=h))

    def login(self, email, password=PASSWORD, **extra):
        return self.send("POST", "/auth/login", {"email": email, "password": password, **extra})

    @property
    def session(self):
        return self.c.cookies.get(SESSION_COOKIE)

    def enroll(self):
        b32 = self.send("POST", "/auth/mfa/enroll/begin").json()["secret"]
        self.secret = base64.b32decode(b32)
        r = self.send("POST", "/auth/mfa/enroll/confirm", {"code": totp(self.secret, self.w.clock.step())})
        assert r.status_code == 200, r.text
        assert self.send("POST", "/auth/reauth", {"password": PASSWORD}).status_code == 204
        self.w.clock.t += 30  # that code is used up; the next one needs a newer step
        self.recovery = r.json()["recovery_codes"]
        return self.recovery


@pytest.fixture
def w(env):
    return World()


def signed_in(w, role, mfa=True, tenant=None):
    email, uid = w.user(role, tenant)
    b = w.browser()
    b.email = email
    assert b.login(email).status_code == 200
    if mfa:
        b.enroll()
    return b, uid


# Headers and cookie
def test_web03_security_headers_on_every_kind_of_response(w):
    b = w.browser()
    responses = [b.send("GET", "/health"), b.send("GET", "/me"), b.send("POST", "/auth/login", {"bad": 1}),
                 b.send("POST", "/auth/logout", headers={"Origin": "https://evil.test"})]
    assert [r.status_code for r in responses] == [200, 401, 422, 403]
    for r in responses:
        for name, value in SECURITY_HEADERS.items():
            assert r.headers.get(name) == value, (r.request.url, name)
    assert "server" not in {k.lower() for k in responses[0].headers}


def test_session_cookie_is_host_prefixed_secure_httponly_lax(w):
    email, _ = w.user("EMPLOYEE")
    r = w.browser().login(email)
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    for part in ("Secure", "HttpOnly", "SameSite=lax", "Path=/"):
        assert part.lower() in cookie.lower(), part
    assert "domain=" not in cookie.lower()
    assert r.cookies.get(SESSION_COOKIE) not in r.text, "the raw session never appears in a body"


def test_api_docs_are_off_outside_local(env):
    ci = World("ci").browser()
    assert ci.send("GET", "/openapi.json").status_code == 404 and ci.send("GET", "/docs").status_code == 404
    assert World("local").browser().send("GET", "/openapi.json").status_code == 200


# Requests that other websites try to send in the user's name
def test_web01_csrf_token_and_origin_are_required_for_unsafe_requests(w):
    b, _ = signed_in(w, "EMPLOYEE", mfa=False)
    other, _ = signed_in(w, "EMPLOYEE", mfa=False)
    attempts = [
        b.send("POST", "/auth/logout", csrf=False),                                   # no token
        b.send("POST", "/auth/logout", headers={"X-CSRF-Token": "0" * 64}),           # wrong token
        b.send("POST", "/auth/logout", headers={"X-CSRF-Token": other.csrf}),         # another session's token
        b.send("POST", "/auth/logout", headers={"Origin": "https://evil.test"}),      # right token, foreign Origin
        b.send("POST", "/auth/logout", headers={"Origin": ORIGIN + ".evil.test"}),    # look-alike Origin
    ]
    for r in attempts:
        assert (r.status_code, r.json()) == (403, {"code": "CSRF_FAILED"})
    del b.c.headers["Origin"]
    assert b.send("POST", "/auth/logout").json() == {"code": "CSRF_FAILED"}, "a missing Origin is refused"
    b.c.headers["Origin"] = ORIGIN
    assert b.send("GET", "/me").status_code == 200, "nothing above logged the user out"
    assert b.send("POST", "/auth/logout").status_code == 204


def test_web01_login_from_a_foreign_origin_is_refused(w):
    email, _ = w.user("EMPLOYEE")
    r = w.browser().send("POST", "/auth/login", {"email": email, "password": PASSWORD}, headers={"Origin": "https://evil.test"})
    assert (r.status_code, r.json()) == (403, {"code": "CSRF_FAILED"}) and SESSION_COOKIE not in r.cookies


# Guessing passwords and codes
def test_auth04_account_is_blocked_after_five_failures_even_with_the_right_password(w):
    email, _ = w.user("EMPLOYEE")
    for _ in range(5):
        assert w.browser().login(email, "wrong password!!").status_code == 401  # a different IP each time
    for b in (w.browser(), w.browser()):
        r = b.login(email)
        assert r.status_code == 429 and r.json() == {"code": "RATE_LIMITED"} and int(r.headers["Retry-After"]) > 0
    with connect_admin() as a:
        a.execute("UPDATE app.auth_attempts SET created_at = created_at - interval '16 minutes'")
    assert w.browser().login(email).status_code == 200, "the window passes"


def test_auth04_old_failures_are_deleted_and_recent_ones_stay(w):
    old, recent = (uuid.uuid4().hex * 2 for _ in range(2))
    with connect_admin() as a:
        for key, age in ((old, "25 hours"), (recent, "14 minutes")):
            a.execute("INSERT INTO app.auth_attempts (kind, key_hash, created_at) "
                      "VALUES ('LOGIN_IP', %s, now() - %s::interval)", (key, age))
    w.app.state.limiter.fail("LOGIN_IP", "198.51.100.7")
    with connect_admin() as a:
        left = a.execute("SELECT key_hash FROM app.auth_attempts WHERE key_hash = ANY(%s)", ([old, recent],)).fetchall()
    assert left == [(recent,)]


def test_auth04_ip_is_blocked_after_five_failures_across_accounts(w):
    email, _ = w.user("EMPLOYEE")
    b = w.browser()
    for i in range(5):
        assert b.login(f"spray-{i}-{uuid.uuid4().hex[:6]}@example.test").status_code == 401
    assert b.login(email).status_code == 429
    assert w.browser().login(email).status_code == 200, "another address is not affected"


def test_auth04_and_auth02_blocking_does_not_reveal_whether_an_account_exists(w):
    real, _ = w.user("EMPLOYEE")
    fake = f"nobody-{uuid.uuid4().hex}@example.test"
    answers = []
    for email in (real, fake):
        for _ in range(5):
            w.browser().login(email, "wrong password!!")
        r = w.browser().login(email, "wrong password!!")
        answers.append((r.status_code, r.json()))
    assert answers[0] == answers[1] == (429, {"code": "RATE_LIMITED"})


def test_auth04_success_clears_the_account_count(w):
    email, _ = w.user("EMPLOYEE")
    for _ in range(4):
        w.browser().login(email, "wrong password!!")
    assert w.browser().login(email).status_code == 200
    for _ in range(4):
        w.browser().login(email, "wrong password!!")
    assert w.browser().login(email).status_code == 200


def test_auth04_mfa_codes_are_rate_limited_per_user(w):
    b, _ = signed_in(w, "MANAGER")
    fresh = w.browser()
    fresh.login(b.email)  # password only, MFA still to do
    right = totp(b.secret, w.clock.step())
    wrong = "000000" if right != "000000" else "111111"
    for _ in range(5):
        assert fresh.send("POST", "/auth/mfa/verify", {"code": wrong}).json() == {"code": "MFA_INVALID"}
    assert fresh.send("POST", "/auth/mfa/verify", {"code": right}).status_code == 429


def test_auth04_the_right_password_gives_no_new_guesses_for_the_phone_code(w):
    """Somebody with a stolen password knows one secret. Proving it again and again must not reset the count of the
    other one, or they can try phone codes forever."""
    owner, _ = signed_in(w, "MANAGER")
    thief = w.browser()
    thief.login(owner.email)
    right = totp(owner.secret, w.clock.step())
    wrong = "000000" if right != "000000" else "111111"
    answers = []
    for _ in range(3):
        answers += [thief.send("POST", "/auth/mfa/verify", {"code": wrong}).status_code for _ in range(3)]
        assert thief.send("POST", "/auth/reauth", {"password": PASSWORD}).status_code == 204
    assert answers == [400] * 5 + [429] * 4


# Strange input
@pytest.mark.parametrize("path, body, expected", [
    ("/auth/mfa/verify", {"code": "\u0967\u0968\u0969\u096a\u096b\u096c"}, (400, "MFA_INVALID")),  # Hindi digits
    ("/auth/mfa/recovery", {"code": "\u00e9" * 20}, (400, "MFA_INVALID")),
    ("/auth/login", {"email": "a\x00b@example.test", "password": "x"}, (401, "INVALID_CREDENTIALS")),
    ("/auth/password/reset/request", {"email": "a\x00b@example.test"}, (202, None)),
])
def test_unusual_characters_get_a_normal_answer_and_not_a_crash(w, path, body, expected):
    b, _ = signed_in(w, "MANAGER")
    r = b.send("POST", path, body)
    assert (r.status_code, r.json().get("code")) == expected


@pytest.mark.parametrize("body", [b'{"password": "my-secret-password"}', b'{"email": 5, "password": "my-secret-password"}',
                                  b'{"email": "a@example.test", "password": "\\ud800"}', b'{"my-secret-password'])
def test_a_bad_request_is_never_sent_back(w, body):
    r = w.browser().c.post("/auth/login", content=body, headers={"Content-Type": "application/json"})
    assert (r.status_code, r.json()) == (422, {"code": "INPUT_INVALID"})


def test_web03_a_crash_has_a_code_and_the_security_headers_too(w, monkeypatch):
    def boom(*args):
        raise RuntimeError("my-secret-password")
    monkeypatch.setattr(w.svc, "authenticate", boom)
    c = TestClient(w.app, base_url="https://testserver", headers={"Origin": ORIGIN}, raise_server_exceptions=False)
    r = c.post("/auth/login", json={"email": "a@example.test", "password": "x"})
    assert (r.status_code, r.json()) == (500, {"code": "INTERNAL_ERROR"})
    for name, value in SECURITY_HEADERS.items():
        assert r.headers.get(name) == value, name


@pytest.mark.parametrize("path", ["/auth/login", "/incidents", "/ui/login"])
def test_big_bodies_are_refused_before_they_are_read(w, path):
    b = w.browser()
    big = {"Content-Type": "application/json", "Content-Length": str(MAX_FORM_BYTES + 1)}
    r = b.c.post(path, content=b"{}", headers=big)
    assert r.status_code == 413 and r.json()["code"] in ("REQUEST_TOO_LARGE", "FORM_TOO_LARGE")
    r = b.c.post(path, content=iter([b"{}"]))  # sent in pieces, so nobody knows how big it will get
    assert r.status_code == 413
    assert b.c.post(path, json={}).status_code != 413


def test_web01_a_csrf_token_with_unusual_characters_is_just_wrong(w):
    b, _ = signed_in(w, "EMPLOYEE", mfa=False)
    r = b.send("POST", "/auth/logout", csrf=False, headers={"X-CSRF-Token": b"caf\xe9"})
    assert (r.status_code, r.json()) == (403, {"code": "CSRF_FAILED"})


# The whole sign-in
def test_full_sign_in_flow_rotates_the_session_at_every_step(w):
    email, _ = w.user("MANAGER")
    b = w.browser()
    r = b.login(email)
    assert r.json()["mfa_enrolled"] is False and r.json()["role"] == "MANAGER"
    first = b.session
    codes = b.enroll()
    assert len(codes) == 10 and b.session != first and w.svc.validate(first) is None
    me = b.send("GET", "/me").json()
    assert me["mfa_verified"] is True and me["csrf_token"] == b.csrf

    b2 = w.browser()
    assert b2.login(email).json()["mfa_enrolled"] is True
    assert b2.send("GET", "/me").json()["mfa_verified"] is False
    before = b2.session
    assert b2.send("POST", "/auth/mfa/verify", {"code": totp(b.secret, w.clock.step())}).status_code == 200
    assert b2.session != before and w.svc.validate(before) is None
    old_csrf = b2.csrf
    assert b2.send("POST", "/auth/logout").status_code == 204
    assert b2.send("GET", "/me").status_code == 401 and old_csrf


def test_login_again_revokes_the_previous_session_cookie(w):
    email, _ = w.user("EMPLOYEE")
    b = w.browser()
    b.login(email)
    first = b.session
    b.login(email)
    assert w.svc.validate(first) is None and w.svc.validate(b.session) is not None


def test_user_with_two_tenants_must_choose(w):
    email, uid = w.user("EMPLOYEE")
    other = w.svc.create_tenant("Other")
    w.svc.add_member(other, uid, "AUDITOR")
    r = w.browser().login(email)
    assert r.status_code == 400 and r.json()["code"] == "TENANT_REQUIRED" and SESSION_COOKIE not in r.cookies
    assert w.browser().login(email, tenant_id=str(other)).json()["role"] == "AUDITOR"
    assert w.browser().login(email, tenant_id=str(uuid.uuid4())).status_code == 404


def test_recovery_code_over_http_suspends_flagged_permissions(w):
    admin, _ = signed_in(w, "ORG_ADMIN")
    _, target = w.user("EMPLOYEE")
    lost = w.browser()  # the admin lost the phone and signs in from another computer
    lost.login(admin.email)
    r = lost.send("POST", "/auth/mfa/recovery", {"code": admin.recovery[0]})
    assert r.status_code == 200 and r.json()["mfa_verified"] is False
    assert admin.send("GET", "/me").status_code == 401, "every other session is revoked"
    r = lost.send("PUT", f"/admin/users/{target}/role", {"role": "MANAGER"})
    assert (r.status_code, r.json()) == (403, {"code": "MFA_REQUIRED"})
    assert lost.send("POST", "/auth/mfa/recovery", {"code": admin.recovery[0]}).json() == {"code": "MFA_INVALID"}


# Forgotten password
def test_auth02_reset_request_answers_the_same_and_mails_only_real_accounts(w):
    email, _ = w.user("EMPLOYEE")
    b = w.browser()
    real = b.send("POST", "/auth/password/reset/request", {"email": email})
    fake = b.send("POST", "/auth/password/reset/request", {"email": f"nobody-{uuid.uuid4().hex}@example.test"})
    assert (real.status_code, real.json()) == (fake.status_code, fake.json()) == (202, {"ok": True})
    assert [m[0] for m in w.mail] == [email]
    old, _ = signed_in(w, "EMPLOYEE", mfa=False)
    r = w.browser().send("POST", "/auth/password/reset/confirm", {"token": "x" * 43, "new_password": NEW_PASSWORD})
    assert r.json() == {"code": "TOKEN_INVALID"}
    r = w.browser().send("POST", "/auth/password/reset/confirm", {"token": w.mail[0][1], "new_password": NEW_PASSWORD})
    assert r.status_code == 204
    assert w.browser().login(email, NEW_PASSWORD).status_code == 200


def test_auth02_reset_request_answers_before_it_looks_for_the_account(w, monkeypatch):
    """Finding an account and making a link takes time. The answer must already be out by then, otherwise its delay
    tells who has an account. This checks the order of events, because measuring milliseconds fails at random."""
    events = []
    real = w.svc.request_reset
    monkeypatch.setattr(w.svc, "request_reset", lambda email: events.append("looked") or real(email))
    email, _ = w.user("EMPLOYEE")

    async def noting(scope, receive, send):
        async def send_and_note(message):
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                events.append("answered")
        await w.app(scope, receive, send_and_note)

    b = w.browser()
    b.c = TestClient(noting, base_url="https://testserver", client=("10.7.7.7", 1), headers={"Origin": ORIGIN})
    assert b.send("POST", "/auth/password/reset/request", {"email": email}).status_code == 202
    assert events == ["answered", "looked"] and [m[0] for m in w.mail] == [email]


def test_reset_requests_are_rate_limited_per_ip(w):
    b = w.browser()
    for _ in range(5):
        assert b.send("POST", "/auth/password/reset/request", {"email": "a@example.test"}).status_code == 202
    assert b.send("POST", "/auth/password/reset/request", {"email": "a@example.test"}).status_code == 429


# Every route against every role
def _route_policies(app):
    found = {}
    for route in app.routes:
        assert isinstance(route, APIRoute), f"{route} cannot have a policy, so nobody would notice that it is open"
        names = [getattr(d.call, "policy", None) for d in route.dependant.dependencies]
        names = [n for n in names if n is not None]
        for method in route.methods:
            found[(method, route.path)] = names
    return found


def test_authz01_every_route_declares_exactly_one_policy_and_matches_the_golden_list(w):
    found = _route_policies(w.app)
    assert all(len(v) == 1 for v in found.values()), {k: v for k, v in found.items() if len(v) != 1}
    assert {k: v[0] for k, v in found.items()} == GOLDEN_ROUTES
    for p in GOLDEN_ROUTES.values():
        assert p in (PUBLIC, AUTHENTICATED) or p in permissions.PERMISSIONS


def _call(b, method, path):
    concrete = path.replace("{user_id}", str(uuid.uuid4())).replace("{doc_id}", str(uuid.uuid4())) \
        .replace("{reset_id}", str(uuid.uuid4())).replace("{incident_id}", str(uuid.uuid4())) \
        .replace("{department_id}", str(uuid.uuid4())).replace("{version_id}", str(uuid.uuid4()))
    return b.send(method, concrete, None if method == "GET" else SAMPLE[path])


def test_authz01_without_a_session_every_non_public_route_answers_401(w):
    b = w.browser()
    for (method, path), p in GOLDEN_ROUTES.items():
        if p != PUBLIC:
            r = _call(b, method, path)
            assert (r.status_code, code_of(r)) == (401, "SESSION_INVALID"), (method, path)


def test_authz01_permission_matrix_every_permission_route_against_every_role(w):
    for role in sorted(permissions.ROLE_PERMISSIONS):
        without_mfa, _ = signed_in(w, role, mfa=False)
        with_mfa, _ = signed_in(w, role, mfa=True)
        for (method, path), p in GOLDEN_ROUTES.items():
            if p in (PUBLIC, AUTHENTICATED):
                continue
            allowed = p in permissions.ROLE_PERMISSIONS[role]
            r = _call(with_mfa, method, path)
            if allowed:
                assert r.status_code not in (401, 403), (role, path, r.text)
            else:
                assert (r.status_code, code_of(r)) == (403, "FORBIDDEN"), (role, path)
            r = _call(without_mfa, method, path)
            if allowed and permissions.requires_mfa(p):
                assert (r.status_code, code_of(r)) == (403, "MFA_REQUIRED"), (role, path)
            elif not allowed:
                assert r.status_code == 403, (role, path)


# Other organisations and other departments
def _published(w, tenant, *members):
    """An approved document in a new department that `members` may read. It takes two admins, since nobody may approve
    their own text."""
    from nexus_api.audit.chain import AuditKeys
    from nexus_api.knowledge.documents import KnowledgeService
    from nexus_api.knowledge.retrieval import HashEmbedder
    _, author = w.user("ORG_ADMIN", tenant)
    _, approver = w.user("ORG_ADMIN", tenant)
    with connect_app() as c:
        c.autocommit = True
        svc = KnowledgeService(c, AuditKeys.from_env(), HashEmbedder())
        dept = svc.create_department(tenant, author, f"Ops {uuid.uuid4().hex[:8]}")
        for uid in (author, approver, *members):
            svc.add_department_member(tenant, author, dept, uid)
        doc = svc.create_document(tenant, author, dept, "runbook")
        svc.approve_version(tenant, approver, svc.add_version(tenant, author, doc, "Restart payments-api."))
    return doc, dept, author, svc


def test_authz03_rls_api_foreign_document_is_404_like_a_missing_one(w):
    a_user, a_id = signed_in(w, "EMPLOYEE", mfa=False)
    other = w.svc.create_tenant("Beta")
    b_user, _ = signed_in(w, "EMPLOYEE", mfa=False, tenant=other)
    doc, dept, _, _ = _published(w, w.tenant, a_id)
    r = a_user.send("GET", f"/documents/{doc}")
    assert r.status_code == 200 and r.json()["content"] == "Restart payments-api." and r.json()["version"] == 1
    assert (r.json()["id"], r.json()["department_id"], r.json()["trust"]) == (str(doc), str(dept), "UNTRUSTED")
    foreign = b_user.send("GET", f"/documents/{doc}")
    missing = b_user.send("GET", f"/documents/{uuid.uuid4()}")
    assert (foreign.status_code, foreign.json()) == (missing.status_code, missing.json()) == (404, {"code": "NOT_FOUND"})
    assert b_user.send("GET", "/documents/not-a-uuid").status_code == 422


def test_rag02_http_download_rechecks_the_department_on_every_request(w):
    member, member_id = signed_in(w, "EMPLOYEE", mfa=False)
    colleague, _ = signed_in(w, "IT_OPERATOR", mfa=False)  # same organisation, but in no department
    doc, dept, author, svc = _published(w, w.tenant, member_id)
    assert member.send("GET", f"/documents/{doc}").status_code == 200
    r = colleague.send("GET", f"/documents/{doc}")
    assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})
    svc.conn = connect_app()
    svc.conn.autocommit = True
    with svc.conn:
        svc.remove_department_member(w.tenant, author, dept, member_id)
    r = member.send("GET", f"/documents/{doc}")  # still the same session
    assert (r.status_code, r.json()) == (404, {"code": "NOT_FOUND"})


def test_authz03_admin_cannot_change_roles_in_another_tenant(w):
    _, target = w.user("EMPLOYEE")
    other = w.svc.create_tenant("Beta")
    admin_b, _ = signed_in(w, "ORG_ADMIN", tenant=other)
    r = admin_b.send("PUT", f"/admin/users/{target}/role", {"role": "ORG_ADMIN"})
    assert (r.status_code, r.json()) == (404, {"code": "NOT_A_MEMBER"})
    with connect_admin() as a:
        assert a.execute("SELECT role FROM app.memberships WHERE user_id = %s", (target,)).fetchone()[0] == "EMPLOYEE"
    admin_a, me = signed_in(w, "ORG_ADMIN")
    assert admin_a.send("PUT", f"/admin/users/{target}/role", {"role": "MANAGER"}).status_code == 204
    assert admin_a.send("PUT", f"/admin/users/{me}/role", {"role": "AUDITOR"}).json() == {"code": "FORBIDDEN"}



def test_mfa05_authz02_reset_over_http_needs_fresh_reauth_and_the_user_can_cancel(w):
    admin, _ = signed_in(w, "ORG_ADMIN")
    user, uid = signed_in(w, "MANAGER")
    with connect_admin() as a:
        a.execute("UPDATE app.sessions SET reauth_at = now() - interval '6 minutes' WHERE token_hash = %s",
                  (digest(admin.session),))
    r = admin.send("POST", f"/admin/users/{uid}/mfa-reset")
    assert (r.status_code, r.json()) == (403, {"code": "REAUTH_REQUIRED"})
    assert admin.send("POST", "/auth/reauth", {"password": "not the password at all"}).status_code == 401
    assert admin.send("POST", "/auth/reauth", {"password": PASSWORD}).status_code == 204
    r = admin.send("POST", f"/admin/users/{uid}/mfa-reset")
    assert r.status_code == 202, r.text
    rid = r.json()["reset_id"]
    assert admin.send("POST", f"/admin/users/{uid}/mfa-reset").json() == {"code": "RESET_PENDING"}
    assert user.send("POST", f"/auth/mfa-reset/{rid}/cancel").status_code == 204
    assert user.send("POST", f"/auth/mfa-reset/{rid}/cancel").json() == {"code": "RESET_CLOSED"}


# Settings
@pytest.mark.parametrize("origin", ["", "http://example.com", "https://a.test/", "http://localhost.evil.test",
                                    "https://a.test/path", "javascript:alert(1)"])
def test_bad_web_origin_settings_fail_closed(monkeypatch, origin):
    monkeypatch.setenv("NEXUS_WEB_ORIGIN", origin)
    monkeypatch.setenv("NEXUS_CSRF_KEY", "11" * 32)
    with pytest.raises(RuntimeError):
        WebSettings.from_env()


def test_missing_csrf_key_fails_closed(monkeypatch):
    monkeypatch.setenv("NEXUS_WEB_ORIGIN", "https://a.test")
    for bad in ("", "abc", "00" * 16):
        monkeypatch.setenv("NEXUS_CSRF_KEY", bad)
        with pytest.raises(RuntimeError):
            WebSettings.from_env()
    monkeypatch.setenv("NEXUS_CSRF_KEY", "11" * 32)
    assert WebSettings.from_env().origin == "https://a.test"
