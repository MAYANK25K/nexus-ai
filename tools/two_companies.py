"""Two companies in one NEXUS: can one of them reach the data of the other?

    python tools/two_companies.py           explains one step, then waits for Enter
    python tools/two_companies.py --auto    runs through without waiting

It creates Acme and Globex, lets Globex try to get at the data of Acme, and prints what happens. Docker must be running.
It starts its own empty database and removes it at the end, so it needs no .env and cannot touch the demo.
"""
import argparse
import base64
import os
import re
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path

import psycopg
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

import db.conn  # noqa: E402
from db.conn import connect_admin, connect_app  # noqa: E402

ORIGIN = "https://two-companies.test"
EVERYTHING = "SELECT title FROM app.incidents ORDER BY title"  # no WHERE on purpose
OWN_SETTINGS = ("POSTGRES_PASSWORD", "NEXUS_APP_PASSWORD", "NEXUS_AUTH_PASSWORD", "NEXUS_AUDIT_VERIFY_PASSWORD",
                "NEXUS_JOB_CLAIM_PASSWORD", "NEXUS_CHECKPOINT_PASSWORD")


class Browser:
    """One signed-in person. It keeps the cookie and the CSRF token, like the real website."""

    def __init__(self, app):
        self.csrf = None
        address = f"10.{secrets.randbelow(250)}.{secrets.randbelow(250)}.{secrets.randbelow(250)}"
        self.client = TestClient(app, base_url=ORIGIN, client=(address, 40000), headers={"Origin": ORIGIN})

    def send(self, method, path, body=None):
        r = self.client.request(method, path, json=body, headers={"X-CSRF-Token": self.csrf} if self.csrf else {})
        data = r.json() if r.headers.get("content-type", "").startswith("application/json") else None
        if isinstance(data, dict) and "csrf_token" in data:
            self.csrf = data["csrf_token"]
        return r


def sql_as(tenant, query, *args):
    """Plain SQL as nexus_app, the database user of the running program."""
    with connect_app() as c:
        c.autocommit = True
        with c.transaction():
            if tenant:
                c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant),))
            cur = c.execute(query, args)
            return cur.fetchall() if cur.description else cur.rowcount


def admin(query, *args):
    with connect_admin() as c:
        return c.execute(query, args).fetchall()


def without_the_lock(tenant):
    """What this company would see if row security were off. Everything is rolled back, so for all others the lock
    stays on the whole time."""
    with connect_admin() as c:
        try:
            c.execute("ALTER TABLE app.incidents DISABLE ROW LEVEL SECURITY")
            c.execute("SET LOCAL ROLE nexus_app")
            c.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant),))
            return [r[0] for r in c.execute(EVERYTHING).fetchall()]
        finally:
            c.rollback()


def run(pause=lambda: None) -> list[tuple[str, bool]]:
    """The whole story against the database in the environment. Returns every check and whether it passed."""
    from nexus_api.audit.chain import AuditKeys
    from nexus_api.identity.mfa import MfaService, totp
    from nexus_api.knowledge.documents import KnowledgeService
    from nexus_api.knowledge.retrieval import HashEmbedder
    from nexus_api.web.app import create_app
    from nexus_api.web.security import WebSettings

    results: list[tuple[str, bool]] = []
    now = [float(int(time.time()) // 30 * 30 + 5)]  # our own clock, so nobody waits 30 seconds for a new phone code
    svc = MfaService(mfa_key=secrets.token_bytes(32), clock=lambda: now[0])
    app = create_app(WebSettings(origin=ORIGIN, csrf_key=secrets.token_bytes(32), environment="ci"), svc=svc)
    acme, globex = svc.create_tenant("Acme"), svc.create_tenant("Globex")
    password, tag = secrets.token_urlsafe(18), uuid.uuid4().hex[:8]

    def step(n, title):
        if n > 1:
            pause()
        print(f"\n{'=' * 78}\nSTEP {n}. {title}\n{'=' * 78}")

    def show(text):
        print("   " + text)

    def check(text, ok):
        results.append((text, bool(ok)))
        print(f"   [{'PASS' if ok else 'FAIL'}] {text}")

    def person(name, role, tenant, sign_in=True):
        email = f"{name}-{tag}@{'acme' if tenant == acme else 'globex'}.test"
        uid = svc.create_user(email, password)
        svc.add_member(tenant, uid, role)
        if not sign_in:
            return None, uid
        b = Browser(app)
        b.send("POST", "/auth/login", {"email": email, "password": password}).raise_for_status()
        if role != "EMPLOYEE":
            secret = base64.b32decode(b.send("POST", "/auth/mfa/enroll/begin").json()["secret"])
            b.send("POST", "/auth/mfa/enroll/confirm", {"code": totp(secret, int(now[0]) // 30)}).raise_for_status()
            now[0] += 30  # that code is used up
        return b, uid

    def publish(tenant, title, text, members):
        """An approved document. It takes two administrators, because nobody may approve their own text."""
        _, author = person("author", "ORG_ADMIN", tenant, sign_in=False)
        _, approver = person("approver", "ORG_ADMIN", tenant, sign_in=False)
        with connect_app() as c:
            c.autocommit = True
            knowledge = KnowledgeService(c, AuditKeys.from_env(), HashEmbedder())
            dept = knowledge.create_department(tenant, author, "IT")
            for uid in (author, approver, *members):
                knowledge.add_department_member(tenant, author, dept, uid)
            doc = knowledge.create_document(tenant, author, dept, title)
            knowledge.approve_version(tenant, approver, knowledge.add_version(tenant, author, doc, text))
        return doc

    step(1, "Create two companies in the SAME database")
    anna, anna_id = person("anna", "EMPLOYEE", acme)
    omar, omar_id = person("omar", "IT_OPERATOR", acme)
    maria, maria_id = person("maria", "MANAGER", acme)
    gina, gina_id = person("gina", "EMPLOYEE", globex)
    oscar, oscar_id = person("oscar", "IT_OPERATOR", globex)
    max_, max_id = person("max", "MANAGER", globex)
    show("Acme:    anna (employee), omar (IT operator), maria (manager)")
    show("Globex:  gina (employee), oscar (IT operator), max (manager)")
    acme_doc = publish(acme, "Acme payments runbook",
                       "Acme only. To repair payments-api use service.restart. Support code ACME-7788.",
                       [anna_id, omar_id, maria_id])
    publish(globex, "Globex payments runbook",
            "Globex only. To repair payments-api use service.restart. Support code GLOBEX-4411.",
            [gina_id, oscar_id, max_id])
    acme_inc = anna.send("POST", "/incidents", {"title": "ACME: customers cannot pay",
                                                "description": "Private Acme text"}).json()["incident_id"]
    gina.send("POST", "/incidents", {"title": "GLOBEX: checkout is slow", "description": "Private Globex text"})
    show("")
    show("What is really in the one shared table (seen by the database administrator):")
    rows = admin("SELECT t.name, i.title FROM app.incidents i JOIN app.tenants t ON t.id = i.tenant_id "
                 "WHERE t.id = ANY(%s) ORDER BY 1", [acme, globex])
    for r in rows:
        show(f"   {r[0]:<8} | {r[1]}")
    check("both companies are in the same table", len(rows) == 2)

    step(2, "Each IT operator opens the list of incidents")
    for who, b, word in (("omar  (Acme)  ", omar, "ACME"), ("oscar (Globex)", oscar, "GLOBEX")):
        titles = [i["title"] for i in b.send("GET", "/incidents").json()["incidents"]]
        show(f"{who} sees: {titles}")
        check(f"only {word} incidents", len(titles) == 1 and titles[0].startswith(word))

    step(3, "ATTACK: Globex has the exact id of the Acme incident and opens it")
    own = omar.send("GET", f"/incidents/{acme_inc}/detail")
    stolen = oscar.send("GET", f"/incidents/{acme_inc}/detail")
    made_up = oscar.send("GET", f"/incidents/{uuid.uuid4()}/detail")
    show(f"omar  (Acme)   opens it       -> {own.status_code} {own.json().get('title')}")
    show(f"oscar (Globex) opens it       -> {stolen.status_code} {stolen.json()}")
    show(f"oscar opens an id that never existed -> {made_up.status_code} {made_up.json()}")
    check("Acme can open its own incident", own.status_code == 200)
    check("Globex gets 404", stolen.status_code == 404)
    check("the answer is the same as for an id that does not exist",
          (stolen.status_code, stolen.json()) == (made_up.status_code, made_up.json()))

    step(4, "ATTACK: Globex searches and opens the documents of Acme")
    for who, b, mine, theirs in (("omar  (Acme)  ", omar, "ACME-7788", "GLOBEX-4411"),
                                 ("oscar (Globex)", oscar, "GLOBEX-4411", "ACME-7788")):
        r = b.send("POST", "/knowledge/search", {"query": f"payments-api support code {theirs}"})
        show(f"{who} searches for '{theirs}' -> finds own text: {mine in r.text}, other company's text: "
             f"{theirs + '.' in r.text}")
        check("only own documents are found", r.status_code == 200 and mine in r.text and theirs + "." not in r.text)
    r = oscar.send("GET", f"/documents/{acme_doc}")
    show(f"oscar (Globex) opens the Acme document by its id -> {r.status_code} {r.json()}")
    check("Globex gets 404", r.status_code == 404)

    step(5, "ATTACK: the manager of Globex approves a restart for Acme")
    r = omar.send("POST", f"/incidents/{acme_inc}/investigate", {"service": "payments-api", "environment": "PRODUCTION"})
    show(f"omar checks the service       -> {r.json()['state']}, suggestion: {r.json()['recommendation']}")
    run = omar.send("POST", f"/incidents/{acme_inc}/request-action").json()
    body = {"approve": True, "action_hash": run["approval"]["action_hash"]}
    show(f"omar asks for approval        -> {run['state']}")
    r = max_.send("POST", f"/incidents/{acme_inc}/decision", body)
    status = admin("SELECT status FROM app.approval_requests WHERE id = %s", run["approval"]["id"])[0][0]
    show(f"max (Globex) says YES, even with the right fingerprint -> {r.status_code} {r.json()}")
    show(f"the request in the database   -> {status}")
    check("refused, and the request is still open", r.status_code == 404 and status == "PENDING")
    r = maria.send("POST", f"/incidents/{acme_inc}/decision", body)
    show(f"maria (Acme) says YES         -> {r.status_code} {r.json().get('state')}")
    check("the right manager can approve", r.status_code == 200)

    step(6, "ATTACK: pretend the Python code has a bug. Only the database is left")
    show("We skip the website and send SQL that has no WHERE, as the database user of the program.")
    for label, t in (("company = Acme  ", acme), ("company = Globex", globex), ("company not set ", None)):
        show(f"{label}: all incident titles, please -> {[r[0] for r in sql_as(t, EVERYTHING)]}")
    check("without a WHERE each company still sees one row",
          len(sql_as(acme, EVERYTHING)) == len(sql_as(globex, EVERYTHING)) == 1)
    check("if the program forgets to name the company, it sees nothing", sql_as(None, EVERYTHING) == [])
    n = sql_as(globex, "UPDATE app.documents SET title = 'hacked' WHERE id = %s", acme_doc)
    show(f"Globex changes the Acme document -> {n} rows changed")
    check("nothing was changed", n == 0)
    try:
        sql_as(globex, "INSERT INTO app.incidents (id, tenant_id, reporter_id, title, description) "
                       "VALUES (%s, %s, %s, 'fake', '')", uuid.uuid4(), acme, anna_id)
        refused = False
    except psycopg.errors.InsufficientPrivilege as exc:
        refused = True
        show(f"Globex writes a fake incident into Acme -> {str(exc).splitlines()[0]}")
    check("the database refuses the fake row", refused)

    step(7, "IS THE TEST REAL? Switch the lock of the database off, on purpose")
    leaked = without_the_lock(globex)
    again = [r[0] for r in sql_as(globex, EVERYTHING)]
    show(f"lock OFF, company = Globex -> {[t for t in leaked if t.startswith(('ACME', 'GLOBEX'))][:2]}")
    show(f"lock ON,  company = Globex -> {again}")
    check("without the lock the Acme data leaks, so the lock was really doing the work",
          any(t.startswith("ACME") for t in leaked))
    check("with the lock it is hidden again", again == ["GLOBEX: checkout is slow"])
    try:
        sql_as(globex, "ALTER TABLE app.incidents DISABLE ROW LEVEL SECURITY")
        could = True
    except psycopg.errors.InsufficientPrivilege as exc:
        could = False
        show(f"the program itself tries to switch it off -> {str(exc).splitlines()[0]}")
    check("the program cannot switch the lock off", not could)
    return results


def start_database() -> str:
    """A fresh database in Docker that lives only in memory. The image is the one from infra/docker-compose.yml."""
    for key in list(os.environ):  # settings of another NEXUS must not leak in
        if key.startswith(("POSTGRES_", "NEXUS_", "LANGSMITH_", "LANGCHAIN_")):
            del os.environ[key]
    db.conn.load_env = lambda *args: None  # and neither may .env
    os.environ.update({name: secrets.token_hex(16) for name in OWN_SETTINGS})
    os.environ.update(POSTGRES_USER="nexus_admin", POSTGRES_DB="nexus", NEXUS_AUDIT_KEY=secrets.token_hex(32),
                      NEXUS_AUDIT_KEY_ID="k1")
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    image = re.search(r"^\s*image: (\S+)$", compose, re.M).group(1)
    name = f"nexus-two-companies-{secrets.token_hex(3)}"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1:0:5432",
                    "--tmpfs", "/var/lib/postgresql/data", "-e", "POSTGRES_USER", "-e", "POSTGRES_PASSWORD",
                    "-e", "POSTGRES_DB", image], check=True, stdout=subprocess.DEVNULL)
    return name


def prepare(name: str) -> None:
    """Find the port Docker chose, wait until the database answers, then create the roles and tables."""
    port = subprocess.run(["docker", "port", name, "5432/tcp"], capture_output=True, text=True, check=True).stdout
    os.environ["POSTGRES_PORT"] = port.split()[0].rsplit(":", 1)[1]
    deadline = time.monotonic() + 60
    while True:
        try:
            connect_admin().close()
            break
        except psycopg.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)
    from db.setup import run as run_setup  # only now, so that it uses our settings and not .env
    run_setup()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Shows that two companies cannot reach each other's data.")
    parser.add_argument("--auto", action="store_true", help="do not wait for Enter between the steps")
    args = parser.parse_args(argv)
    print("Starting an empty database in Docker. The first time this can take a few minutes ...")
    try:
        name = start_database()
    except (FileNotFoundError, subprocess.CalledProcessError):
        print("Docker did not start the database. Is Docker Desktop open? Wait for 'Engine running' and try again.",
              file=sys.stderr)
        return 2
    try:
        prepare(name)
        results = run((lambda: None) if args.auto else lambda: input("\n   Press Enter for the next step ... "))
    finally:
        subprocess.run(["docker", "stop", name], stdout=subprocess.DEVNULL)
        print("\nThe temporary database is removed.")
    passed = sum(ok for _, ok in results)
    print(f"RESULT: {passed} of {len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
