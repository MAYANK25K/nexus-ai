"""Seed the demo tenant for the benchmark workflow (Phase 2b slice). Safe to run again: nothing is duplicated.

    python tools/seed_demo.py [--tenant-name NAME] [--email-domain DOMAIN]
                              [--admin-password P] [--employee-password P] [--operator-password P] [--manager-password P]
                              [--auditor-password P]

It creates (or finds) the demo tenant, five accounts (Org Admin, Employee, IT Operator, Manager, Auditor), the department and
the approved payments-api runbook (tools/seed_runbook.py), with everyone except the Auditor in the department so retrieval finds it.

Passwords: the ones given on the command line, or a new random one per NEW account, printed once here. They belong to
the demo accounts only. This tool never reads or prints anything from .env except the database and audit settings it
needs to connect. An account that already exists keeps its password and its role (printed as "unchanged").
Every account must enrol TOTP at its first sign-in: on the sign-in page /ui/login (the screens), or through the API
(POST /auth/mfa/enroll/begin, then /confirm).

Connects as nexus_auth (accounts) and nexus_app (department and runbook): NEXUS_AUTH_PASSWORD, NEXUS_APP_PASSWORD.
"""
import argparse
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api"), str(ROOT / "tools")]

from db.conn import connect, connect_app, load_env  # noqa: E402
from nexus_api.audit.chain import AuditKeys  # noqa: E402
from nexus_api.identity.passwords import WeakPassword  # noqa: E402
from nexus_api.identity.service import IdentityError, IdentityService, normalize_email  # noqa: E402
from nexus_api.knowledge.access import KnowledgeError  # noqa: E402

import seed_runbook  # noqa: E402

DEFAULT_TENANT = "NEXUS Demo"
DEFAULT_DOMAIN = "demo.nexus.test"  # .test is reserved: no real mailbox can receive anything
ACCOUNTS = (("admin", "ORG_ADMIN"), ("employee", "EMPLOYEE"), ("operator", "IT_OPERATOR"), ("manager", "MANAGER"),
            ("auditor", "AUDITOR"))


def _auth_conn():
    c = connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"])
    c.autocommit = True
    return c


def seed(tenant_name: str = DEFAULT_TENANT, domain: str = DEFAULT_DOMAIN, passwords: dict | None = None,
         keys: AuditKeys | None = None) -> dict:
    """Returns {"tenant_id", "accounts": {local: {"email", "role", "user_id", "password" or None}}, "runbook": {...}}.
    "password" is set only for an account created in this run."""
    keys = keys or AuditKeys.from_env()
    passwords = passwords or {}
    identity = IdentityService(audit_keys=keys)
    with _auth_conn() as c:
        row = c.execute("SELECT id FROM tenants WHERE name = %s ORDER BY created_at, id LIMIT 1",
                        (tenant_name,)).fetchone()
    tenant_id = row[0] if row else identity.create_tenant(tenant_name)
    accounts = {}
    for local, role in ACCOUNTS:
        email = normalize_email(f"{local}@{domain}")
        password = None
        with _auth_conn() as c:
            row = c.execute("SELECT id FROM users WHERE email = %s", (email,)).fetchone()
        if row:
            user_id = row[0]
        else:
            password = passwords.get(local) or secrets.token_urlsafe(18)
            user_id = identity.create_user(email, password)
        with _auth_conn() as c:
            member = c.execute("SELECT role FROM memberships WHERE tenant_id = %s AND user_id = %s",
                               (tenant_id, user_id)).fetchone()
        if member is None:
            identity.add_member(tenant_id, user_id, role)
        accounts[local] = {"email": email, "role": member[0] if member else role, "user_id": user_id,
                           "password": password}
    admin = accounts["admin"]
    if admin["role"] != "ORG_ADMIN":
        raise IdentityError("ADMIN_ROLE_CHANGED")  # the runbook needs an Org Admin approver; nothing else changed
    members = [accounts[local]["user_id"] for local in ("employee", "operator", "manager")]
    with connect_app() as conn:
        conn.autocommit = True
        runbook = seed_runbook.seed(conn, keys, tenant_id, admin["user_id"], members=members)
    return {"tenant_id": tenant_id, "accounts": accounts, "runbook": runbook}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Seed the demo tenant, its five accounts and the runbook.")
    parser.add_argument("--tenant-name", default=DEFAULT_TENANT)
    parser.add_argument("--email-domain", default=DEFAULT_DOMAIN)
    for local, _ in ACCOUNTS:
        parser.add_argument(f"--{local}-password", default=None, help="else a random one is generated and printed")
    args = parser.parse_args(argv)
    load_env()
    given = {local: getattr(args, f"{local}_password") for local, _ in ACCOUNTS}
    try:
        out = seed(args.tenant_name, args.email_domain, {k: v for k, v in given.items() if v})
    except (IdentityError, WeakPassword, KnowledgeError) as exc:
        print(f"seed refused: {seed_runbook.explain(getattr(exc, 'code', None) or str(exc))}", file=sys.stderr)
        return 2
    print(f"tenant_id={out['tenant_id']}")
    for local, acc in out["accounts"].items():
        secret = acc["password"] if acc["password"] else "(existing account, password unchanged)"
        print(f"{acc['role']:<12} {acc['email']:<32} user_id={acc['user_id']} password={secret}")
    print(" ".join(f"{k}={v}" for k, v in out["runbook"].items()))
    print("Every account enrols TOTP at its first sign-in. These are demo accounts only: never reuse the passwords.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
