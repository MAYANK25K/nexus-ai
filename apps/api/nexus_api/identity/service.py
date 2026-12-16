"""Users, tenants (organisations), who belongs where, and the password check.

This code connects as the database role nexus_auth. That role sees every tenant, because at login no tenant is known
yet, but it can open only the identity tables and the audit log. Every change and its audit event share a transaction.
"""
import os
import re
import uuid
from dataclasses import dataclass, field

import psycopg

from db.conn import connect
from nexus_api.audit import chain as audit
from nexus_api.identity import passwords

EMAIL = re.compile(r"^[^@\s\x00]{1,64}@[^@\s\x00]{1,189}\.[^@\s\x00]{2,}$")  # PostgreSQL cannot store \x00 in text
ROLES = {"EMPLOYEE", "IT_OPERATOR", "MANAGER", "ORG_ADMIN", "AUDITOR"}


class IdentityError(Exception):
    """The text is a code such as EMAIL_INVALID. It is sent to the browser, so never put data into it."""


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    user_id: uuid.UUID | None = None
    memberships: tuple = field(default_factory=tuple)  # ((tenant_id, role), ...)
    code: str = ""


# The one answer for an unknown email, a wrong password and a disabled user, so nobody can find out who has an account.


FAILED = LoginResult(ok=False, code="INVALID_CREDENTIALS")


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL.match(email) or len(email) > 254:
        raise IdentityError("EMAIL_INVALID")
    return email


class IdentityService:
    def __init__(self, password: str | None = None, audit_keys: audit.AuditKeys | None = None):
        self._password = password or os.environ["NEXUS_AUTH_PASSWORD"]
        self._audit_keys = audit_keys

    def _audit(self, c, chain_id, action, **kw) -> None:
        if self._audit_keys is None:
            self._audit_keys = audit.AuditKeys.from_env()
        audit.append(c, self._audit_keys, chain_id, action, **kw)

    def _conn(self):
        c = connect("nexus_auth", self._password)
        c.autocommit = True
        return c

    def create_tenant(self, name: str) -> uuid.UUID:
        with self._conn() as c, c.transaction():
            tid = c.execute("INSERT INTO tenants (name) VALUES (%s) RETURNING id", (name,)).fetchone()[0]
            self._audit(c, audit.PLATFORM_CHAIN, "TENANT_CREATED", target_type="tenant", target_id=tid)
            return tid

    def create_user(self, email: str, password: str) -> uuid.UUID:
        email = normalize_email(email)
        pw_hash = passwords.hash_password(password)  # raises WeakPassword
        try:
            with self._conn() as c, c.transaction():
                uid = c.execute("INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id", (email, pw_hash)).fetchone()[0]
                self._audit(c, audit.PLATFORM_CHAIN, "USER_CREATED", target_type="user", target_id=uid)
                return uid
        except psycopg.errors.UniqueViolation:
            raise IdentityError("EMAIL_TAKEN") from None

    def add_member(self, tenant_id: uuid.UUID, user_id: uuid.UUID, role: str) -> None:
        if role not in ROLES:
            raise IdentityError("ROLE_INVALID")
        with self._conn() as c, c.transaction():
            c.execute("INSERT INTO memberships (tenant_id, user_id, role) VALUES (%s, %s, %s)", (tenant_id, user_id, role))
            self._audit(c, tenant_id, "MEMBER_ADDED", target_type="user", target_id=user_id, payload={"role": role})

    def disable_user(self, user_id: uuid.UUID) -> None:
        with self._conn() as c, c.transaction():
            c.execute("UPDATE users SET status = 'disabled' WHERE id = %s", (user_id,))
            self._audit(c, audit.PLATFORM_CHAIN, "USER_DISABLED", target_type="user", target_id=user_id)

    def authenticate(self, email: str, password: str) -> LoginResult:
        """Every way to fail gives the same answer after the same amount of hashing."""
        try:
            email = normalize_email(email)
        except IdentityError:
            passwords.verify_password(passwords.DUMMY_HASH, password or "")
            return FAILED
        with self._conn() as c:
            row = c.execute("SELECT id, password_hash, status FROM users WHERE email = %s", (email,)).fetchone()
            stored = row[1] if row else passwords.DUMMY_HASH
            good = passwords.verify_password(stored, password)
            if not (row and good and row[2] == "active"):
                return FAILED
            if passwords.needs_rehash(stored):
                c.execute("UPDATE users SET password_hash = %s WHERE id = %s", (passwords.hash_password(password), row[0]))
            rows = c.execute("SELECT tenant_id, role FROM memberships WHERE user_id = %s ORDER BY created_at", (row[0],)).fetchall()
            return LoginResult(ok=True, user_id=row[0], memberships=tuple((t, r) for t, r in rows))
