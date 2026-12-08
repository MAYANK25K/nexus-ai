"""The identity module: users, tenants, memberships and login (AUTH-02).

It connects as nexus_auth, which can touch ONLY the identity tables. Sessions, MFA and the HTTP layer come in the next steps.
"""
import os
import re
import uuid
from dataclasses import dataclass, field

import psycopg

from db.conn import connect
from nexus_api.identity import passwords

EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
ROLES = {"EMPLOYEE", "IT_OPERATOR", "MANAGER", "ORG_ADMIN", "AUDITOR"}


class IdentityError(Exception):
    """Carries a code such as EMAIL_INVALID. Never a password, hash or someone else's data."""


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    user_id: uuid.UUID | None = None
    memberships: tuple = field(default_factory=tuple)  # ((tenant_id, ROLE), ...)
    code: str = ""  # on failure ALWAYS "INVALID_CREDENTIALS": the same for unknown email, wrong password and disabled user


FAILED = LoginResult(ok=False, code="INVALID_CREDENTIALS")


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL.match(email) or len(email) > 254:
        raise IdentityError("EMAIL_INVALID")
    return email


class IdentityService:
    def __init__(self, password: str | None = None):
        self._password = password or os.environ["NEXUS_AUTH_PASSWORD"]

    def _conn(self):
        c = connect("nexus_auth", self._password)
        c.autocommit = True
        return c

    def create_tenant(self, name: str) -> uuid.UUID:
        with self._conn() as c:
            return c.execute("INSERT INTO tenants (name) VALUES (%s) RETURNING id", (name,)).fetchone()[0]

    def create_user(self, email: str, password: str) -> uuid.UUID:
        email = normalize_email(email)
        pw_hash = passwords.hash_password(password)  # raises WeakPassword
        try:
            with self._conn() as c:
                return c.execute("INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id", (email, pw_hash)).fetchone()[0]
        except psycopg.errors.UniqueViolation:
            raise IdentityError("EMAIL_TAKEN") from None

    def add_member(self, tenant_id: uuid.UUID, user_id: uuid.UUID, role: str) -> None:
        if role not in ROLES:
            raise IdentityError("ROLE_INVALID")
        with self._conn() as c:
            c.execute("INSERT INTO memberships (tenant_id, user_id, role) VALUES (%s, %s, %s)", (tenant_id, user_id, role))

    def disable_user(self, user_id: uuid.UUID) -> None:
        with self._conn() as c:
            c.execute("UPDATE users SET status = 'disabled' WHERE id = %s", (user_id,))

    def authenticate(self, email: str, password: str) -> LoginResult:
        """Same answer and the same hashing work whether the email exists or not (AUTH-02)."""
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
