"""Sessions ("this browser is signed in as that person") and one-time tokens for password reset links.

Both are random 256-bit strings. The caller gets the string, the database only its SHA-256, so a stolen copy of the
database signs nobody in. A plain hash is enough here: unlike a password, a random string cannot be guessed.
"""
import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime

from nexus_api.audit import chain as audit
from nexus_api.identity import passwords, permissions
from nexus_api.identity.service import FAILED, ROLES, IdentityError, IdentityService, normalize_email

SESSION_ABSOLUTE_HOURS = 12
SESSION_IDLE_MINUTES = 30
RESET_TOKEN_MINUTES = 30
FRESH_MINUTES = 5  # how long "you just proved it is you" lasts, for role changes, resets and risky approvals


@dataclass(frozen=True)
class SessionInfo:
    session_id: uuid.UUID
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: str
    mfa_verified_at: datetime | None = None  # only counts for the phone in use today, not for one set up before it
    reauth_recent: bool = False  # password given again within FRESH_MINUTES
    mfa_recent: bool = False     # phone code given within FRESH_MINUTES


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class SessionService(IdentityService):
    def create_session(self, user_id: uuid.UUID, tenant_id: uuid.UUID) -> str:
        """A session for somebody who gave a password but no phone code yet."""
        return self._new_session(user_id, tenant_id, mfa_verified=False)

    def _new_session(self, user_id: uuid.UUID, tenant_id: uuid.UUID, mfa_verified: bool) -> str:
        """mfa_verified=True is for mfa.py only, right after it accepted a code."""
        raw = new_secret()
        with self._conn() as c, c.transaction():
            ok = c.execute("SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id JOIN tenants t ON t.id = m.tenant_id "
                           "WHERE m.user_id = %s AND m.tenant_id = %s AND u.status = 'active' AND t.status = 'active'",
                           (user_id, tenant_id)).fetchone()
            if not ok:
                raise IdentityError("NOT_A_MEMBER")
            sid = c.execute("INSERT INTO sessions (user_id, tenant_id, token_hash, expires_at, mfa_verified_at) "
                            "VALUES (%s, %s, %s, now() + make_interval(hours => %s), CASE WHEN %s THEN now() END) RETURNING id",
                            (user_id, tenant_id, digest(raw), SESSION_ABSOLUTE_HOURS, mfa_verified)).fetchone()[0]
            self._audit(c, tenant_id, "SESSION_CREATED", actor_id=user_id, target_type="session", target_id=sid,
                        payload={"mfa": mfa_verified})
        return raw

    def validate(self, raw: str) -> SessionInfo | None:
        """Who is this? None if the session is unknown, ended or idle, or if the user or tenant was switched off.

        Everything is read fresh on every request, the role too, so a change works at once. Two limits apply: 12 hours
        in total, and 30 minutes without a request."""
        if not isinstance(raw, str) or not (20 <= len(raw) <= 200):
            return None
        with self._conn() as c:
            row = c.execute(
                "SELECT s.id, s.user_id, s.tenant_id, m.role, "
                "CASE WHEN f.status = 'ACTIVE' AND f.activated_at <= s.mfa_verified_at THEN s.mfa_verified_at END, "
                "coalesce(s.reauth_at > now() - make_interval(mins => %s), false), "
                "coalesce(f.status = 'ACTIVE' AND f.activated_at <= s.mfa_verified_at "
                "         AND s.mfa_verified_at > now() - make_interval(mins => %s), false) "
                "FROM sessions s "
                "JOIN users u ON u.id = s.user_id AND u.status = 'active' "
                "JOIN tenants t ON t.id = s.tenant_id AND t.status = 'active' "
                "JOIN memberships m ON m.user_id = s.user_id AND m.tenant_id = s.tenant_id "
                "LEFT JOIN mfa_factors f ON f.user_id = s.user_id "
                "WHERE s.token_hash = %s AND s.revoked_at IS NULL AND s.expires_at > now() "
                "AND s.last_seen_at > now() - make_interval(mins => %s)",
                (FRESH_MINUTES, FRESH_MINUTES, digest(raw), SESSION_IDLE_MINUTES)).fetchone()
            if not row:
                return None
            c.execute("UPDATE sessions SET last_seen_at = now() WHERE id = %s", (row[0],))
            return SessionInfo(*row)

    def authorize(self, raw: str, permission: str, fresh: bool = False) -> SessionInfo:
        """The one place that answers "may this session do that?". Raises SESSION_INVALID, FORBIDDEN or MFA_REQUIRED.

        fresh=True is for actions that would hurt most on an unlocked computer: password and phone code must both be
        less than FRESH_MINUTES old, else REAUTH_REQUIRED."""
        info = self.validate(raw)
        if info is None:
            raise IdentityError("SESSION_INVALID")
        if permission not in permissions.ROLE_PERMISSIONS.get(info.role, ()):
            raise IdentityError("FORBIDDEN")
        if permissions.requires_mfa(permission) and info.mfa_verified_at is None:
            raise IdentityError("MFA_REQUIRED")
        if fresh and not (info.reauth_recent and info.mfa_recent):
            raise IdentityError("REAUTH_REQUIRED")
        return info

    def reauthenticate(self, raw: str, password: str) -> None:
        """Type the password again before a sensitive action. Verify the phone code before this, not after: a verified
        code starts a new session, and that one does not remember the password."""
        info = self.validate(raw)
        if info is None:
            raise IdentityError("SESSION_INVALID")
        with self._conn() as c, c.transaction():
            stored = c.execute("SELECT password_hash FROM users WHERE id = %s", (info.user_id,)).fetchone()[0]
            if not passwords.verify_password(stored, password):
                raise IdentityError(FAILED.code)
            c.execute("UPDATE sessions SET reauth_at = now() WHERE id = %s", (info.session_id,))
            self._audit(c, info.tenant_id, "REAUTHENTICATED", actor_id=info.user_id, target_type="session",
                        target_id=info.session_id)

    def revoke(self, raw: str, reason: str = "LOGOUT") -> bool:
        with self._conn() as c, c.transaction():
            row = c.execute("UPDATE sessions SET revoked_at = now(), revoked_reason = %s WHERE token_hash = %s AND revoked_at IS NULL "
                            "RETURNING id, user_id, tenant_id", (reason, digest(raw))).fetchone()
            if row:
                self._audit(c, row[2], "SESSION_REVOKED", actor_id=row[1], target_type="session", target_id=row[0],
                            payload={"reason": reason})
        return row is not None

    def revoke_all_for_user(self, user_id: uuid.UUID, reason: str, tenant_id: uuid.UUID | None = None) -> int:
        with self._conn() as c, c.transaction():
            return self._end_sessions(c, user_id, reason, tenant_id)

    def _end_sessions(self, c, user_id: uuid.UUID, reason: str, tenant_id: uuid.UUID | None = None) -> int:
        """The same inside a transaction of the caller. Each audit entry locks the log of its tenant, so they are
        written in a fixed order. Otherwise two of these could wait for each other forever."""
        rows = c.execute("UPDATE sessions SET revoked_at = now(), revoked_reason = %s WHERE user_id = %s "
                         "AND revoked_at IS NULL AND (%s::uuid IS NULL OR tenant_id = %s::uuid) RETURNING tenant_id",
                         (reason, user_id, tenant_id, tenant_id)).fetchall()
        per_tenant = {}
        for (tid,) in rows:
            per_tenant[tid] = per_tenant.get(tid, 0) + 1
        for tid, count in sorted(per_tenant.items(), key=str):
            self._audit(c, tid, "SESSIONS_REVOKED", target_type="user", target_id=user_id,
                        payload={"reason": reason, "count": count})
        return len(rows)

    def rotate(self, raw: str, reason: str = "ROTATED") -> str:
        """Swap this session for a new one. The new one has to pass the phone code again."""
        info = self.validate(raw)
        if info is None:
            raise IdentityError("SESSION_INVALID")
        self.revoke(raw, reason)
        return self.create_session(info.user_id, info.tenant_id)

    def disable_user(self, user_id: uuid.UUID) -> None:
        super().disable_user(user_id)
        self.revoke_all_for_user(user_id, "USER_DISABLED")

    def change_password(self, raw: str, old_password: str, new_password: str) -> str:
        """Signs the user out everywhere, in case the old password was stolen, and returns a new session for here."""
        info = self.validate(raw)
        if info is None:
            raise IdentityError("SESSION_INVALID")
        passwords.check_policy(new_password)
        with self._conn() as c, c.transaction():
            stored = c.execute("SELECT password_hash FROM users WHERE id = %s", (info.user_id,)).fetchone()[0]
            if not passwords.verify_password(stored, old_password):
                raise IdentityError(FAILED.code)
            c.execute("UPDATE users SET password_hash = %s WHERE id = %s", (passwords.hash_password(new_password), info.user_id))
            # In the same transaction: a new password with the thief still signed in would be a false comfort.
            self._end_sessions(c, info.user_id, "PASSWORD_CHANGED")
            self._audit(c, info.tenant_id, "PASSWORD_CHANGED", actor_id=info.user_id, target_type="user", target_id=info.user_id)
        return self.create_session(info.user_id, info.tenant_id)

    def set_role(self, actor_session: str, target_user_id: uuid.UUID, role: str) -> None:
        """Nobody changes their own role, so an organisation never loses its last admin by one careless click."""
        actor = self.authorize(actor_session, "role.manage", fresh=True)
        if actor.user_id == target_user_id:
            raise IdentityError("FORBIDDEN")
        if role not in ROLES:
            raise IdentityError("ROLE_INVALID")
        with self._conn() as c, c.transaction():
            changed = c.execute("UPDATE memberships SET role = %s WHERE tenant_id = %s AND user_id = %s",
                                (role, actor.tenant_id, target_user_id)).rowcount
            if changed != 1:
                raise IdentityError("NOT_A_MEMBER")  # says nothing about accounts in other organisations
            self._audit(c, actor.tenant_id, "ROLE_CHANGED", actor_id=actor.user_id, target_type="user",
                        target_id=target_user_id, payload={"role": role})
        self.revoke_all_for_user(target_user_id, "ROLE_CHANGED", actor.tenant_id)

    # One-time tokens
    def issue_token(self, purpose: str, user_id: uuid.UUID, minutes: int = RESET_TOKEN_MINUTES) -> str:
        raw = new_secret()
        with self._conn() as c, c.transaction():
            # Only the newest link works, so an old mail lying around is harmless.
            c.execute("UPDATE auth_tokens SET used_at = now() WHERE user_id = %s AND purpose = %s AND used_at IS NULL", (user_id, purpose))
            c.execute("INSERT INTO auth_tokens (purpose, user_id, token_hash, expires_at) VALUES (%s, %s, %s, now() + make_interval(mins => %s))",
                      (purpose, user_id, digest(raw), minutes))
        return raw

    def consume_token(self, purpose: str, raw: str) -> uuid.UUID | None:
        """Returns the user id once, then None forever. Check and marking are one UPDATE, so of two simultaneous calls
        only one can win."""
        if not isinstance(raw, str) or not (20 <= len(raw) <= 200):
            return None
        with self._conn() as c:
            row = c.execute("UPDATE auth_tokens SET used_at = now() WHERE token_hash = %s AND purpose = %s AND used_at IS NULL "
                            "AND expires_at > now() RETURNING user_id", (digest(raw), purpose)).fetchone()
        return row[0] if row else None

    def request_reset(self, email: str) -> str | None:
        """The token to mail, or None if there is no such account. The API must not show the difference."""
        try:
            email = normalize_email(email)
        except IdentityError:
            return None
        with self._conn() as c:
            row = c.execute("SELECT id FROM users WHERE email = %s AND status = 'active'", (email,)).fetchone()
        return self.issue_token("RESET", row[0]) if row else None

    def reset_password(self, raw_token: str, new_password: str) -> bool:
        passwords.check_policy(new_password)  # first, so a too short password does not use up the link
        user_id = self.consume_token("RESET", raw_token)
        if user_id is None:
            return False
        with self._conn() as c, c.transaction():
            c.execute("UPDATE users SET password_hash = %s WHERE id = %s", (passwords.hash_password(new_password), user_id))
            self._audit(c, audit.PLATFORM_CHAIN, "PASSWORD_RESET", target_type="user", target_id=user_id)
            self._end_sessions(c, user_id, "PASSWORD_RESET")
        return True

