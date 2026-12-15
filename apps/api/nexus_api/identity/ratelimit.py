"""Brute-force protection (AUTH-04): at most 5 failures per 15 minutes per account, per IP address, and per user
for MFA codes, recovery codes and the old password.

Checked BEFORE any password or code is verified, so a blocked caller learns nothing more. The account key is the
normalised email string, whether or not the account exists, so blocking reveals nothing either (AUTH-02).
"""
import hashlib
import math

from nexus_api.identity.service import IdentityService

MAX_FAILURES = 5
WINDOW_MINUTES = 15
KINDS = {"LOGIN_ACCOUNT", "LOGIN_IP", "USER_SECRET", "RESET_IP"}


def key_hash(kind: str, value: str) -> str:
    return hashlib.sha256(f"{kind}:{value}".encode("utf-8")).hexdigest()


class RateLimiter(IdentityService):
    def retry_after(self, kind: str, value: str) -> int:
        """0 if allowed, else the seconds until the oldest failure in the window expires."""
        if kind not in KINDS:
            raise ValueError("unknown rate limit kind")
        with self._conn() as c:
            n, oldest_left = c.execute(
                "SELECT count(*), extract(epoch FROM min(created_at) + make_interval(mins => %s) - now()) "
                "FROM auth_attempts WHERE key_hash = %s AND created_at > now() - make_interval(mins => %s)",
                (WINDOW_MINUTES, key_hash(kind, value), WINDOW_MINUTES)).fetchone()
        return max(1, math.ceil(oldest_left)) if n >= MAX_FAILURES else 0

    def fail(self, kind: str, value: str) -> None:
        with self._conn() as c:
            c.execute("INSERT INTO auth_attempts (kind, key_hash) VALUES (%s, %s)", (kind, key_hash(kind, value)))

    def clear(self, kind: str, value: str) -> None:
        with self._conn() as c:
            c.execute("DELETE FROM auth_attempts WHERE key_hash = %s", (key_hash(kind, value),))

    def prune(self) -> int:
        with self._conn() as c:
            return c.execute("DELETE FROM auth_attempts WHERE created_at < now() - interval '1 day'").rowcount
