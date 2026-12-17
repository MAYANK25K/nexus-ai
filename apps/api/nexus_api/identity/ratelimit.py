"""Stops guessing: 5 failures within 15 minutes and the next try is refused, per account, per IP address, and per
signed-in user for phone codes, recovery codes and passwords.

Ask retry_after() before checking a password or code, otherwise a blocked caller still learns whether the guess was
right. Emails without an account are counted too, so being blocked does not prove that an account exists.
"""
import hashlib
import math

from nexus_api.identity.service import IdentityService

MAX_FAILURES = 5
WINDOW_MINUTES = 15
KINDS = {"LOGIN_ACCOUNT", "LOGIN_IP", "USER_SECRET", "RESET_IP"}


def key_hash(kind: str, value: str) -> str:
    """Keeps emails and addresses out of the table. Not a real secret: all IPv4 addresses can simply be tried."""
    return hashlib.sha256(f"{kind}:{value}".encode("utf-8")).hexdigest()


class RateLimiter(IdentityService):
    def retry_after(self, kind: str, value: str) -> int:
        """0 if another try is allowed, else the seconds until the oldest failure is forgotten."""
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
            # Tidied up here, so the table cannot grow forever and needs no job of its own.
            c.execute("DELETE FROM auth_attempts WHERE created_at < now() - interval '1 day'")

    def clear(self, kind: str, value: str) -> None:
        with self._conn() as c:
            c.execute("DELETE FROM auth_attempts WHERE key_hash = %s", (key_hash(kind, value),))
