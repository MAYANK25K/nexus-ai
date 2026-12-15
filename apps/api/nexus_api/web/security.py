"""Browser-facing protections: session cookie, CSRF token plus Origin check (WEB-01), security headers (WEB-03)."""
import hashlib
import hmac
import os
import re
from dataclasses import dataclass

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from nexus_api.identity.sessions import SESSION_ABSOLUTE_HOURS

SESSION_COOKIE = "__Host-nexus_session"  # __Host-: Secure, Path=/, no Domain, so no sibling site can set or read it
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# These act WITHOUT the current session (a stale cookie may be present), so they need the Origin check only.
NO_SESSION_PATHS = {"/auth/login", "/auth/password/reset/request", "/auth/password/reset/confirm"}
# https with any host, or plain http only for this computer during development
ORIGIN = re.compile(r"^(https://[a-z0-9.-]+(:\d{1,5})?|http://(localhost|127\.0\.0\.1)(:\d{1,5})?)$")

# An API returns JSON only, so the policy forbids everything a page could load.
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cache-Control": "no-store",
}


@dataclass(frozen=True)
class WebSettings:
    origin: str          # the one web origin allowed to send unsafe requests, e.g. https://nexus.example.com
    csrf_key: bytes      # 32 bytes, outside the database
    environment: str = "local"

    @classmethod
    def from_env(cls) -> "WebSettings":
        origin = os.environ.get("NEXUS_WEB_ORIGIN", "")
        if not ORIGIN.match(origin):
            raise RuntimeError("NEXUS_WEB_ORIGIN must be the exact web origin, e.g. https://nexus.example.com")
        try:
            key = bytes.fromhex(os.environ.get("NEXUS_CSRF_KEY", ""))
        except ValueError:
            key = b""
        if len(key) != 32:
            raise RuntimeError("NEXUS_CSRF_KEY must be 64 hex characters (a 32-byte key)")
        return cls(origin=origin, csrf_key=key, environment=os.environ.get("NEXUS_ENV", "local"))


def csrf_token(settings: WebSettings, session_raw: str) -> str:
    """Bound to the session: a new session (login, MFA, rotation) means a new token, and nothing is stored."""
    return hmac.new(settings.csrf_key, b"csrf:" + session_raw.encode("utf-8"), hashlib.sha256).hexdigest()


def set_session_cookie(response, raw: str) -> None:
    response.set_cookie(SESSION_COOKIE, raw, max_age=SESSION_ABSOLUTE_HOURS * 3600, path="/",
                        secure=True, httponly=True, samesite="lax")


def clear_session_cookie(response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")


class SecurityMiddleware(BaseHTTPMiddleware):
    """Runs on every request: CSRF and Origin for unsafe methods, then security headers on every response."""

    def __init__(self, app, settings: WebSettings):
        super().__init__(app)
        self.settings = settings

    def _csrf_ok(self, request) -> bool:
        if request.method not in UNSAFE_METHODS:
            return True
        if request.headers.get("origin") != self.settings.origin:
            return False  # a missing Origin is refused too: browsers send it on every unsafe request
        session = request.cookies.get(SESSION_COOKIE)
        if session is None or request.url.path in NO_SESSION_PATHS:
            return True  # nothing to ride on (login, reset); Origin was checked
        sent = request.headers.get(CSRF_HEADER, "")
        return hmac.compare_digest(sent, csrf_token(self.settings, session))

    async def dispatch(self, request, call_next):
        if self._csrf_ok(request):
            response = await call_next(request)
        else:
            response = JSONResponse({"code": "CSRF_FAILED"}, status_code=403)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        return response
