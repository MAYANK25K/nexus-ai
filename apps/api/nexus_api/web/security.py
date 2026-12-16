"""Browser-facing protections: session cookie, CSRF token plus Origin check (WEB-01), security headers (WEB-03).

The plain HTML screens live under PAGE_PREFIX (web/screens.py, decision D-34). Their forms cannot set a header, so for
those paths the CSRF token may also come from the form field `csrf_token`; the Origin check is the same. Pages get
their own Content-Security-Policy (PAGE_CSP: one first-party stylesheet and same-origin form posts, no script at all)
and Referrer-Policy same-origin, because with no-referrer browsers send `Origin: null` on a same-origin form POST.
"""
import hashlib
import hmac
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from nexus_api.identity.sessions import SESSION_ABSOLUTE_HOURS
from ops.logs import Safe, event

log = logging.getLogger("nexus.web")

SESSION_COOKIE = "__Host-nexus_session"  # __Host-: Secure, Path=/, no Domain, so no sibling site can set or read it
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# These act WITHOUT the current session (a stale cookie may be present), so they need the Origin check only.
NO_SESSION_PATHS = {"/auth/login", "/auth/password/reset/request", "/auth/password/reset/confirm", "/ui/login"}
PAGE_PREFIX = "/ui/"
CSRF_FIELD = "csrf_token"
FORM_TYPE = "application/x-www-form-urlencoded"
MAX_FORM_BYTES = 64 * 1024  # the largest form (an incident) is far below this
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
# Pages: no script anywhere, styles only from our own stylesheet, forms only to this origin, never framed.
PAGE_CSP = ("default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; "
            "base-uri 'none'")
PAGE_HEADERS = {**SECURITY_HEADERS, "Content-Security-Policy": PAGE_CSP, "Referrer-Policy": "same-origin"}

# The React portals (D-38): scripts, styles and fonts from our own files only, requests to this origin only. No inline
# script, no eval, no other site, and the browser refuses to turn a string into HTML or script (trusted types).
PORTAL_PREFIX = "/app/"
PORTAL_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
              "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; "
              "require-trusted-types-for 'script'; trusted-types 'none'")
PORTAL_HEADERS = {**SECURITY_HEADERS, "Content-Security-Policy": PORTAL_CSP}
# The build puts a hash of the content in these names, so a browser may keep them. Everything else is never stored.
ASSET_HEADERS = {**PORTAL_HEADERS, "Cache-Control": "public, max-age=31536000, immutable"}


def is_page(path: str) -> bool:
    return path.startswith(PAGE_PREFIX) or path == PAGE_PREFIX.rstrip("/")


def form_value(body: bytes, name: str) -> str:
    """The first value of `name` in a urlencoded body, or "" (never raises)."""
    try:
        values = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=50, strict_parsing=False)
    except (UnicodeDecodeError, ValueError):
        return ""
    return values.get(name, [""])[0]


def headers_for(path: str, status: int) -> dict:
    if is_page(path):
        return PAGE_HEADERS
    if path.startswith(PORTAL_PREFIX):
        return ASSET_HEADERS if path.startswith(PORTAL_PREFIX + "assets/") and status == 200 else PORTAL_HEADERS
    return SECURITY_HEADERS


@dataclass(frozen=True)
class WebSettings:
    origin: str          # the one web origin allowed to send unsafe requests, e.g. https://nexus.example.com
    csrf_key: bytes = field(repr=False)      # 32 bytes, outside the database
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

    async def _csrf_ok(self, request) -> bool:
        if request.method not in UNSAFE_METHODS:
            return True
        if request.headers.get("origin") != self.settings.origin:
            return False  # a missing Origin is refused too: browsers send it on every unsafe request
        session = request.cookies.get(SESSION_COOKIE)
        if session is None or request.url.path in NO_SESSION_PATHS:
            return True  # nothing to ride on (login, reset); Origin was checked
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent and is_page(request.url.path) and \
                request.headers.get("content-type", "").split(";")[0].strip().lower() == FORM_TYPE:
            sent = form_value(await request.body(), CSRF_FIELD)  # size checked in dispatch before this read
        return hmac.compare_digest(sent, csrf_token(self.settings, session))

    async def dispatch(self, request, call_next):
        page = is_page(request.url.path)
        too_big = page and request.method in UNSAFE_METHODS and not _length_ok(request.headers.get("content-length"))
        if too_big:
            response = JSONResponse({"code": "FORM_TOO_LARGE"}, status_code=413)
        elif await self._csrf_ok(request):
            response = await call_next(request)
        else:
            response = JSONResponse({"code": "CSRF_FAILED"}, status_code=403)
        for name, value in headers_for(request.url.path, response.status_code).items():
            response.headers[name] = value
        return response


class RequestLog(BaseHTTPMiddleware):
    """One log line per request (LOG-01): the route TEMPLATE, never the raw path, query, headers or body."""

    async def dispatch(self, request, call_next):
        request_id, started, status = uuid.uuid4(), time.monotonic(), 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = str(request_id)
            return response
        finally:
            route = getattr(request.scope.get("route"), "path", None)
            event(log, logging.INFO, "request", request_id=request_id, method=request.method,
                  route=Safe(route) if route else "unmatched", status=status,
                  duration_ms=int((time.monotonic() - started) * 1000))


def _length_ok(value: str | None) -> bool:
    """Page forms must declare their size (browsers always do) and stay under MAX_FORM_BYTES."""
    return value is not None and value.isdigit() and int(value) <= MAX_FORM_BYTES
