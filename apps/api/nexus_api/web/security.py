"""What protects a signed-in person in their browser: the session cookie, the check that a request really comes from
our own website, and the headers that tell the browser what a page may do.

The middle one is against CSRF: another website makes your browser send a request here, and the browser adds your
cookie by itself. So the cookie alone is never enough. The request must also name our address in its Origin header and
carry a token that other websites cannot read.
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

# Browsers accept a name with __Host- only for a secure cookie that belongs to this one host. So another site under the
# same domain cannot plant a session of its own here.
SESSION_COOKIE = "__Host-nexus_session"
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Nobody is signed in yet on these, so there is no token to send. An old cookie may still be there. Origin is checked.
NO_SESSION_PATHS = {"/auth/login", "/auth/password/reset/request", "/auth/password/reset/confirm", "/ui/login"}
PAGE_PREFIX = "/ui/"  # the plain pages without JavaScript, see screens.py
CSRF_FIELD = "csrf_token"
FORM_TYPE = "application/x-www-form-urlencoded"
MAX_FORM_BYTES = 64 * 1024  # for JSON too; the largest request, an incident report, is far smaller
UPLOAD = re.compile(r"^/documents/[^/]+/upload$")  # files may be bigger; that route counts the bytes itself
# https, or plain http on your own computer only
ORIGIN = re.compile(r"^(https://[a-z0-9.-]+(:\d{1,5})?|http://(localhost|127\.0\.0\.1)(:\d{1,5})?)$")

# For JSON answers. They load nothing, so everything is forbidden.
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
# For the plain pages: our stylesheet and our forms, no script at all. Referrer-Policy differs from the others because
# with no-referrer a browser sends "Origin: null" with a form, and our own Origin check would refuse it.
PAGE_CSP = ("default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; "
            "base-uri 'none'")
PAGE_HEADERS = {**SECURITY_HEADERS, "Content-Security-Policy": PAGE_CSP, "Referrer-Policy": "same-origin"}

# For the website: only files and requests of our own, no code inside the HTML. The trusted-types part makes the browser
# refuse to turn any text into HTML, so an injected script has no way in even if we forget to escape something.
PORTAL_PREFIX = "/app/"
PORTAL_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
              "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; "
              "require-trusted-types-for 'script'; trusted-types 'none'")
PORTAL_HEADERS = {**SECURITY_HEADERS, "Content-Security-Policy": PORTAL_CSP}
# The names of these files change with their content, so browsers may keep them. Nothing else may be stored.
ASSET_HEADERS = {**PORTAL_HEADERS, "Cache-Control": "public, max-age=31536000, immutable"}


def is_page(path: str) -> bool:
    return path.startswith(PAGE_PREFIX) or path == PAGE_PREFIX.rstrip("/")


def form_value(body: bytes, name: str) -> str:
    """One field of a submitted form, or "" if it is missing or the form is broken."""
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
    origin: str          # our own address exactly as the browser shows it, e.g. https://nexus.example.com
    csrf_key: bytes = field(repr=False)      # 32 bytes; repr=False keeps it out of error reports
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
    """Computed from the session, so it needs no storage and is worthless with any other session."""
    return hmac.new(settings.csrf_key, b"csrf:" + session_raw.encode("utf-8"), hashlib.sha256).hexdigest()


def set_session_cookie(response, raw: str) -> None:
    response.set_cookie(SESSION_COOKIE, raw, max_age=SESSION_ABSOLUTE_HOURS * 3600, path="/",
                        secure=True, httponly=True, samesite="lax")


def clear_session_cookie(response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")


class SecurityMiddleware(BaseHTTPMiddleware):
    """Refuses requests that do not come from our own website, and puts the security headers on the answers."""

    def __init__(self, app, settings: WebSettings):
        super().__init__(app)
        self.settings = settings

    async def _csrf_ok(self, request) -> bool:
        if request.method not in UNSAFE_METHODS:
            return True
        if request.headers.get("origin") != self.settings.origin:
            return False  # no Origin at all is refused as well, since browsers always send one here
        session = request.cookies.get(SESSION_COOKIE)
        if session is None or request.url.path in NO_SESSION_PATHS:
            return True  # without a session there is nothing to abuse
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent and is_page(request.url.path) and \
                request.headers.get("content-type", "").split(";")[0].strip().lower() == FORM_TYPE:
            # A plain HTML form cannot set a header, so the token comes as a field.
            sent = form_value(await request.body(), CSRF_FIELD)
        # As bytes, because compare_digest() crashes on text with characters such as an accented letter.
        return hmac.compare_digest(sent.encode("utf-8"), csrf_token(self.settings, session).encode("ascii"))

    async def dispatch(self, request, call_next):
        path = request.url.path
        # Checked before anything reads the body. Otherwise a stranger could fill our memory with one huge sign-in.
        if request.method in UNSAFE_METHODS and not UPLOAD.match(path) and not _length_ok(request.headers):
            code = "FORM_TOO_LARGE" if is_page(path) else "REQUEST_TOO_LARGE"
            response = JSONResponse({"code": code}, status_code=413)
        elif await self._csrf_ok(request):
            response = await call_next(request)
        else:
            response = JSONResponse({"code": "CSRF_FAILED"}, status_code=403)
        for name, value in headers_for(path, response.status_code).items():
            response.headers[name] = value
        return response


class RequestLog(BaseHTTPMiddleware):
    """One log line per request. It names the route ("/incidents/{incident_id}") and not the real path, because a path
    or a query can contain personal data."""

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


def _length_ok(headers) -> bool:
    """A body sent in pieces has no size to check, so it is refused. Browsers always send the size. Neither header means
    that there is no body."""
    value = headers.get("content-length")
    if value is None:
        return "transfer-encoding" not in headers
    return value.isdigit() and int(value) <= MAX_FORM_BYTES
