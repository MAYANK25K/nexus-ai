"""Serves the built React portals (apps/web/dist) from the API's own origin under /app/ (decision D-38).

Same origin on purpose: the session cookie, the CSRF token and the exact Origin check stay as they are, and there is
no second server. The files are public (they hold no data); every answer with data needs a session.

The list of files is read once at start, and only a path on that list is ever opened, so a request cannot walk out of
the folder. Any other path under /app/ without a file ending gets index.html, so a portal address can be reloaded.
"""
import mimetypes
import os
from pathlib import Path

from fastapi import Depends
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from starlette.exceptions import HTTPException

DIST = Path(__file__).resolve().parents[3] / "web" / "dist"
TYPES = {".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml",
         ".woff2": "font/woff2", ".woff": "font/woff"}
NOT_BUILT = ("<!DOCTYPE html><html lang=\"en\"><title>NEXUS AI</title><h1>The portals are not built yet</h1>"
             "<p>Run <code>npm ci</code> and <code>npm run build</code> in <code>apps/web</code>, then restart. "
             "The plain pages work without it: <a href=\"/ui/login\">sign in there</a>.</p></html>")


def files_in(dist: Path) -> dict[str, Path]:
    if not dist.is_dir():
        return {}
    return {p.relative_to(dist).as_posix(): p for p in sorted(dist.rglob("*")) if p.is_file() and not p.is_symlink()}


def register(app, policy, public: str, dist: Path | None = None) -> None:
    files = files_in(dist or Path(os.environ.get("NEXUS_WEB_DIST") or DIST))

    @app.get("/")
    def root(_=Depends(policy(public))):
        return RedirectResponse("/app/", status_code=303)

    @app.get("/app/{path:path}")
    def portal_file(path: str, _=Depends(policy(public))):
        found = files.get(path)
        if found is None:
            if "." in path.rsplit("/", 1)[-1]:
                raise HTTPException(status_code=404)  # a missing script must not answer with a page
            found = files.get("index.html")
            if found is None:
                return HTMLResponse(NOT_BUILT, status_code=503)
        kind = TYPES.get(found.suffix) or mimetypes.guess_type(found.name)[0] or "application/octet-stream"
        return FileResponse(found, media_type=kind)
