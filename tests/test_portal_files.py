"""The built portals are served from our own origin with a strict browser policy (WEB-03, D-38). No database needed."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from nexus_api.web import spa
from nexus_api.web.security import PORTAL_CSP, SecurityMiddleware, WebSettings

EXPECTED_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
                "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; "
                "require-trusted-types-for 'script'; trusted-types 'none'")


def client(dist):
    app = FastAPI()
    app.add_middleware(SecurityMiddleware, settings=WebSettings(origin="https://testserver", csrf_key=b"k" * 32))
    spa.register(app, lambda name: (lambda: None), "public", dist)
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


@pytest.fixture
def site(tmp_path):
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><div id=root></div>", encoding="utf-8")
    (dist / "assets" / "main-abc.js").write_text("1", encoding="utf-8")
    return client(dist)


def test_the_policy_is_the_reviewed_one():
    assert PORTAL_CSP == EXPECTED_CSP and "unsafe" not in PORTAL_CSP and "http" not in PORTAL_CSP


def test_portal_addresses_get_the_page_and_assets_may_be_cached(site):
    assert site.get("/").headers["location"] == "/app/"
    for path in ("/app/", "/app/approvals", "/app/approvals/123"):
        r = site.get(path)
        assert r.status_code == 200 and "id=root" in r.text and r.headers["content-type"].startswith("text/html")
        assert r.headers["content-security-policy"] == EXPECTED_CSP and r.headers["cache-control"] == "no-store"
        assert r.headers["x-frame-options"] == "DENY"
    r = site.get("/app/assets/main-abc.js")
    assert r.headers["content-type"].startswith("text/javascript") and "immutable" in r.headers["cache-control"]
    assert r.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("path", ["/app/../secret.txt", "/app/%2e%2e/secret.txt", "/app/..%2fsecret.txt",
                                  "/app/assets/..%5c..%5csecret.txt", "/app/assets/missing.js"])
def test_only_files_of_the_build_are_ever_served(site, path):
    r = site.get(path)
    assert r.status_code == 404 and "outside" not in r.text


def test_a_missing_build_says_so(tmp_path):
    r = client(tmp_path / "nothing").get("/app/")
    assert r.status_code == 503 and "npm run build" in r.text
