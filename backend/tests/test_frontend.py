"""The dashboard is served by the API and must stay self-contained."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import CONTENT_SECURITY_POLICY, create_app

FRONTEND_DIR = Settings(_env_file=None).frontend_dir
FRONTEND_FILES = sorted(
    p for p in FRONTEND_DIR.rglob("*") if p.suffix in {".html", ".css", ".js"}
)
# XML namespace identifier used by createElementNS: not a network request.
ALLOWED_URLS = {"http://www.w3.org/2000/svg"}


def test_frontend_files_exist():
    names = {p.relative_to(FRONTEND_DIR).as_posix() for p in FRONTEND_FILES}
    assert {
        "index.html",
        "css/tokens.css", "css/base.css", "css/layout.css", "css/components.css",
        "js/api.js", "js/state.js", "js/charts.js", "js/table.js", "js/app.js",
        "js/reports.js",
    } <= names


def test_root_serves_the_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert '<script type="module" src="js/app.js">' in response.text


@pytest.mark.parametrize("path", ["/css/tokens.css", "/js/app.js", "/js/state.js"])
def test_static_assets_are_served(client, path):
    assert client.get(path).status_code == 200


def test_api_routes_still_take_precedence(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_no_catch_all_mount(client):
    # A GET on the POST-only scan route must stay 405, and unknown API paths a JSON 404.
    assert client.get("/api/scan").status_code == 405
    unknown = client.get("/api/does-not-exist")
    assert unknown.status_code == 404
    assert unknown.json() == {"detail": "Not Found"}


def test_security_headers_on_dashboard_and_api(client):
    for path in ("/", "/api/health"):
        headers = client.get(path).headers
        assert headers["content-security-policy"] == CONTENT_SECURITY_POLICY
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"


def test_csp_allows_only_same_origin():
    assert "default-src 'self'" in CONTENT_SECURITY_POLICY
    assert "connect-src 'self'" in CONTENT_SECURITY_POLICY
    assert "http" not in CONTENT_SECURITY_POLICY  # no external host whitelisted


def test_frontend_is_not_mounted_when_directory_is_missing(tmp_path):
    settings = Settings(_env_file=None, environment="test", frontend_dir=tmp_path / "missing")
    with TestClient(create_app(settings)) as client:
        assert client.get("/").status_code == 404
        assert client.get("/api/health").status_code == 200


@pytest.mark.parametrize("path", FRONTEND_FILES, ids=lambda p: p.name)
def test_frontend_references_no_external_resource(path: Path):
    urls = set(re.findall(r"https?://[^\s\"'`)]+", path.read_text(encoding="utf-8")))
    assert urls <= ALLOWED_URLS


def _strip_js_comments(source: str) -> str:
    """Drop // and /* */ comments so documentation does not trigger the guard."""
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"^\s*//.*$", "", source, flags=re.MULTILINE)


@pytest.mark.parametrize(
    "path", [p for p in FRONTEND_FILES if p.suffix == ".js"], ids=lambda p: p.name
)
def test_frontend_js_avoids_unsafe_or_persistent_apis(path: Path):
    source = _strip_js_comments(path.read_text(encoding="utf-8"))
    # innerHTML/outerHTML/insertAdjacentHTML would render API data as markup (XSS).
    # localStorage/sessionStorage: this phase keeps results in memory only.
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                      "eval(", "localStorage", "sessionStorage"):
        assert forbidden not in source, forbidden


def test_html_has_no_inline_script_or_style():
    html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
    # The CSP forbids inline code; keep the markup compatible with it.
    assert re.search(r"<script(?![^>]*\bsrc=)", html) is None
    assert "<style" not in html
    assert " style=" not in html
    assert re.search(r"\son[a-z]+=", html) is None
