from __future__ import annotations

from datetime import datetime

from fastapi.testclient import TestClient

from app import __version__
from app.config import Settings
from app.main import create_app


def test_health_returns_expected_payload(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"status", "version", "scan_mode", "timestamp"}
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["scan_mode"] == "demo"
    assert datetime.fromisoformat(body["timestamp"]).utcoffset().total_seconds() == 0


def test_health_reflects_configured_scan_mode():
    settings = Settings(_env_file=None, environment="test", scan_mode="localstack")
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/health").json()["scan_mode"] == "localstack"


def test_unhandled_errors_do_not_leak_details(app, client):
    @app.get("/api/boom")
    def boom():
        raise RuntimeError("secret-token=FAKE-NOT-A-REAL-VALUE /internal/path.py")

    response = client.get("/api/boom")

    assert response.status_code == 500
    body = response.json()
    assert body["detail"] == "Internal server error"
    assert set(body) == {"detail", "error_id"}
    assert "secret" not in response.text
    assert "Traceback" not in response.text


def test_cors_allows_configured_origin(client):
    response = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_cors_blocks_unknown_origin(client):
    response = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in response.headers


def test_docs_disabled_in_production():
    settings = Settings(_env_file=None, environment="production")
    with TestClient(create_app(settings)) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_health_does_not_leak_sensitive_data(tmp_path):
    settings = Settings(
        _env_file=None,
        environment="test",
        aws_region="sa-east-1",
        app_name="CloudGuard-SecretName",
        fixtures_dir=tmp_path,
        cors_origins=["http://internal.example"],
    )
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/health")

    text = response.text
    assert response.status_code == 200
    for forbidden in (
        "account", "region", "sa-east-1", "SecretName", "fixtures",
        str(tmp_path), "internal.example", "environment", "test",
    ):
        assert forbidden not in text, forbidden
    assert "/" not in text and "\\" not in text  # no file paths or URLs


def test_settings_are_stored_in_app_state(app, settings):
    assert app.state.settings is settings
    assert app.dependency_overrides == {}  # reserved for tests only


def test_dependency_falls_back_to_get_settings():
    from types import SimpleNamespace

    from app.api.deps import get_app_settings
    from app.config import get_settings

    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace()))
    assert get_app_settings(request) is get_settings()


def test_cors_preflight_allows_post(client):
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code == 200
    assert "POST" in response.headers["access-control-allow-methods"]
