from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_scan_returns_full_result(client):
    response = client.post("/api/scan")

    assert response.status_code == 200
    body = response.json()
    assert set(body) >= {"scan_id", "mode", "findings", "summary", "errors", "duration_seconds"}
    assert body["mode"] == "demo"
    assert body["account_id"] == "000000000000"
    assert body["errors"] == []
    severities = {f["severity"] for f in body["findings"] if f["status"] == "FAIL"}
    assert {"CRITICAL", "HIGH", "MEDIUM", "LOW"} <= severities
    assert isinstance(body["summary"]["score"], float)
    assert all("finding_id" in f for f in body["findings"])


def test_scan_is_stateless(client):
    first = client.post("/api/scan").json()
    second = client.post("/api/scan").json()
    assert first["scan_id"] != second["scan_id"]
    assert [f["finding_id"] for f in first["findings"]] == [
        f["finding_id"] for f in second["findings"]
    ]


def test_scan_rejects_get(client):
    assert client.get("/api/scan").status_code == 405


def test_checks_catalog_lists_six_checks(client):
    response = client.get("/api/checks")

    assert response.status_code == 200
    checks = response.json()
    assert [c["id"] for c in checks] == [
        "CG-CLOUDTRAIL-001", "CG-EC2-001", "CG-EC2-002", "CG-IAM-001", "CG-IAM-002",
        "CG-S3-001",
    ]
    for check in checks:
        assert check["references"] and check["false_positive_note"] and check["tags"]


@pytest.mark.parametrize("mode", ["aws", "localstack"])
def test_unimplemented_modes_return_501(mode):
    settings = Settings(_env_file=None, environment="test", scan_mode=mode)
    with TestClient(create_app(settings)) as client:
        response = client.post("/api/scan")

    assert response.status_code == 501
    assert response.json() == {
        "detail": "This scan mode is not implemented yet. Only 'demo' mode is available."
    }


def test_collection_errors_do_not_leak_paths(tmp_path):
    settings = Settings(_env_file=None, environment="test", fixtures_dir=tmp_path)
    with TestClient(create_app(settings)) as client:
        response = client.post("/api/scan")

    assert response.status_code == 200
    body = response.json()
    assert body["findings"] == []
    assert body["summary"]["score"] is None
    assert len(body["errors"]) == 12  # 6 collection failures + 6 skipped checks
    assert str(tmp_path) not in response.text
    assert "FixtureError" in body["errors"][0]
