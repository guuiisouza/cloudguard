"""POST /api/reports/{csv,json}: the ScanResult travels in the body."""

from __future__ import annotations

import csv
import io
import re
from datetime import UTC, datetime

import pytest

from app.api.routes_reports import report_filename
from app.core.models import ScanResult
from app.main import CONTENT_SECURITY_POLICY

FILENAME = r'attachment; filename="cloudguard-findings-\d{8}T\d{6}Z\.{ext}"'


@pytest.fixture
def scan_body(client) -> dict:
    """A ScanResult exactly as the dashboard receives it from POST /api/scan."""
    return client.post("/api/scan").json()


def csv_rows(content: bytes) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(content.decode("utf-8-sig"), newline="")))


def test_csv_report(client, scan_body):
    response = client.post("/api/reports/csv", json=scan_body)

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/csv; charset=utf-8"
    assert re.fullmatch(FILENAME.replace("{ext}", "csv"), response.headers["content-disposition"])
    assert response.headers["cache-control"] == "no-store"
    assert response.content.startswith(b"\xef\xbb\xbf")
    rows = csv_rows(response.content)
    assert [r["finding_id"] for r in rows] == [f["finding_id"] for f in scan_body["findings"]]


def test_json_report_round_trips(client, scan_body):
    response = client.post("/api/reports/json", json=scan_body)

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert re.fullmatch(FILENAME.replace("{ext}", "json"), response.headers["content-disposition"])
    reloaded = ScanResult.model_validate_json(response.content)
    assert reloaded.scan_id == scan_body["scan_id"]
    assert reloaded == ScanResult.model_validate(scan_body)


def test_report_exports_the_body_not_a_new_scan(client, scan_body):
    # A filtered subset sent by the client is exported as-is: no re-scan on the server.
    subset = [f for f in scan_body["findings"] if f["severity"] == "CRITICAL"]
    assert 0 < len(subset) < len(scan_body["findings"])
    body = {**scan_body, "findings": subset}

    rows = csv_rows(client.post("/api/reports/csv", json=body).content)
    document = client.post("/api/reports/json", json=body).json()

    assert [r["finding_id"] for r in rows] == [f["finding_id"] for f in subset]
    assert {r["severity"] for r in rows} == {"CRITICAL"}
    assert document["scan_id"] == scan_body["scan_id"]
    assert len(document["findings"]) == len(subset)


def test_csv_report_neutralizes_injection_sent_in_the_body(client, scan_body):
    finding = scan_body["findings"][0]
    payload = "=cmd|'/c calc'!A1"
    finding["title"] = payload
    finding["description"] = "@SUM(1+1)*cmd|'/c calc'!A1"

    row = csv_rows(client.post("/api/reports/csv", json=scan_body).content)[0]

    assert row["title"] == "'" + payload
    assert row["description"] == "'@SUM(1+1)*cmd|'/c calc'!A1"


def test_reports_keep_the_security_headers(client, scan_body):
    response = client.post("/api/reports/csv", json=scan_body)
    assert response.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert response.headers["x-content-type-options"] == "nosniff"


def _invalid_bodies(scan_body: dict) -> dict[str, object]:
    first = scan_body["findings"][0]
    return {
        "empty object": {},
        "not an object": [1, 2, 3],
        "missing mode": {k: v for k, v in scan_body.items() if k != "mode"},
        "unknown field": {**scan_body, "injected": True},
        "unknown mode": {**scan_body, "mode": "production"},
        "naive datetime": {**scan_body, "started_at": "2026-12-04T08:15:00"},
        "time order": {**scan_body, "started_at": "2099-01-01T00:00:00Z"},
        "bad severity": {**scan_body, "findings": [{**first, "severity": "SEVERE"}]},
        "bad check id": {**scan_body, "findings": [{**first, "check_id": "=1+1"}]},
        "tampered finding_id": {**scan_body, "findings": [{**first, "finding_id": "0" * 16}]},
    }


@pytest.mark.parametrize("fmt", ["csv", "json"])
@pytest.mark.parametrize(
    "case",
    ["empty object", "not an object", "missing mode", "unknown field", "unknown mode",
     "naive datetime", "time order", "bad severity", "bad check id", "tampered finding_id"],
)
def test_invalid_body_returns_422(client, scan_body, fmt, case):
    response = client.post(f"/api/reports/{fmt}", json=_invalid_bodies(scan_body)[case])
    assert response.status_code == 422
    assert "detail" in response.json()


@pytest.mark.parametrize("fmt", ["csv", "json"])
def test_non_json_body_returns_422(client, fmt):
    response = client.post(
        f"/api/reports/{fmt}", content=b"not json", headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422


@pytest.mark.parametrize("fmt", ["csv", "json"])
def test_missing_body_returns_422(client, fmt):
    assert client.post(f"/api/reports/{fmt}").status_code == 422


@pytest.mark.parametrize("fmt", ["csv", "json"])
def test_reports_reject_get(client, fmt):
    assert client.get(f"/api/reports/{fmt}").status_code == 405


def test_report_filename_uses_a_utc_timestamp():
    now = datetime(2026, 12, 4, 8, 15, tzinfo=UTC)
    assert report_filename("csv", now) == "cloudguard-findings-20261204T081500Z.csv"
