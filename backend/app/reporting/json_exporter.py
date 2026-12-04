"""JSON report exporter.

Pure function: ScanResult in, bytes out. No disk, no network, no HTTP.

The document is ``ScanResult`` serialized by pydantic, so it re-loads with
``ScanResult.model_validate_json`` (computed fields such as ``finding_id`` are
accepted and verified on input). Timestamps are UTC ISO 8601 (``...Z``) because
the models normalize every datetime to UTC.

Unlike the CSV exporter, values are NOT altered here: JSON is not interpreted
by spreadsheets, so the report keeps the exact collected data as evidence.
"""

from __future__ import annotations

from app.core.models import ScanResult

JSON_MEDIA_TYPE = "application/json"


def export_json(result: ScanResult) -> bytes:
    """Serialize a scan result as indented UTF-8 JSON."""
    return result.model_dump_json(indent=2).encode("utf-8")
