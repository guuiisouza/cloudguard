"""Report export endpoints.

The ScanResult to export travels in the request body; the server does not
run a new scan and keeps nothing. This follows the stateless design of
``POST /api/scan``: the client owns the result, so it exports exactly what
it is showing (including a filtered subset) and a second scan, which could
return different data, is never involved.

The body is validated against ``ScanResult`` (unknown fields rejected,
``finding_id`` verified), so a malformed body is a 422, never a 500.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from fastapi import APIRouter, Response

from app.core.models import ScanResult, utc_now
from app.reporting import CSV_MEDIA_TYPE, JSON_MEDIA_TYPE, export_csv, export_json

router = APIRouter(prefix="/api/reports", tags=["reports"])

_FILE_PREFIX = "cloudguard-findings"


def report_filename(extension: str, now: datetime | None = None) -> str:
    """``cloudguard-findings-<UTC timestamp>.<ext>``, e.g. ...-20261204T081500Z.csv."""
    stamp = (now or utc_now()).strftime("%Y%m%dT%H%M%SZ")
    return f"{_FILE_PREFIX}-{stamp}.{extension}"


def _download(
    result: ScanResult, export: Callable[[ScanResult], bytes], media_type: str, extension: str
) -> Response:
    return Response(
        content=export(result),
        media_type=media_type,
        headers={
            # The name is built from constants and a timestamp only, never
            # from request data, so it needs no escaping.
            "Content-Disposition": f'attachment; filename="{report_filename(extension)}"',
            # Reports describe security weaknesses: keep them out of caches.
            "Cache-Control": "no-store",
        },
    )


_RESPONSES = {422: {"description": "The body is not a valid ScanResult"}}


@router.post(
    "/csv",
    response_class=Response,
    responses={200: {"content": {"text/csv": {}}}, **_RESPONSES},
)
def export_csv_report(result: ScanResult) -> Response:
    return _download(result, export_csv, CSV_MEDIA_TYPE, "csv")


@router.post(
    "/json",
    response_class=Response,
    responses={200: {"content": {JSON_MEDIA_TYPE: {}}}, **_RESPONSES},
)
def export_json_report(result: ScanResult) -> Response:
    return _download(result, export_json, JSON_MEDIA_TYPE, "json")
