"""Scan endpoint.

The API is stateless by design: the full ScanResult is returned to the
caller and nothing is stored on the server. Clients keep, filter and compare
results themselves.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import get_app_settings
from app.collectors.factory import UnsupportedScanModeError, build_collector
from app.config import Settings
from app.core.engine import AuditEngine
from app.core.models import ScanResult

router = APIRouter(prefix="/api", tags=["scan"])


@router.post("/scan", response_model=ScanResult)
def run_scan(settings: Annotated[Settings, Depends(get_app_settings)]) -> ScanResult:
    try:
        collector = build_collector(settings)
    except UnsupportedScanModeError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="This scan mode is not implemented yet. Only 'demo' mode is available.",
        ) from None
    return AuditEngine(collector).run()
