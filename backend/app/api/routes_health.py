"""Health-check endpoint.

Exposes only non-sensitive information: no account id, region, paths,
environment name or configuration values.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.api.deps import get_app_settings
from app.config import Settings
from app.core.models import ScanMode, utc_now

router = APIRouter(prefix="/api", tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    scan_mode: ScanMode
    timestamp: datetime


@router.get("/health", response_model=HealthResponse)
def health(settings: Annotated[Settings, Depends(get_app_settings)]) -> HealthResponse:
    return HealthResponse(
        status="ok",
        version=settings.app_version,
        scan_mode=ScanMode(settings.scan_mode),
        timestamp=utc_now(),
    )
