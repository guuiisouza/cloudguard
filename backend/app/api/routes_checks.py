"""Check catalog endpoint."""

from __future__ import annotations

from fastapi import APIRouter

from app.core.models import CheckMetadata
from app.core.registry import registry

router = APIRouter(prefix="/api", tags=["checks"])


@router.get("/checks", response_model=list[CheckMetadata])
def list_checks() -> list[CheckMetadata]:
    return [check.metadata for check in registry.list_checks()]
