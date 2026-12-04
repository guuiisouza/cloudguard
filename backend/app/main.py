"""FastAPI application factory.

Run from ``backend/``::

    uvicorn app.main:app --reload
"""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

import app.checks as _registered_checks  # noqa: F401  (importing registers every check)
from app.api.routes_checks import router as checks_router
from app.api.routes_health import router as health_router
from app.api.routes_scan import router as scan_router
from app.config import Settings, get_settings

logger = logging.getLogger("cloudguard")


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a generic 500. Details go to the server log, never to the client.

    The ``error_id`` lets an operator correlate the response with the log line
    without exposing the stack trace or any internal data.
    """
    error_id = uuid.uuid4().hex
    logger.exception(
        "unhandled error id=%s method=%s path=%s",
        error_id,
        request.method,
        request.url.path,
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "error_id": error_id},
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=settings.log_level)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AWS security auditor (demo mode uses simulated data only).",
        # Interactive docs are disabled in production to reduce attack surface.
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],  # POST /api/scan arrives in Phase 3
        allow_headers=["Content-Type"],
    )

    # Routes read the Settings this app was built with (see app.api.deps).
    # dependency_overrides is deliberately NOT used: it is reserved for tests.
    app.state.settings = settings

    app.include_router(health_router)
    app.include_router(checks_router)
    app.include_router(scan_router)
    app.add_exception_handler(Exception, unhandled_exception_handler)
    return app


app = create_app()
