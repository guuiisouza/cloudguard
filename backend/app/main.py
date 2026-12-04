"""FastAPI application factory.

Run from ``backend/``::

    uvicorn app.main:app --reload
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import app.checks as _registered_checks  # noqa: F401  (importing registers every check)
from app.api.routes_checks import router as checks_router
from app.api.routes_health import router as health_router
from app.api.routes_reports import router as reports_router
from app.api.routes_scan import router as scan_router
from app.config import Settings, get_settings

logger = logging.getLogger("cloudguard")

# The dashboard loads only same-origin files: this policy makes the browser
# refuse any external script, style, font, image or connection, so the UI
# works offline and cannot be turned into a data-exfiltration channel.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)
# FastAPI's interactive docs load Swagger UI/ReDoc assets from a CDN.
_DOCS_PATHS = ("/docs", "/redoc")


async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if not request.url.path.startswith(_DOCS_PATHS):
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    return response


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
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    # Routes read the Settings this app was built with (see app.api.deps).
    # dependency_overrides is deliberately NOT used: it is reserved for tests.
    app.state.settings = settings

    app.middleware("http")(security_headers)

    app.include_router(health_router)
    app.include_router(checks_router)
    app.include_router(scan_router)
    app.include_router(reports_router)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    _mount_frontend(app, settings.frontend_dir)
    return app


def _mount_frontend(app: FastAPI, frontend_dir: Path) -> None:
    """Serve the static dashboard at "/" without a catch-all mount.

    Mounting StaticFiles at "/" would swallow every unmatched path, including
    /api/* (a GET on a POST-only route would become 404 instead of 405).
    Only the asset folders are mounted, plus an explicit route for the page.
    """
    index = frontend_dir / "index.html"
    if not index.is_file():
        return
    for folder in ("css", "js"):
        if (frontend_dir / folder).is_dir():
            app.mount(f"/{folder}", StaticFiles(directory=frontend_dir / folder),
                      name=f"frontend-{folder}")

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(index)


app = create_app()
