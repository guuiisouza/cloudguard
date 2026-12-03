"""Shared FastAPI dependencies."""

from __future__ import annotations

from fastapi import Request

from app.config import Settings, get_settings


def get_app_settings(request: Request) -> Settings:
    """Return the Settings the running app was built with.

    ``create_app()`` stores them in ``app.state.settings``. If the app was
    created without that (should not happen), fall back to the cached
    process-wide ``get_settings()``.
    """
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()
