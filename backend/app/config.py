"""Application configuration.

All settings are read from environment variables prefixed with ``CLOUDGUARD_``
(optionally from a ``.env`` file at the repository root). Credentials are never
stored here: when real AWS access arrives (Phase 8) it will rely on the standard
AWS credential chain, outside of this module.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app import __version__

# backend/app/config.py -> parents[2] is the repository root.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
_DEFAULT_FRONTEND_DIR = _REPO_ROOT / "frontend"

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    """Typed runtime configuration for CloudGuard."""

    model_config = SettingsConfigDict(
        env_prefix="CLOUDGUARD_",
        env_file=_REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CloudGuard"
    app_version: str = __version__
    environment: Literal["development", "test", "production"] = "development"

    # "demo" reads local JSON fixtures; nothing touches the network.
    scan_mode: Literal["demo", "localstack", "aws"] = "demo"
    aws_region: str = "us-east-1"

    log_level: LogLevel = "INFO"
    # Accepts a comma-separated string or a JSON list in the env var.
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]
    fixtures_dir: Path = _DEFAULT_FIXTURES_DIR
    # Static dashboard served at "/". Not mounted if the directory is absent.
    frontend_dir: Path = _DEFAULT_FRONTEND_DIR

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: object) -> object:
        if isinstance(value, str):
            raw = value.strip()
            if raw.startswith("["):
                return json.loads(raw)
            return [origin.strip() for origin in raw.split(",") if origin.strip()]
        return value

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide Settings instance (cached after first call)."""
    return Settings()
