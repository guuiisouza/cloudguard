"""Shared pytest fixtures. No network, no AWS, no real credentials."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.models import (
    CheckMetadata,
    Finding,
    FindingStatus,
    Remediation,
    Severity,
)
from app.main import create_app


@pytest.fixture
def settings() -> Settings:
    # _env_file=None: tests must not depend on a developer's local .env file.
    return Settings(_env_file=None, environment="test", scan_mode="demo")


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    # raise_server_exceptions=False lets us assert on the sanitized 500 response.
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture
def make_metadata() -> Callable[..., CheckMetadata]:
    def _factory(**overrides: Any) -> CheckMetadata:
        data: dict[str, Any] = {
            "id": "CG-S3-001",
            "title": "S3 bucket without Block Public Access",
            "description": "Checks whether S3 Block Public Access is enabled.",
            "service": "s3",
            "default_severity": Severity.HIGH,
        }
        data.update(overrides)
        return CheckMetadata(**data)

    return _factory


@pytest.fixture
def make_finding() -> Callable[..., Finding]:
    def _factory(**overrides: Any) -> Finding:
        data: dict[str, Any] = {
            "check_id": "CG-S3-001",
            "title": "S3 bucket without Block Public Access",
            "severity": Severity.HIGH,
            "status": FindingStatus.FAIL,
            "service": "s3",
            "resource_id": "demo-bucket",
            "resource_type": "AWS::S3::Bucket",
            "description": "Block Public Access is disabled.",
            "evidence": {"PublicAccessBlockConfiguration": None},
            "remediation": Remediation(summary="Enable Block Public Access."),
        }
        data.update(overrides)
        return Finding(**data)

    return _factory
