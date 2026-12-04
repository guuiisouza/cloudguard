from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.core.models import CheckMetadata, Severity
from app.core.registry import (
    Check,
    CheckNotFoundError,
    CheckRegistry,
    DuplicateCheckError,
    InvalidCheckError,
    registry,
)


def _metadata(check_id: str, service: str) -> CheckMetadata:
    return CheckMetadata(
        id=check_id,
        title=f"Dummy check {check_id}",
        description="Test-only check.",
        service=service,
        default_severity=Severity.LOW,
    )


def _make_check_class(check_id: str, service: str) -> type:
    class DummyCheck:
        metadata = _metadata(check_id, service)

        def run(self, data):
            return []

    return DummyCheck


@pytest.fixture
def reg() -> CheckRegistry:
    # A fresh registry per test: never pollute the global one.
    return CheckRegistry()


def test_register_and_get(reg):
    cls = reg.register(_make_check_class("CG-S3-001", "s3"))
    check = reg.get("CG-S3-001")
    assert isinstance(check, cls)
    assert isinstance(check, Check)
    assert "CG-S3-001" in reg
    assert len(reg) == 1


def test_register_works_as_decorator(reg):
    @reg.register
    class S3Check:
        metadata = _metadata("CG-S3-002", "s3")

        def run(self, data):
            return []

    assert S3Check.__name__ == "S3Check"  # class returned unchanged
    assert reg.get("CG-S3-002").metadata.title == "Dummy check CG-S3-002"


def test_duplicate_id_raises(reg):
    reg.register(_make_check_class("CG-S3-001", "s3"))
    with pytest.raises(DuplicateCheckError, match="CG-S3-001"):
        reg.register(_make_check_class("CG-S3-001", "s3"))
    assert len(reg) == 1


def test_get_unknown_id_raises(reg):
    with pytest.raises(CheckNotFoundError):
        reg.get("CG-S3-999")


def test_list_is_sorted_and_filter_by_service(reg):
    for check_id, service in [
        ("CG-S3-002", "s3"),
        ("CG-IAM-001", "iam"),
        ("CG-S3-001", "s3"),
        ("CG-EC2-001", "ec2"),
    ]:
        reg.register(_make_check_class(check_id, service))

    assert [c.metadata.id for c in reg.list_checks()] == [
        "CG-EC2-001", "CG-IAM-001", "CG-S3-001", "CG-S3-002",
    ]
    assert [c.metadata.id for c in reg.by_service("S3")] == ["CG-S3-001", "CG-S3-002"]
    assert reg.by_service("rds") == []


def test_invalid_check_is_rejected(reg):
    class NoRun:
        metadata = _metadata("CG-S3-001", "s3")

    class BadMetadata:
        metadata = {"id": "CG-S3-001"}

        def run(self, data):
            return []

    with pytest.raises(InvalidCheckError):
        reg.register(NoRun)
    with pytest.raises(InvalidCheckError):
        reg.register(BadMetadata)


def test_global_registry_holds_the_explicitly_imported_checks():
    import app.checks  # noqa: F401  (explicit imports register the checks)

    assert [c.metadata.id for c in registry.list_checks()] == [
        "CG-CLOUDTRAIL-001", "CG-EC2-001", "CG-EC2-002", "CG-IAM-001", "CG-IAM-002",
        "CG-S3-001",
    ]


def test_boto3_is_only_imported_in_collectors():
    """Architecture guard: no module outside app/collectors/ may import boto3."""
    app_dir = Path(__file__).resolve().parents[1] / "app"
    offenders = []
    for path in app_dir.rglob("*.py"):
        if "collectors" in path.relative_to(app_dir).parts:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(n.split(".")[0] in {"boto3", "botocore"} for n in names):
                offenders.append(str(path.relative_to(app_dir)))
    assert offenders == []
