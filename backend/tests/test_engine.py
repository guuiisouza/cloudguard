from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.checks.common import make_finding
from app.collectors.base import BaseCollector, CollectorError
from app.collectors.mock_collector import MockCollector
from app.core.engine import AuditEngine
from app.core.models import (
    CheckMetadata,
    FindingStatus,
    Remediation,
    ScanMode,
    Severity,
)
from app.core.registry import CheckRegistry
from app.core.registry import registry as global_registry


class FakeCollector(BaseCollector):
    """In-memory collector; any value that is an Exception is raised instead."""

    def __init__(self, s3=(), groups=None, users=(), account_id="111122223333"):
        super().__init__(account_id=account_id, regions=("us-east-1",))
        self._s3, self._users = s3, users
        self._groups = groups if groups is not None else {"us-east-1": []}
        self.calls = 0

    @property
    def mode(self):
        return ScanMode.DEMO

    def _value(self, value):
        self.calls += 1
        if isinstance(value, Exception):
            raise value
        return list(value)

    def s3_buckets(self):
        return self._value(self._s3)

    def security_groups(self, region):
        return self._value(self._groups[region])

    def iam_users(self):
        return self._value(self._users)


def _metadata(check_id, service, severity=Severity.HIGH):
    return CheckMetadata(id=check_id, title=f"Test {check_id}", description="Test check.",
                         service=service, default_severity=severity)


def _check(check_id, service, behavior):
    class TestCheck:
        metadata = _metadata(check_id, service)

        def run(self, data):
            return behavior(self.metadata, data)

    TestCheck.__name__ = f"Check_{check_id.replace('-', '_')}"
    return TestCheck


def one_per_bucket(meta, data):
    return [
        make_finding(meta, status=FindingStatus.FAIL, severity=Severity.HIGH,
                     resource_id=b["Name"], resource_type="AWS::S3::Bucket",
                     description="test", remediation=Remediation(summary="fix"))
        for b in data["s3_buckets"]
    ]


def one_pass_per_user(meta, data):
    return [
        make_finding(meta, status=FindingStatus.PASS, resource_id=u["UserName"],
                     resource_type="AWS::IAM::User", description="ok")
        for u in data["iam_users"]
    ]


def boom(meta, data):
    raise RuntimeError("secret internal detail /etc/path")


def bad_result(meta, data):
    return {"not": "a list"}


@pytest.fixture
def registry():
    return CheckRegistry()


def test_runs_every_registered_check(registry):
    registry.register(_check("CG-S3-901", "s3", one_per_bucket))
    registry.register(_check("CG-IAM-901", "iam", one_pass_per_user))
    collector = FakeCollector(s3=[{"Name": "a"}, {"Name": "b"}], users=[{"UserName": "u"}])

    result = AuditEngine(collector, registry=registry).run()

    assert result.errors == []
    assert {f.check_id for f in result.findings} == {"CG-S3-901", "CG-IAM-901"}
    assert result.summary.total_findings == 3
    assert result.summary.by_status[FindingStatus.FAIL] == 2
    assert result.summary.by_status[FindingStatus.PASS] == 1
    assert result.summary.by_severity[Severity.HIGH] == 2
    # FAIL HIGH x2 (14) vs PASS default HIGH x1 (7): 100 * (1 - 14/21)
    assert result.summary.score == 33.3
    assert result.mode is ScanMode.DEMO and result.regions == ["us-east-1"]


def test_data_is_collected_once(registry):
    registry.register(_check("CG-S3-901", "s3", one_per_bucket))
    registry.register(_check("CG-S3-902", "s3", one_per_bucket))
    collector = FakeCollector(s3=[{"Name": "a"}])
    AuditEngine(collector, registry=registry).run()
    assert collector.calls == 3  # s3 + one region of security groups + iam, not per check


def test_failing_check_is_isolated(registry):
    registry.register(_check("CG-S3-901", "s3", one_per_bucket))
    registry.register(_check("CG-S3-902", "s3", boom))
    registry.register(_check("CG-IAM-901", "iam", one_pass_per_user))
    collector = FakeCollector(s3=[{"Name": "a"}], users=[{"UserName": "u"}])

    result = AuditEngine(collector, registry=registry).run()

    assert result.errors == ["CG-S3-902: check failed (RuntimeError)"]
    assert {f.check_id for f in result.findings} == {"CG-S3-901", "CG-IAM-901"}
    assert "secret internal detail" not in str(result.model_dump())


def test_invalid_check_result_is_recorded(registry):
    registry.register(_check("CG-S3-903", "s3", bad_result))
    result = AuditEngine(FakeCollector(), registry=registry).run()
    assert result.errors == ["CG-S3-903: check returned an invalid result"]
    assert result.findings == []
    assert result.summary.score is None


def test_collection_failure_skips_only_dependent_checks(registry):
    registry.register(_check("CG-S3-901", "s3", one_per_bucket))
    registry.register(_check("CG-IAM-901", "iam", one_pass_per_user))
    collector = FakeCollector(s3=[{"Name": "a"}], users=CollectorError("iam fixture missing"))

    result = AuditEngine(collector, registry=registry).run()

    assert "collector: failed to collect iam_users (CollectorError)" in result.errors
    assert "CG-IAM-901: skipped, required data 'iam_users' unavailable" in result.errors
    assert [f.check_id for f in result.findings] == ["CG-S3-901"]


def test_account_id_is_filled_from_collector(registry):
    registry.register(_check("CG-S3-901", "s3", one_per_bucket))
    result = AuditEngine(FakeCollector(s3=[{"Name": "a"}]), registry=registry).run()
    assert result.account_id == "111122223333"
    assert result.findings[0].account_id == "111122223333"


def test_findings_are_sorted_fail_first_then_severity(registry):
    def mixed(meta, data):
        def mk(rid, status, severity=None):
            return make_finding(meta, status=status, severity=severity, resource_id=rid,
                                resource_type="T", description="d",
                                remediation=Remediation(summary="r"))
        return [mk("p", FindingStatus.PASS), mk("low", FindingStatus.FAIL, Severity.LOW),
                mk("na", FindingStatus.NOT_APPLICABLE),
                mk("crit", FindingStatus.FAIL, Severity.CRITICAL)]

    registry.register(_check("CG-S3-901", "s3", mixed))
    result = AuditEngine(FakeCollector(), registry=registry).run()
    assert [f.resource_id for f in result.findings] == ["crit", "low", "p", "na"]


def test_uses_injected_clock(registry):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    times = iter([start, start + timedelta(seconds=1.5)])
    result = AuditEngine(FakeCollector(), registry=registry, clock=lambda: next(times)).run()
    assert result.started_at == start
    assert result.duration_seconds == 1.5


def test_real_checks_on_demo_fixtures(settings):
    import app.checks  # noqa: F401

    result = AuditEngine(MockCollector(settings.fixtures_dir), registry=global_registry).run()
    assert result.errors == []
    assert {f.check_id for f in result.findings} == {"CG-S3-001", "CG-EC2-001", "CG-IAM-001"}
    statuses = {f.status for f in result.findings}
    assert {FindingStatus.FAIL, FindingStatus.PASS, FindingStatus.NOT_APPLICABLE} <= statuses
    assert result.summary.total_findings == len(result.findings)
    assert sum(result.summary.by_status.values()) == result.summary.total_findings
    assert result.summary.score is not None and 0 <= result.summary.score <= 100
