"""Guards the quality of the demo: the fixtures must keep showing every outcome."""

from __future__ import annotations

import pytest

import app.checks  # noqa: F401  (registers the checks)
from app.collectors.mock_collector import MockCollector
from app.core.engine import AuditEngine
from app.core.models import FindingStatus, Severity


@pytest.fixture(scope="module")
def demo_result():
    from app.config import Settings

    settings = Settings(_env_file=None)
    return AuditEngine(MockCollector(settings.fixtures_dir)).run()


def test_demo_scan_has_no_errors(demo_result):
    assert demo_result.errors == []


@pytest.mark.parametrize(
    "severity", [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
)
def test_demo_has_a_failure_of_every_severity(demo_result, severity):
    assert any(f.status is FindingStatus.FAIL and f.severity is severity
               for f in demo_result.findings)


@pytest.mark.parametrize("status", [FindingStatus.PASS, FindingStatus.NOT_APPLICABLE])
def test_demo_has_pass_and_not_applicable(demo_result, status):
    assert any(f.status is status for f in demo_result.findings)


def test_every_check_produces_a_pass(demo_result):
    passing = {f.check_id for f in demo_result.findings if f.status is FindingStatus.PASS}
    assert passing == {"CG-S3-001", "CG-EC2-001", "CG-IAM-001"}


def test_every_failure_is_actionable(demo_result):
    for finding in demo_result.findings:
        if finding.status is FindingStatus.FAIL:
            assert finding.evidence, finding.resource_id
            assert finding.remediation.steps, finding.resource_id
            assert finding.remediation.cli_command, finding.resource_id


def test_demo_fixtures_produce_exactly_19_findings(demo_result):
    """Pins the size of the demo. Changing the fixtures must update this on purpose."""
    assert len(demo_result.findings) == 19
    assert demo_result.summary.by_status[FindingStatus.FAIL] == 11
    assert demo_result.summary.by_status[FindingStatus.PASS] == 7
    assert demo_result.summary.by_status[FindingStatus.NOT_APPLICABLE] == 1


def test_demo_uses_the_placeholder_account(demo_result):
    assert demo_result.account_id == "000000000000"
    assert {f.account_id for f in demo_result.findings} == {"000000000000"}
