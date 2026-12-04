from __future__ import annotations

import pytest

from app.core.models import FindingStatus, Severity
from app.core.scoring import calculate_score

DEFAULTS = {
    "CG-S3-001": Severity.CRITICAL,
    "CG-EC2-001": Severity.CRITICAL,
    "CG-IAM-001": Severity.HIGH,
}


@pytest.fixture
def finding(make_finding):
    counter = iter(range(10_000))

    def _factory(status, severity=Severity.INFO, check_id="CG-S3-001"):
        return make_finding(check_id=check_id, status=status, severity=severity,
                            resource_id=f"r-{next(counter)}")

    return _factory


def test_no_failures_scores_100(finding):
    findings = [finding(FindingStatus.PASS), finding(FindingStatus.PASS, check_id="CG-IAM-001")]
    assert calculate_score(findings, DEFAULTS) == 100.0


def test_only_critical_failures_score_zero(finding):
    findings = [finding(FindingStatus.FAIL, Severity.CRITICAL) for _ in range(3)]
    assert calculate_score(findings, DEFAULTS) == 0.0


def test_mostly_critical_failures_score_low(finding):
    findings = [finding(FindingStatus.FAIL, Severity.CRITICAL) for _ in range(4)]
    findings.append(finding(FindingStatus.PASS, check_id="CG-IAM-001"))
    # 100 * (1 - 40 / 47)
    assert calculate_score(findings, DEFAULTS) == 14.9


def test_nothing_evaluated_is_none_not_100(finding):
    assert calculate_score([], DEFAULTS) is None
    only_excluded = [finding(FindingStatus.NOT_APPLICABLE), finding(FindingStatus.ERROR)]
    assert calculate_score(only_excluded, DEFAULTS) is None


def test_known_arithmetic(finding):
    findings = [
        finding(FindingStatus.FAIL, Severity.HIGH),                   # failed 7
        finding(FindingStatus.FAIL, Severity.LOW),                    # failed 1
        finding(FindingStatus.PASS, check_id="CG-EC2-001"),           # passed 10
        finding(FindingStatus.PASS, check_id="CG-IAM-001"),           # passed 7
        finding(FindingStatus.NOT_APPLICABLE, check_id="CG-IAM-001"), # excluded
    ]
    # 100 * (1 - 8 / 25) = 68.0
    assert calculate_score(findings, DEFAULTS) == 68.0


def test_pass_uses_check_default_severity_not_finding_severity(finding):
    findings = [
        finding(FindingStatus.FAIL, Severity.MEDIUM),                # failed 4
        finding(FindingStatus.PASS, Severity.INFO, "CG-S3-001"),     # passed 10 (default)
    ]
    # 100 * (1 - 4 / 14) = 71.428... -> 71.4
    assert calculate_score(findings, DEFAULTS) == 71.4


def test_unknown_check_falls_back_to_finding_severity(finding):
    findings = [
        finding(FindingStatus.FAIL, Severity.LOW, "CG-RDS-001"),     # failed 1
        finding(FindingStatus.PASS, Severity.MEDIUM, "CG-RDS-002"),  # passed 4 (fallback)
    ]
    assert calculate_score(findings, DEFAULTS) == 80.0


def test_fail_uses_finding_severity(finding):
    low = [finding(FindingStatus.FAIL, Severity.LOW), finding(FindingStatus.PASS)]
    critical = [finding(FindingStatus.FAIL, Severity.CRITICAL), finding(FindingStatus.PASS)]
    assert calculate_score(low, DEFAULTS) > calculate_score(critical, DEFAULTS)
