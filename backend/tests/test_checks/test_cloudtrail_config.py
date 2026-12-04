from __future__ import annotations

import pytest

from app.checks.cloudtrail_config import UNKNOWN_ACCOUNT, CloudTrailConfigCheck
from app.core.models import FindingStatus, Severity

ACCOUNT = "000000000000"
PASS, FAIL, ERROR = FindingStatus.PASS, FindingStatus.FAIL, FindingStatus.ERROR
CRIT, HIGH, MED, INFO = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.INFO


def trail(name="t", *, multi=True, logging=True, validation=True, status=True, **extra):
    t = {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/{name}",
        "HomeRegion": "us-east-1",
        "IsMultiRegionTrail": multi,
        "LogFileValidationEnabled": validation,
        "IsOrganizationTrail": False,
        "S3BucketName": "logs",
        **extra,
    }
    if status:
        t["TrailStatus"] = {"IsLogging": logging}
    return t


def run(*trails, account_id=ACCOUNT):
    return CloudTrailConfigCheck().run({"cloudtrail_trails": list(trails),
                                        "account_id": account_id})


def account_finding(*trails, account_id=ACCOUNT):
    findings = run(*trails, account_id=account_id)
    assert findings[0].resource_type == "AWS::::Account"
    return findings[0]


# --- account coverage (one finding per account) ----------------------------------


@pytest.mark.parametrize(
    ("trails", "status", "severity"),
    [
        ((), FAIL, CRIT),
        ((trail(logging=False),), FAIL, HIGH),
        ((trail(multi=False),), FAIL, HIGH),
        ((trail("a", multi=False), trail("b", logging=False)), FAIL, HIGH),
        ((trail(status=False),), FAIL, HIGH),  # unknown status never counts as coverage
        ((trail(),), PASS, INFO),
        ((trail(validation=False),), PASS, INFO),  # coverage ok; validation is per trail
        ((trail("a", multi=False), trail("b")), PASS, INFO),
    ],
    ids=[
        "critical-no-trail", "high-multi-region-stopped", "high-single-region-only",
        "high-none-both-ways", "high-status-unknown",
        "pass-multi-region-logging", "pass-coverage-without-validation",
        "pass-one-good-trail-among-others",
    ],
)
def test_account_coverage_table(trails, status, severity):
    finding = account_finding(*trails)
    assert finding.status is status
    assert finding.severity is severity


def test_account_finding_uses_the_account_id_as_resource():
    finding = account_finding()
    assert finding.resource_id == ACCOUNT
    assert finding.account_id == ACCOUNT
    assert finding.region is None and finding.resource_arn is None
    assert "90 days" in finding.description
    assert "--is-multi-region-trail" in finding.remediation.cli_command
    assert "--enable-log-file-validation" in finding.remediation.cli_command


def test_unknown_account_uses_a_stable_placeholder():
    finding = account_finding(account_id=None)
    assert finding.resource_id == UNKNOWN_ACCOUNT
    assert finding.account_id is None


def test_no_trail_produces_only_the_account_finding():
    assert len(run()) == 1


# --- each trail ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "status", "severity"),
    [
        (trail(logging=False), FAIL, CRIT),
        (trail(logging=False, validation=False), FAIL, CRIT),
        (trail(multi=False, logging=False), FAIL, CRIT),
        (trail(validation=False), FAIL, MED),
        (trail(multi=False, validation=False), FAIL, MED),
        (trail(validation=None), FAIL, MED),  # missing flag is not "enabled"
        (trail(), PASS, INFO),
        (trail(multi=False), PASS, INFO),  # single-region gap is reported at account level
        (trail(status=False), ERROR, INFO),
        (trail(TrailStatus={"LatestDeliveryTime": "x"}, status=False), ERROR, INFO),
    ],
    ids=[
        "critical-stopped", "critical-stopped-and-no-validation",
        "critical-stopped-single-region",
        "medium-no-validation", "medium-no-validation-single-region",
        "medium-validation-missing",
        "pass-multi-region", "pass-single-region",
        "error-no-status", "error-status-without-islogging",
    ],
)
def test_trail_table(case, status, severity):
    findings = run(case)
    assert len(findings) == 2  # account + trail
    finding = findings[1]
    assert finding.resource_type == "AWS::CloudTrail::Trail"
    assert finding.status is status
    assert finding.severity is severity


def test_validation_description_explains_integrity():
    finding = run(trail(validation=False))[1]
    assert "digest" in finding.description
    assert "validate-logs" in finding.description
    assert "investigation" in finding.description
    assert "--enable-log-file-validation" in finding.remediation.cli_command
    assert "start-logging" not in finding.remediation.cli_command


def test_stopped_trail_reports_when_and_asks_who():
    t = trail("audit", logging=False)
    t["TrailStatus"]["StopLoggingTime"] = "2025-10-02T18:21:00+00:00"
    finding = run(t)[1]
    assert "since 2025-10-02T18:21:00+00:00" in finding.description
    assert "start-logging --region us-east-1 --name audit" in finding.remediation.cli_command
    assert "StopLogging" in finding.remediation.steps[0]


def test_both_problems_are_listed():
    finding = run(trail(logging=False, validation=False))[1]
    assert "logging is stopped" in finding.description
    assert "validation is disabled" in finding.description
    assert finding.remediation.cli_command.count("aws cloudtrail") == 2


def test_trail_identity_fields():
    finding = run(trail("audit"))[1]
    assert finding.resource_id == "audit"
    assert finding.resource_arn == f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/audit"
    assert finding.region == "us-east-1"
    assert finding.account_id == ACCOUNT


def test_organization_trail_from_another_account_keeps_its_owner():
    t = trail("org", IsOrganizationTrail=True,
              TrailARN="arn:aws:cloudtrail:us-east-1:999999999999:trail/org")
    account, trail_finding = run(t)
    assert account.status is PASS  # an organization trail covers the member account
    assert trail_finding.account_id == "999999999999"


def test_missing_home_region_omits_the_region_flag():
    t = trail(validation=False)
    del t["HomeRegion"]
    finding = run(t)[1]
    assert finding.region is None
    assert "update-trail --name t" in finding.remediation.cli_command


def test_false_positive_note_mentions_organizations():
    assert "AWS Organizations" in CloudTrailConfigCheck.metadata.false_positive_note
