from __future__ import annotations

import pytest

from app.checks.iam_user_mfa import IamUserMfaCheck
from app.core.models import FindingStatus, Severity

LOGIN = {"UserName": "u", "CreateDate": "2024-01-01T00:00:00+00:00",
         "PasswordResetRequired": False}
MFA = [{"UserName": "u", "SerialNumber": "arn:aws:iam::000000000000:mfa/u",
        "EnableDate": "2024-01-01T00:00:00+00:00"}]
ADMIN = {"PolicyName": "AdministratorAccess",
         "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
IAM_FULL = {"PolicyName": "IAMFullAccess", "PolicyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}
READ_ONLY = {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
FAKE_ADMIN = {"PolicyName": "AdministratorAccess",
              "PolicyArn": "arn:aws:iam::000000000000:policy/AdministratorAccess"}


def user(*, login=LOGIN, mfa=(), policies=(), name="u"):
    return {
        "UserName": name,
        "Arn": f"arn:aws:iam::000000000000:user/{name}",
        "LoginProfile": login,
        "MFADevices": list(mfa),
        "AttachedPolicies": list(policies),
    }


def evaluate(u):
    findings = IamUserMfaCheck().run({"iam_users": [u]})
    assert len(findings) == 1
    return findings[0]


@pytest.mark.parametrize(
    ("case", "status", "severity"),
    [
        (user(login=None), FindingStatus.NOT_APPLICABLE, Severity.INFO),
        (user(login=None, policies=[ADMIN]), FindingStatus.NOT_APPLICABLE, Severity.INFO),
        (user(mfa=MFA), FindingStatus.PASS, Severity.INFO),
        (user(mfa=MFA, policies=[ADMIN]), FindingStatus.PASS, Severity.INFO),
        (user(), FindingStatus.FAIL, Severity.HIGH),
        (user(policies=[READ_ONLY]), FindingStatus.FAIL, Severity.HIGH),
        (user(policies=[FAKE_ADMIN]), FindingStatus.FAIL, Severity.HIGH),
        (user(policies=[ADMIN]), FindingStatus.FAIL, Severity.CRITICAL),
        (user(policies=[READ_ONLY, IAM_FULL]), FindingStatus.FAIL, Severity.CRITICAL),
    ],
    ids=[
        "na-programmatic-only", "na-programmatic-admin",
        "pass-mfa", "pass-mfa-admin",
        "high-no-policies", "high-read-only", "high-customer-policy-named-admin",
        "critical-administrator-access", "critical-iam-full-access",
    ],
)
def test_severity_table(case, status, severity):
    finding = evaluate(case)
    assert finding.status is status
    assert finding.severity is severity


def test_fail_has_raw_evidence_and_mfa_commands():
    finding = evaluate(user(policies=[ADMIN], name="alice"))
    assert finding.resource_arn == "arn:aws:iam::000000000000:user/alice"
    assert finding.account_id == "000000000000"
    assert finding.region is None  # IAM is global
    assert finding.evidence["LoginProfile"] == LOGIN
    assert finding.evidence["MFADevices"] == []
    assert finding.evidence["admin_policies"] == ["AdministratorAccess"]
    assert "enable-mfa-device --user-name alice" in finding.remediation.cli_command
    assert "arn:aws:iam::000000000000:mfa/alice" in finding.remediation.cli_command


def test_missing_arn_uses_placeholder_account():
    u = user()
    del u["Arn"]
    finding = evaluate(u)
    assert finding.account_id is None
    assert "<account-id>" in finding.remediation.cli_command


def test_metadata_is_complete():
    meta = IamUserMfaCheck.metadata
    assert meta.id == "CG-IAM-001"
    assert meta.references and meta.tags
    assert "break-glass" in meta.false_positive_note.lower()
    assert "Identity Center" in meta.false_positive_note
