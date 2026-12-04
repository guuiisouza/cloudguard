from __future__ import annotations

import pytest

from app.checks.ebs_encryption import EbsEncryptionCheck
from app.core.models import FindingStatus, Severity

ACCOUNT = "000000000000"
ATTACHED = {"InstanceId": "i-1", "Device": "/dev/xvda", "State": "attached"}


def volume(*, encrypted=False, attachments=(), name=None, drop_encrypted=False):
    v = {
        "VolumeId": "vol-1",
        "Encrypted": encrypted,
        "State": "in-use" if attachments else "available",
        "Attachments": list(attachments),
        "Size": 8,
    }
    if name:
        v["Tags"] = [{"Key": "Env", "Value": "prod"}, {"Key": "Name", "Value": name}]
    if drop_encrypted:
        del v["Encrypted"]
    return v


def evaluate(v, region="us-east-1", account_id=ACCOUNT):
    data = {"ebs_volumes": {region: [v]}, "account_id": account_id}
    findings = EbsEncryptionCheck().run(data)
    assert len(findings) == 1
    return findings[0]


@pytest.mark.parametrize(
    ("case", "status", "severity"),
    [
        (volume(encrypted=True), FindingStatus.PASS, Severity.INFO),
        (volume(encrypted=True, attachments=[ATTACHED]), FindingStatus.PASS, Severity.INFO),
        (volume(attachments=[ATTACHED]), FindingStatus.FAIL, Severity.HIGH),
        (volume(attachments=[{**ATTACHED, "State": "attaching"}]), FindingStatus.FAIL,
         Severity.HIGH),
        (volume(attachments=[{**ATTACHED, "State": "detaching"}]), FindingStatus.FAIL,
         Severity.HIGH),
        (volume(attachments=[{**ATTACHED, "State": "detached"}]), FindingStatus.FAIL,
         Severity.MEDIUM),
        (volume(), FindingStatus.FAIL, Severity.MEDIUM),
        (volume(drop_encrypted=True), FindingStatus.FAIL, Severity.MEDIUM),
        (volume(encrypted="true"), FindingStatus.FAIL, Severity.MEDIUM),  # only real True
    ],
    ids=[
        "pass-encrypted-detached", "pass-encrypted-attached",
        "high-attached", "high-attaching", "high-detaching",
        "medium-detached-attachment", "medium-available",
        "medium-missing-encrypted-key", "medium-non-boolean",
    ],
)
def test_severity_table(case, status, severity):
    finding = evaluate(case)
    assert finding.status is status
    assert finding.severity is severity


def test_attached_finding_names_the_instance_and_has_raw_evidence():
    finding = evaluate(volume(attachments=[ATTACHED], name="db-data"))
    assert "'db-data' (vol-1)" in finding.description
    assert "i-1" in finding.description
    assert finding.evidence["Encrypted"] is False
    assert finding.evidence["Attachments"] == [ATTACHED]
    assert any("maintenance window" in s for s in finding.remediation.steps)


def test_detached_finding_suggests_deleting_if_unused():
    finding = evaluate(volume())
    assert "not attached" in finding.description
    assert "still needed" in finding.remediation.steps[0]


def test_region_account_and_arn():
    finding = evaluate(volume(), region="sa-east-1")
    assert finding.region == "sa-east-1"
    assert finding.account_id == ACCOUNT
    assert finding.resource_arn == f"arn:aws:ec2:sa-east-1:{ACCOUNT}:volume/vol-1"
    assert finding.resource_type == "AWS::EC2::Volume"
    assert "--region sa-east-1 --volume-id vol-1" in finding.remediation.cli_command
    assert "enable-ebs-encryption-by-default" in finding.remediation.cli_command


def test_unknown_account_leaves_arn_empty():
    finding = evaluate(volume(), account_id=None)
    assert finding.resource_arn is None


def test_every_region_is_evaluated():
    data = {"account_id": ACCOUNT,
            "ebs_volumes": {"us-east-1": [volume()], "sa-east-1": [volume(encrypted=True)],
                            "eu-west-1": []}}
    findings = EbsEncryptionCheck().run(data)
    assert [(f.region, f.status) for f in findings] == [
        ("us-east-1", FindingStatus.FAIL), ("sa-east-1", FindingStatus.PASS)]


def test_false_positive_note_covers_os_access_and_migrations():
    note = EbsEncryptionCheck.metadata.false_positive_note
    assert "operating system" in note and "credentials" in note and "migration" in note
