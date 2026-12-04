from __future__ import annotations

import json

import pytest

from app.checks.s3_public_access import S3PublicAccessCheck
from app.core.models import FindingStatus, Severity

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
PAB_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
OWNER_GRANT = {"Grantee": {"Type": "CanonicalUser", "ID": "abc"}, "Permission": "FULL_CONTROL"}


def bucket(*, pab=PAB_ON, grants=None, policy=None, name="test-bucket"):
    return {
        "Name": name,
        "CreationDate": "2024-01-01T00:00:00+00:00",
        "BucketRegion": "us-east-1",
        "PublicAccessBlockConfiguration": pab,
        "Grants": [OWNER_GRANT, *(grants or [])],
        "Policy": json.dumps(policy) if isinstance(policy, dict) else policy,
    }


def group_grant(uri, permission):
    return {"Grantee": {"Type": "Group", "URI": uri}, "Permission": permission}


def policy(principal, action="s3:GetObject", effect="Allow", **extra):
    statement = {"Effect": effect, "Principal": principal, "Resource": "arn:aws:s3:::b/*"}
    if action is not None:
        statement["Action"] = action
    statement.update(extra)
    return {"Version": "2012-10-17", "Statement": [statement]}


def evaluate(b):
    findings = S3PublicAccessCheck().run({"s3_buckets": [b]})
    assert len(findings) == 1
    return findings[0]


@pytest.mark.parametrize(
    ("case", "status", "severity"),
    [
        # --- PASS ---------------------------------------------------------
        (bucket(), FindingStatus.PASS, Severity.INFO),
        (bucket(policy=policy({"AWS": "arn:aws:iam::111122223333:root"})),
         FindingStatus.PASS, Severity.INFO),
        (bucket(policy=policy("*", effect="Deny")), FindingStatus.PASS, Severity.INFO),
        # --- MEDIUM: no public grant, incomplete Block Public Access -------
        (bucket(pab=None), FindingStatus.FAIL, Severity.MEDIUM),
        (bucket(pab={**PAB_ON, "RestrictPublicBuckets": False}),
         FindingStatus.FAIL, Severity.MEDIUM),
        # --- HIGH: AuthenticatedUsers ------------------------------------------
        (bucket(pab=None, grants=[group_grant(AUTH_USERS, "READ")]),
         FindingStatus.FAIL, Severity.HIGH),
        (bucket(pab=None, grants=[group_grant(AUTH_USERS, "FULL_CONTROL")]),
         FindingStatus.FAIL, Severity.HIGH),
        # --- CRITICAL: AllUsers via ACL -------------------------------------
        (bucket(pab=None, grants=[group_grant(ALL_USERS, "READ")]),
         FindingStatus.FAIL, Severity.CRITICAL),
        (bucket(pab=None, grants=[group_grant(ALL_USERS, "WRITE")]),
         FindingStatus.FAIL, Severity.CRITICAL),
        (bucket(pab=None, grants=[group_grant(ALL_USERS, "WRITE_ACP")]),
         FindingStatus.FAIL, Severity.CRITICAL),
        # --- CRITICAL: Principal "*" via policy -----------------------------
        (bucket(pab=None, policy=policy("*")), FindingStatus.FAIL, Severity.CRITICAL),
        (bucket(pab=None, policy=policy({"AWS": "*"}, "s3:PutObject")),
         FindingStatus.FAIL, Severity.CRITICAL),
        (bucket(pab=None, policy=policy({"AWS": ["*"]}, ["s3:GetObject", "s3:ListBucket"])),
         FindingStatus.FAIL, Severity.CRITICAL),
        # --- highest vector wins ----------------------------------------------
        (bucket(pab=None, grants=[group_grant(AUTH_USERS, "READ"),
                                  group_grant(ALL_USERS, "READ")]),
         FindingStatus.FAIL, Severity.CRITICAL),
    ],
    ids=[
        "pass-all-flags", "pass-account-principal", "pass-deny-statement",
        "medium-no-pab", "medium-partial-pab",
        "high-authenticated-read", "high-authenticated-full",
        "critical-acl-read", "critical-acl-write", "critical-acl-write-acp",
        "critical-policy-star", "critical-policy-aws-star-write", "critical-policy-aws-list",
        "highest-vector-wins",
    ],
)
def test_severity_table(case, status, severity):
    finding = evaluate(case)
    assert finding.status is status
    assert finding.severity is severity


@pytest.mark.parametrize(
    ("action", "expected_access"),
    [
        ("s3:GetObject", "read"),
        ("s3:PutObject", "write"),
        ("s3:DeleteObject", "write"),
        ("s3:*", "write"),
        ("*", "write"),
        (None, "write"),  # NotAction with a public principal
    ],
)
def test_policy_access_classification(action, expected_access):
    extra = {"NotAction": "s3:DeleteBucket"} if action is None else {}
    finding = evaluate(bucket(pab=None, policy=policy("*", action, **extra)))
    vector = finding.evidence["public_access_vectors"][0]
    assert vector["access"] == expected_access
    assert finding.severity is Severity.CRITICAL


def test_policy_condition_is_flagged_but_still_reported():
    p = policy("*", Condition={"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})
    finding = evaluate(bucket(pab=None, policy=p))
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence["public_access_vectors"][0]["has_condition"] is True


def test_single_statement_object_is_supported():
    p = {"Version": "2012-10-17",
         "Statement": {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}}
    assert evaluate(bucket(pab=None, policy=p)).severity is Severity.CRITICAL


def test_invalid_policy_json_raises():
    with pytest.raises(ValueError, match="not valid JSON"):
        evaluate(bucket(policy="{not json"))


def test_fail_has_raw_evidence_and_actionable_remediation():
    finding = evaluate(bucket(pab=None, grants=[group_grant(ALL_USERS, "WRITE")], name="leaky"))
    assert finding.resource_arn == "arn:aws:s3:::leaky"
    assert finding.region == "us-east-1"
    assert finding.evidence["PublicAccessBlockConfiguration"] is None
    assert any(g["Permission"] == "WRITE" for g in finding.evidence["Grants"])
    assert len(finding.evidence["missing_block_public_access_flags"]) == 4
    assert finding.remediation.steps
    assert "put-public-access-block --bucket leaky" in finding.remediation.cli_command
    assert "put-bucket-acl --bucket leaky --acl private" in finding.remediation.cli_command


def test_metadata_is_complete():
    meta = S3PublicAccessCheck.metadata
    assert meta.id == "CG-S3-001"
    assert meta.references and meta.tags
    assert "Condition" in meta.false_positive_note
    assert "static website" in meta.false_positive_note
