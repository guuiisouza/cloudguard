from __future__ import annotations

import json

import pytest

from app.checks.iam_policy_permissive import IamPolicyPermissiveCheck
from app.core.models import FindingStatus, Severity

ACCOUNT = "000000000000"


def allow(action=None, resource="*", *, not_action=None, condition=None, sid=None):
    statement = {"Effect": "Allow", "Resource": resource}
    if action is not None:
        statement["Action"] = action
    if not_action is not None:
        statement["NotAction"] = not_action
    if condition is not None:
        statement["Condition"] = condition
    if sid is not None:
        statement["Sid"] = sid
    return statement


def deny(action="*", resource="*", **extra):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def policy(*statements, name="p", arn=None, attachments=1, document=None):
    return {
        "PolicyName": name,
        "Arn": arn or f"arn:aws:iam::{ACCOUNT}:policy/{name}",
        "DefaultVersionId": "v1",
        "AttachmentCount": attachments,
        "PolicyVersion": {
            "Document": document if document is not None
            else {"Version": "2012-10-17", "Statement": list(statements)},
            "VersionId": "v1",
            "IsDefaultVersion": True,
        },
    }


def evaluate(p):
    findings = IamPolicyPermissiveCheck().run({"iam_policies": [p]})
    assert len(findings) == 1
    return findings[0]


PASS, FAIL = FindingStatus.PASS, FindingStatus.FAIL
CRIT, HIGH, INFO = Severity.CRITICAL, Severity.HIGH, Severity.INFO
BUCKET = "arn:aws:s3:::acme-reports/*"


@pytest.mark.parametrize(
    ("case", "status", "severity"),
    [
        # CRITICAL: full administrator
        (policy(allow("*")), FAIL, CRIT),
        (policy(allow(["*"], ["*"])), FAIL, CRIT),
        (policy(allow("*:*")), FAIL, CRIT),
        (policy(allow(["s3:GetObject", "*"])), FAIL, CRIT),
        (policy(allow("s3:*"), allow("*")), FAIL, CRIT),  # most severe statement wins
        # HIGH: whole-service wildcard on every resource
        (policy(allow("s3:*")), FAIL, HIGH),
        (policy(allow(["ec2:*", "s3:GetObject"])), FAIL, HIGH),
        (policy(allow("S3:*")), FAIL, HIGH),  # IAM actions are case-insensitive
        (policy(allow("iam:*")), FAIL, HIGH),
        # HIGH: iam:PassRole on every resource (privilege escalation)
        (policy(allow("iam:PassRole")), FAIL, HIGH),
        (policy(allow(["ec2:RunInstances", "iam:passrole"])), FAIL, HIGH),
        (policy(allow("iam:Pass*")), FAIL, HIGH),
        (policy(allow("iam:P?ssRole")), FAIL, HIGH),
        # HIGH: Allow + NotAction, whatever the resource
        (policy(allow(not_action="iam:*")), FAIL, HIGH),
        (policy(allow(not_action=["iam:*"], resource=BUCKET)), FAIL, HIGH),
        # PASS: specific actions or resources
        (policy(allow(["s3:GetObject", "s3:ListBucket"], [BUCKET])), PASS, INFO),
        (policy(allow("s3:*", BUCKET)), PASS, INFO),  # wildcard scoped to one bucket
        (policy(allow("*", BUCKET)), PASS, INFO),
        (policy(allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/app")), PASS, INFO),
        (policy(allow("s3:Get*")), PASS, INFO),  # partial wildcard: documented limitation
        (policy(allow("iam:GetRole")), PASS, INFO),
        # PASS: Deny only restricts, even with wildcards or NotAction
        (policy(deny()), PASS, INFO),
        (policy({"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"}), PASS, INFO),
        # PASS: empty or odd documents
        (policy(), PASS, INFO),
        (policy(document={"Version": "2012-10-17", "Statement": allow("s3:GetObject", BUCKET)}),
         PASS, INFO),
        (policy(document={"Version": "2012-10-17", "Statement": ["not-a-statement"]}),
         PASS, INFO),
    ],
    ids=[
        "critical-star", "critical-star-lists", "critical-star-colon-star",
        "critical-star-in-list", "critical-wins-over-high",
        "high-s3-star", "high-ec2-star-in-list", "high-uppercase-service", "high-iam-star",
        "high-passrole", "high-passrole-lowercase", "high-pass-wildcard",
        "high-passrole-question-mark",
        "high-notaction", "high-notaction-specific-resource",
        "pass-specific", "pass-service-star-scoped", "pass-star-scoped",
        "pass-passrole-scoped", "pass-partial-wildcard", "pass-read-action",
        "pass-deny-all", "pass-deny-notaction",
        "pass-no-statements", "pass-statement-as-object", "pass-non-dict-statement",
    ],
)
def test_severity_table(case, status, severity):
    finding = evaluate(case)
    assert finding.status is status
    assert finding.severity is severity


def test_passrole_description_explains_privilege_escalation():
    finding = evaluate(policy(allow("iam:PassRole", sid="Deploy"), name="ci"))
    assert "statement Deploy" in finding.description
    assert "privilege escalation" in finding.description
    assert "any role" in finding.description.lower()
    assert finding.evidence["issues"][0]["pattern"] == 'iam:passrole on "*"'


def test_iam_star_reports_service_wildcard_and_passrole():
    patterns = [i["pattern"] for i in evaluate(policy(allow("iam:*"))).evidence["issues"]]
    assert patterns == ['"iam:*" on "*"', 'iam:* on "*"']


def test_every_issue_is_listed_with_statement_labels():
    finding = evaluate(policy(allow("s3:*", sid="Data"), allow(not_action="iam:*")))
    labels = [(i["statement"], i["severity"]) for i in finding.evidence["issues"]]
    assert labels == [("Data", "HIGH"), ("#2", "HIGH")]


def test_condition_is_not_interpreted_but_flagged():
    finding = evaluate(policy(allow("*", condition={"Bool": {"aws:MultiFactorAuthPresent":
                                                               "true"}})))
    assert finding.status is FAIL and finding.severity is CRIT
    assert finding.evidence["issues"][0]["has_condition"] is True
    assert "Condition" in IamPolicyPermissiveCheck.metadata.false_positive_note


def test_aws_managed_policy_is_not_evaluated():
    finding = evaluate(policy(allow("*"), name="AdministratorAccess",
                              arn="arn:aws:iam::aws:policy/AdministratorAccess"))
    assert finding.status is FindingStatus.NOT_APPLICABLE
    assert finding.severity is INFO
    assert finding.account_id is None
    assert "AdministratorAccess" in IamPolicyPermissiveCheck.metadata.false_positive_note


def test_unattached_policy_is_reported_as_latent_risk():
    finding = evaluate(policy(allow("*"), attachments=0))
    assert finding.status is FAIL
    assert "not attached" in finding.description


def test_document_as_json_string_is_accepted():
    document = json.dumps({"Version": "2012-10-17", "Statement": [allow("*")]})
    assert evaluate(policy(document=document)).severity is CRIT


@pytest.mark.parametrize("document", ["{not json", 42])
def test_unreadable_document_is_an_error_not_a_pass(document):
    finding = evaluate(policy(document=document))
    assert finding.status is FindingStatus.ERROR


def test_missing_policy_version_is_an_error():
    p = policy(allow("*"))
    del p["PolicyVersion"]
    assert evaluate(p).status is FindingStatus.ERROR


def test_fail_has_evidence_and_remediation():
    finding = evaluate(policy(allow("s3:*"), name="data"))
    assert finding.resource_type == "AWS::IAM::ManagedPolicy"
    assert finding.resource_arn == f"arn:aws:iam::{ACCOUNT}:policy/data"
    assert finding.account_id == ACCOUNT
    assert finding.region is None  # IAM is global
    assert finding.evidence["Document"]["Statement"][0]["Action"] == "s3:*"
    assert finding.remediation.steps
    assert (f"create-policy-version --policy-arn arn:aws:iam::{ACCOUNT}:policy/data"
            in finding.remediation.cli_command)


def test_one_finding_per_policy():
    findings = IamPolicyPermissiveCheck().run(
        {"iam_policies": [policy(allow("*"), name="a"), policy(name="b")]})
    assert [(f.resource_id, f.status) for f in findings] == [("a", FAIL), ("b", PASS)]
