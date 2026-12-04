"""CG-IAM-002 - Overly permissive customer managed policy.

Evaluates the default version of every policy the account authored. The
question is not "does broad access exist" but "did the account write a
policy that grants more than it needs". Each ``Allow`` statement is matched
against these patterns, and the policy takes the most severe one:

- ``Action: "*"`` on ``Resource: "*"``                     -> CRITICAL
- whole-service wildcard (``"s3:*"``) on ``Resource: "*"`` -> HIGH
- an action matching ``iam:PassRole`` on ``Resource: "*"`` -> HIGH
- ``NotAction`` (allow everything except the list)         -> HIGH
- none of the above                                        -> PASS

AWS managed policies (``arn:aws:iam::aws:policy/...``) are NOT evaluated
(NOT_APPLICABLE): their content is maintained by AWS and legitimate in
itself; the risk lies in who they are attached to, which is another check.
A policy whose document cannot be read is reported as ERROR, never PASS.

``Deny`` statements are ignored (they only restrict). ``Condition`` blocks
are not interpreted. Action names are case-insensitive in IAM, so matching
is done in lower case, with IAM wildcards (``*`` and ``?``).
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.checks.common import highest, make_finding
from app.core.models import (
    CheckMetadata,
    Finding,
    FindingStatus,
    Reference,
    Remediation,
    Severity,
)
from app.core.registry import CollectedData, registry

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"
FULL_WILDCARDS = {"*", "*:*"}
SERVICE_WILDCARD = re.compile(r"^[a-z0-9-]+:\*$")
# Lower case: IAM action names are case-insensitive.
ESCALATION_ACTION = "iam:passrole"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _matches(pattern: str, action: str) -> bool:
    """IAM wildcard match (``*`` any sequence, ``?`` one character), case-insensitive."""
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c)
                    for c in pattern.lower())
    return re.fullmatch(regex, action) is not None


def _document(policy: dict[str, Any]) -> dict[str, Any]:
    """The default version document. boto3 returns a dict; a JSON string is accepted too."""
    document = (policy.get("PolicyVersion") or {}).get("Document")
    if isinstance(document, str):
        document = json.loads(document)
    if not isinstance(document, dict):
        raise ValueError("policy document is missing")
    return document


def _statement_issues(index: int, statement: dict[str, Any]) -> list[dict[str, Any]]:
    """Every overly permissive pattern found in one statement."""
    if statement.get("Effect") != "Allow":
        return []
    label = statement.get("Sid") or f"#{index + 1}"
    has_condition = bool(statement.get("Condition"))
    issues: list[dict[str, Any]] = []

    def issue(severity: Severity, pattern: str, reason: str) -> None:
        issues.append({"statement": label, "severity": severity.value, "pattern": pattern,
                       "reason": reason, "has_condition": has_condition})

    if "NotAction" in statement:
        issue(Severity.HIGH, "NotAction",
              "Allow with NotAction grants every action of every service except the ones "
              "listed, including services and actions created in the future")

    actions = [str(a).lower() for a in _as_list(statement.get("Action"))]
    all_resources = "*" in _as_list(statement.get("Resource"))
    if not all_resources:
        return issues

    if any(a in FULL_WILDCARDS for a in actions):
        issue(Severity.CRITICAL, '"*" on "*"',
              "grants every action on every resource (full administrator)")
        return issues  # everything else is implied

    service_wildcards = sorted(a for a in actions if SERVICE_WILDCARD.fullmatch(a))
    for action in service_wildcards:
        issue(Severity.HIGH, f'"{action}" on "*"',
              f"grants every {action.split(':')[0]} action on every resource")

    pass_role = [a for a in actions if _matches(a, ESCALATION_ACTION)]
    if pass_role:
        issue(Severity.HIGH, f'{", ".join(pass_role)} on "*"',
              "iam:PassRole on any role allows privilege escalation: the principal can "
              "hand ANY role in the account, including administrative ones, to a service "
              "it controls (an EC2 instance, a Lambda function, a Glue job) and then act "
              "with that role's permissions")
    return issues


@registry.register
class IamPolicyPermissiveCheck:
    metadata = CheckMetadata(
        id="CG-IAM-002",
        title="Overly permissive customer managed policy",
        description=(
            "Detects customer managed IAM policies whose default version grants full "
            "administrator access, whole-service wildcards or iam:PassRole on every "
            "resource, or uses Allow with NotAction."
        ),
        service="iam",
        default_severity=Severity.HIGH,
        references=[
            Reference(
                title="Apply least-privilege permissions (IAM best practices)",
                url="https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            ),
            Reference(
                title="Grant a user permissions to pass a role to an AWS service",
                url="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html",
            ),
            Reference(
                title="IAM JSON policy elements: NotAction",
                url="https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html",
            ),
            Reference(
                title="Security Hub controls for IAM",
                url="https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html",
            ),
        ],
        false_positive_note=(
            "Only customer managed policies are evaluated. AWS managed policies such as "
            "AdministratorAccess are legitimate as policies; the risk is who they are "
            "attached to, which this check does not assess. Condition blocks are not "
            "interpreted: a statement restricted by a condition (source IP, MFA, tags, "
            "organization) is still reported, flagged with has_condition. Unattached "
            "policies are reported too (latent risk). Inline policies, permissions "
            "boundaries, SCPs and partial wildcards such as \"s3:Get*\" or role ARNs "
            "with wildcards are not evaluated, so a PASS is not proof of least privilege."
        ),
        tags=["iam", "identity", "least-privilege", "privilege-escalation"],
    )

    required_data = ("iam_policies",)

    def run(self, data: CollectedData) -> list[Finding]:
        return [self._evaluate(policy) for policy in data["iam_policies"]]

    def _evaluate(self, policy: dict[str, Any]) -> Finding:
        name = policy["PolicyName"]
        arn = policy.get("Arn")
        common: dict[str, Any] = {
            "resource_id": name,
            "resource_type": "AWS::IAM::ManagedPolicy",
            "resource_arn": arn,
            "account_id": _account_from_arn(arn),
        }
        base_evidence = {
            "PolicyName": name,
            "Arn": arn,
            "DefaultVersionId": policy.get("DefaultVersionId"),
            "AttachmentCount": policy.get("AttachmentCount"),
        }

        if (arn or "").startswith(AWS_MANAGED_PREFIX):
            return make_finding(
                self.metadata, status=FindingStatus.NOT_APPLICABLE, evidence=base_evidence,
                description=(f"'{name}' is an AWS managed policy; only policies authored by "
                             "the account are evaluated."),
                **common,
            )

        try:
            document = _document(policy)
        except ValueError as exc:  # json.JSONDecodeError is a ValueError
            return make_finding(
                self.metadata, status=FindingStatus.ERROR, evidence=base_evidence,
                description=(f"Policy '{name}': the default version document could not be "
                             f"read ({type(exc).__name__}); it was not evaluated."),
                **common,
            )

        statements = _as_list(document.get("Statement"))
        issues = [issue for index, statement in enumerate(statements)
                  if isinstance(statement, dict)
                  for issue in _statement_issues(index, statement)]
        evidence = {**base_evidence, "Document": document, "issues": issues}

        if not issues:
            return make_finding(
                self.metadata, status=FindingStatus.PASS, evidence=evidence,
                description=(f"Policy '{name}' has no Allow statement with full or service "
                             "wildcards, iam:PassRole on every resource, or NotAction."),
                **common,
            )

        severity = highest([Severity(i["severity"]) for i in issues])
        attached = policy.get("AttachmentCount")
        usage = (f"attached to {attached} identities" if attached
                 else "not attached to any identity (latent risk)")
        details = "; ".join(f"statement {i['statement']}: {i['pattern']}, {i['reason']}"
                            for i in issues)
        return make_finding(
            self.metadata, status=FindingStatus.FAIL, severity=severity, evidence=evidence,
            description=f"Customer managed policy '{name}' ({usage}) is overly permissive: "
                        f"{details}.",
            remediation=self._remediation(arn or name),
            **common,
        )

    @staticmethod
    def _remediation(arn: str) -> Remediation:
        return Remediation(
            summary="Replace wildcards with the specific actions and resource ARNs the "
                    "workload actually uses, then publish it as a new default version.",
            steps=[
                "Find the actions really used with IAM Access Analyzer policy generation "
                "or the 'last accessed' information of the identities using the policy.",
                "Replace \"*\" and \"service:*\" with explicit actions, and Resource \"*\" "
                "with specific ARNs.",
                "Restrict iam:PassRole to the exact role ARNs needed and add the "
                "iam:PassedToService condition.",
                "Rewrite Allow + NotAction as an explicit Allow list (keep NotAction "
                "only in Deny statements).",
                "Validate the new document with IAM Access Analyzer before publishing.",
            ],
            cli_command=(
                f"aws iam get-policy-version --policy-arn {arn} --version-id <default-version>\n"
                "aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY "
                "--policy-document file://least-privilege.json\n"
                f"aws iam create-policy-version --policy-arn {arn} "
                "--policy-document file://least-privilege.json --set-as-default"
            ),
            console_path="IAM > Policies > (policy) > Permissions > Edit",
        )


def _account_from_arn(arn: str | None) -> str | None:
    parts = (arn or "").split(":")
    return parts[4] if len(parts) > 4 and parts[4] and parts[4] != "aws" else None
