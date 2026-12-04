"""CG-S3-001 - S3 bucket allows public access.

Three exposure vectors are evaluated for every bucket:

1. Bucket policy: an ``Allow`` statement whose principal is ``*``.
2. Bucket ACL: grants to the ``AllUsers`` or ``AuthenticatedUsers`` groups.
3. Block Public Access: the four bucket-level flags.

Severity (one finding per bucket, highest vector wins):

- Anyone on the internet (policy ``*`` or ACL ``AllUsers``), read or write -> CRITICAL
- Any authenticated AWS principal (ACL ``AuthenticatedUsers``)            -> HIGH
- No public grant, but Block Public Access incomplete                       -> MEDIUM
- All four flags enabled and no public grant                                -> PASS
"""

from __future__ import annotations

import json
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

ALL_USERS_URI = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS_URI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

ACL_WRITE_PERMISSIONS = {"WRITE", "WRITE_ACP", "FULL_CONTROL"}
WRITE_ACTION_PREFIXES = ("s3:put", "s3:delete", "s3:restore", "s3:replicate", "s3:abort")
WILDCARD_ACTIONS = {"*", "s3:*"}


def _is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        values = aws if isinstance(aws, list) else [aws]
        return "*" in values
    return False


def _is_write_action(action: str) -> bool:
    lowered = action.lower()
    return lowered in WILDCARD_ACTIONS or lowered.startswith(WRITE_ACTION_PREFIXES)


def _policy_vectors(policy_raw: Any) -> list[dict[str, Any]]:
    if not policy_raw:
        return []
    try:
        policy = json.loads(policy_raw) if isinstance(policy_raw, str) else policy_raw
    except json.JSONDecodeError as exc:
        # Raising lets the engine record a check error instead of a false PASS.
        raise ValueError("bucket policy is not valid JSON") from exc

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    vectors = []
    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue
        if not _is_public_principal(statement.get("Principal")):
            continue
        actions = statement.get("Action")
        if actions is None:
            # NotAction with a public principal grants almost everything.
            access = "write"
        else:
            actions = [actions] if isinstance(actions, str) else actions
            access = "write" if any(_is_write_action(a) for a in actions) else "read"
        vectors.append(
            {
                "source": "bucket_policy",
                "grantee": "*",
                "access": access,
                "statement_sid": statement.get("Sid"),
                "has_condition": "Condition" in statement,
                "severity": Severity.CRITICAL.value,
            }
        )
    return vectors


def _acl_vectors(grants: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    vectors = []
    for grant in grants or []:
        grantee = grant.get("Grantee", {})
        if grantee.get("Type") != "Group":
            continue
        uri = grantee.get("URI")
        permission = grant.get("Permission", "")
        access = "write" if permission in ACL_WRITE_PERMISSIONS else "read"
        if uri == ALL_USERS_URI:
            grantee_name, severity = "AllUsers", Severity.CRITICAL
        elif uri == AUTHENTICATED_USERS_URI:
            grantee_name, severity = "AuthenticatedUsers", Severity.HIGH
        else:
            continue
        vectors.append(
            {
                "source": "bucket_acl",
                "grantee": grantee_name,
                "access": access,
                "permission": permission,
                "severity": severity.value,
            }
        )
    return vectors


def _missing_pab_flags(config: dict[str, Any] | None) -> list[str]:
    config = config or {}
    return [flag for flag in PAB_FLAGS if config.get(flag) is not True]


def _describe(name: str, severity: Severity, vectors: list[dict[str, Any]]) -> str:
    if severity is Severity.CRITICAL:
        kinds = sorted({f"{v['access']} via {v['source'].replace('_', ' ')}" for v in vectors
                        if v["grantee"] in ("*", "AllUsers")})
        return (f"Bucket '{name}' is accessible to anyone on the internet "
                f"({'; '.join(kinds)}).")
    if severity is Severity.HIGH:
        return (f"Bucket '{name}' grants access to any authenticated AWS principal "
                "(AuthenticatedUsers group), including accounts outside your organization.")
    return (f"Bucket '{name}' has no public grant, but Block Public Access is not fully "
            "enabled, so a future policy or ACL change could expose it.")


@registry.register
class S3PublicAccessCheck:
    metadata = CheckMetadata(
        id="CG-S3-001",
        title="S3 bucket allows public access",
        description=(
            "Evaluates each bucket's policy, ACL and Block Public Access settings to "
            "detect access granted to anyone on the internet or to any AWS account, "
            "and buckets missing Block Public Access as defense in depth."
        ),
        service="s3",
        default_severity=Severity.CRITICAL,
        references=[
            Reference(
                title="Blocking public access to your Amazon S3 storage",
                url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
            ),
            Reference(
                title="Access control list (ACL) overview",
                url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html",
            ),
            Reference(
                title="Bucket policies for Amazon S3",
                url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-policies.html",
            ),
            Reference(
                title="Security Hub controls for Amazon S3",
                url="https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html",
            ),
        ],
        false_positive_note=(
            "Some buckets are public by design (static websites, open datasets); confirm "
            "intent before remediating. Policy evaluation is simplified: Condition blocks "
            "(e.g. aws:SourceIp, aws:PrincipalOrgID, aws:SourceVpce) are not interpreted, "
            "so a statement with Principal '*' restricted by a condition is still reported. "
            "Account-level Block Public Access is not considered, and a public ACL or "
            "policy is reported even when IgnorePublicAcls/RestrictPublicBuckets would "
            "neutralize it."
        ),
        tags=["s3", "data-exposure", "public-access"],
    )

    required_data = ("s3_buckets",)

    def run(self, data: CollectedData) -> list[Finding]:
        return [self._evaluate(bucket) for bucket in data["s3_buckets"]]

    def _evaluate(self, bucket: dict[str, Any]) -> Finding:
        name = bucket["Name"]
        vectors = _policy_vectors(bucket.get("Policy")) + _acl_vectors(bucket.get("Grants"))
        missing_flags = _missing_pab_flags(bucket.get("PublicAccessBlockConfiguration"))

        common = {
            "resource_id": name,
            "resource_type": "AWS::S3::Bucket",
            "resource_arn": f"arn:aws:s3:::{name}",
            "region": bucket.get("BucketRegion"),
            "evidence": {
                "BucketRegion": bucket.get("BucketRegion"),
                "PublicAccessBlockConfiguration": bucket.get("PublicAccessBlockConfiguration"),
                "Grants": bucket.get("Grants"),
                "Policy": bucket.get("Policy"),
                "public_access_vectors": vectors,
                "missing_block_public_access_flags": missing_flags,
            },
        }

        if not vectors and not missing_flags:
            return make_finding(
                self.metadata,
                status=FindingStatus.PASS,
                description=(f"Bucket '{name}' has all Block Public Access settings "
                             "enabled and no public grant."),
                **common,
            )

        if vectors:
            severity = highest([Severity(v["severity"]) for v in vectors])
        else:
            severity = Severity.MEDIUM

        return make_finding(
            self.metadata,
            status=FindingStatus.FAIL,
            severity=severity,
            description=_describe(name, severity, vectors),
            remediation=self._remediation(name, vectors),
            **common,
        )

    @staticmethod
    def _remediation(name: str, vectors: list[dict[str, Any]]) -> Remediation:
        steps = [
            "Confirm whether the bucket is meant to be public (e.g. a static website).",
            "If it is not, enable all four Block Public Access settings on the bucket.",
        ]
        commands = [
            f"aws s3api put-public-access-block --bucket {name} "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,"
            "BlockPublicPolicy=true,RestrictPublicBuckets=true"
        ]
        if any(v["source"] == "bucket_acl" for v in vectors):
            steps.append("Remove the AllUsers/AuthenticatedUsers grants from the bucket ACL.")
            commands.append(f"aws s3api put-bucket-acl --bucket {name} --acl private")
        if any(v["source"] == "bucket_policy" for v in vectors):
            steps.append("Remove or restrict bucket policy statements with Principal '*'.")
        steps.append(
            "For content that must be public, serve it through CloudFront with Origin "
            "Access Control instead of a public bucket."
        )
        return Remediation(
            summary="Block public access to the bucket and remove public grants.",
            steps=steps,
            cli_command="\n".join(commands),
            console_path=f"S3 > Buckets > {name} > Permissions",
        )
