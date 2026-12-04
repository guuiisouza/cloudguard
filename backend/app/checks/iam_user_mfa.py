"""CG-IAM-001 - IAM user with console access but no MFA.

- No ``LoginProfile`` (programmatic access only)        -> NOT_APPLICABLE
- Console access and at least one MFA device            -> PASS
- Console access, no MFA, administrative policy attached -> CRITICAL
- Console access, no MFA, no administrative policy       -> HIGH

Administrative policies are matched by the exact AWS-managed ARN, so a
customer-managed policy that merely reuses the name is not mistaken for it.
"""

from __future__ import annotations

from typing import Any

from app.checks.common import make_finding
from app.core.models import (
    CheckMetadata,
    Finding,
    FindingStatus,
    Reference,
    Remediation,
    Severity,
)
from app.core.registry import CollectedData, registry

# AdministratorAccess grants everything; IAMFullAccess lets the user grant
# themselves everything (privilege escalation), so both count as admin.
ADMIN_POLICY_ARNS = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
}


def _account_from_arn(arn: str | None) -> str | None:
    parts = (arn or "").split(":")
    return parts[4] if len(parts) > 4 and parts[4] else None


@registry.register
class IamUserMfaCheck:
    metadata = CheckMetadata(
        id="CG-IAM-001",
        title="IAM user without MFA",
        description=(
            "Detects IAM users that can sign in to the AWS Management Console with a "
            "password but have no MFA device, rating users with administrative "
            "policies as critical."
        ),
        service="iam",
        default_severity=Severity.HIGH,
        references=[
            Reference(
                title="AWS Multi-factor authentication in IAM",
                url="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html",
            ),
            Reference(
                title="Security best practices in IAM",
                url="https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            ),
            Reference(
                title="Security Hub controls for IAM",
                url="https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html",
            ),
        ],
        false_positive_note=(
            "Break-glass accounts may intentionally rely on a hardware MFA kept out of "
            "band or on other controls. In environments that use IAM Identity Center or "
            "federation, local IAM users are the exception and MFA is enforced by the "
            "identity provider. Only directly attached managed policies are inspected: "
            "admin rights inherited from groups or inline policies are not detected, "
            "which may under-rate a user as HIGH instead of CRITICAL."
        ),
        tags=["iam", "identity", "mfa", "authentication"],
    )

    required_data = ("iam_users",)

    def run(self, data: CollectedData) -> list[Finding]:
        return [self._evaluate(user) for user in data["iam_users"]]

    def _evaluate(self, user: dict[str, Any]) -> Finding:
        name = user["UserName"]
        arn = user.get("Arn")
        login_profile = user.get("LoginProfile")
        mfa_devices = user.get("MFADevices") or []
        attached = user.get("AttachedPolicies") or []
        admin_policies = [p.get("PolicyName") for p in attached
                          if p.get("PolicyArn") in ADMIN_POLICY_ARNS]

        common = {
            "resource_id": name,
            "resource_type": "AWS::IAM::User",
            "resource_arn": arn,
            "account_id": _account_from_arn(arn),
            "evidence": {
                "UserName": name,
                "LoginProfile": login_profile,
                "MFADevices": mfa_devices,
                "AttachedPolicies": attached,
                "admin_policies": admin_policies,
            },
        }

        if not login_profile:
            return make_finding(
                self.metadata,
                status=FindingStatus.NOT_APPLICABLE,
                description=(f"User '{name}' has no console password (programmatic access "
                             "only); console MFA does not apply."),
                **common,
            )

        if mfa_devices:
            return make_finding(
                self.metadata,
                status=FindingStatus.PASS,
                description=f"User '{name}' has console access protected by MFA.",
                **common,
            )

        severity = Severity.CRITICAL if admin_policies else Severity.HIGH
        privilege = (f"administrative policy attached ({', '.join(admin_policies)})"
                     if admin_policies else "no administrative policy attached")
        return make_finding(
            self.metadata,
            status=FindingStatus.FAIL,
            severity=severity,
            description=(f"User '{name}' can sign in to the console with only a password "
                         f"and has no MFA device; {privilege}."),
            remediation=self._remediation(name, _account_from_arn(arn)),
            **common,
        )

    @staticmethod
    def _remediation(name: str, account_id: str | None) -> Remediation:
        account = account_id or "<account-id>"
        return Remediation(
            summary="Enable MFA for the user, or remove console access if it is not needed.",
            steps=[
                "If the user does not need the console, delete the login profile instead.",
                "Otherwise register an MFA device (virtual, FIDO2 security key or hardware).",
                "Enforce MFA with an IAM policy that denies actions when "
                "aws:MultiFactorAuthPresent is false.",
                "Prefer IAM Identity Center for human users instead of local IAM users.",
            ],
            cli_command=(
                f"aws iam create-virtual-mfa-device --virtual-mfa-device-name {name} "
                "--outfile qr-code.png --bootstrap-method QRCodePNG\n"
                f"aws iam enable-mfa-device --user-name {name} "
                f"--serial-number arn:aws:iam::{account}:mfa/{name} "
                "--authentication-code1 <code1> --authentication-code2 <code2>"
            ),
            console_path=(f"IAM > Users > {name} > Security credentials > "
                          "Multi-factor authentication"),
        )
