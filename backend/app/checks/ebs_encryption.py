"""CG-EC2-002 - EBS volume not encrypted.

- ``Encrypted: true``                                   -> PASS
- not encrypted and attached to an instance             -> HIGH
- not encrypted and not attached (``State: available``) -> MEDIUM

An attached volume holds live data of a running workload; a detached one is
still data at rest (often a forgotten copy), but nothing is using it now.
A missing ``Encrypted`` key is treated as not encrypted: absence of evidence
must not become a PASS.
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


def _attached_instances(volume: dict[str, Any]) -> list[str]:
    """Instances the volume is attached to (any attachment not already detached)."""
    return [a.get("InstanceId", "?") for a in volume.get("Attachments") or []
            if a.get("State") != "detached"]


def _name(volume: dict[str, Any]) -> str | None:
    return next((t.get("Value") for t in volume.get("Tags") or [] if t.get("Key") == "Name"),
                None)


@registry.register
class EbsEncryptionCheck:
    metadata = CheckMetadata(
        id="CG-EC2-002",
        title="EBS volume not encrypted",
        description=(
            "Detects EBS volumes without encryption at rest, rating volumes attached to "
            "an instance higher than detached ones."
        ),
        service="ec2",
        default_severity=Severity.HIGH,
        references=[
            Reference(
                title="Amazon EBS encryption",
                url="https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html",
            ),
            Reference(
                title="Enable Amazon EBS encryption by default",
                url="https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html",
            ),
            Reference(
                title="Security Hub controls for Amazon EC2",
                url="https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html",
            ),
        ],
        false_positive_note=(
            "Encryption at rest protects against access to the underlying storage, "
            "snapshots and discarded media; it does not protect against access through "
            "the operating system of the instance nor against compromised credentials "
            "with permission to use the volume or its KMS key. Volumes created before "
            "encryption by default was adopted may already be part of a planned "
            "migration. The check does not evaluate which KMS key is used."
        ),
        tags=["ec2", "ebs", "encryption", "data-protection"],
    )

    required_data = ("ebs_volumes",)

    def run(self, data: CollectedData) -> list[Finding]:
        account_id = data.get("account_id")
        return [self._evaluate(region, volume, account_id)
                for region, volumes in data["ebs_volumes"].items()
                for volume in volumes]

    def _evaluate(self, region: str, volume: dict[str, Any], account_id: str | None) -> Finding:
        volume_id = volume["VolumeId"]
        name = _name(volume)
        label = f"'{name}' ({volume_id})" if name else volume_id
        instances = _attached_instances(volume)
        encrypted = volume.get("Encrypted") is True

        common = {
            "resource_id": volume_id,
            "resource_type": "AWS::EC2::Volume",
            "resource_arn": (f"arn:aws:ec2:{region}:{account_id}:volume/{volume_id}"
                             if account_id else None),
            "region": region,
            "account_id": account_id,
            "evidence": {
                "VolumeId": volume_id,
                "Encrypted": volume.get("Encrypted"),
                "KmsKeyId": volume.get("KmsKeyId"),
                "State": volume.get("State"),
                "Attachments": volume.get("Attachments") or [],
                "Size": volume.get("Size"),
                "CreateTime": volume.get("CreateTime"),
            },
        }

        if encrypted:
            return make_finding(
                self.metadata, status=FindingStatus.PASS,
                description=f"EBS volume {label} is encrypted at rest.",
                **common,
            )

        if instances:
            severity = Severity.HIGH
            where = (f"is attached to {', '.join(instances)}, so a running workload "
                     "stores data on it unencrypted")
        else:
            severity = Severity.MEDIUM
            where = "is not attached to any instance (data at rest, possibly a forgotten copy)"
        return make_finding(
            self.metadata, status=FindingStatus.FAIL, severity=severity,
            description=f"EBS volume {label} is not encrypted and {where}.",
            remediation=self._remediation(region, volume_id, attached=bool(instances)),
            **common,
        )

    @staticmethod
    def _remediation(region: str, volume_id: str, *, attached: bool) -> Remediation:
        steps = [
            "An existing volume cannot be encrypted in place: create a snapshot, copy it "
            "with encryption enabled and create a new volume from the encrypted copy.",
            "Enable EBS encryption by default in every region so new volumes are "
            "always encrypted.",
        ]
        if attached:
            steps.insert(1, "Plan a maintenance window: stop the instance, swap the volume "
                            "for the encrypted one and verify the workload.")
        else:
            steps.insert(0, "Confirm whether the detached volume is still needed; if not, "
                            "snapshot it for retention (encrypted) and delete it.")
        return Remediation(
            summary="Replace the volume with an encrypted copy and enable EBS encryption "
                    "by default.",
            steps=steps,
            cli_command=(
                f"aws ec2 create-snapshot --region {region} --volume-id {volume_id}\n"
                f"aws ec2 copy-snapshot --region {region} --source-region {region} "
                "--source-snapshot-id <snapshot-id> --encrypted\n"
                f"aws ec2 enable-ebs-encryption-by-default --region {region}"
            ),
            console_path=f"EC2 > Elastic Block Store > Volumes > {volume_id}",
        )
