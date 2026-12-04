"""CG-CLOUDTRAIL-001 - CloudTrail misconfiguration.

The first account-level check. Two questions are asked, each with its own
resource, so that one finding never mixes two different problems:

1. Account coverage (one finding per account; ``resource_id`` = account id,
   ``resource_type`` = ``AWS::::Account``):

   - no trail at all                              -> CRITICAL
   - no multi-region trail that is logging        -> HIGH
   - a multi-region trail is logging              -> PASS

2. Each trail (one finding per trail; ``resource_id`` = trail name):

   - ``IsLogging`` false (trail stopped)           -> CRITICAL
   - ``LogFileValidationEnabled`` false            -> MEDIUM
   - logging with validation                       -> PASS
   - status unavailable                            -> ERROR (never PASS)

So "multi-region, logging and validated" yields PASS on both levels. The
account id comes from the collected data (``account_id``); if unknown,
``resource_id`` falls back to ``"current-account"``.
"""

from __future__ import annotations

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

UNKNOWN_ACCOUNT = "current-account"

VALIDATION_EXPLAINED = (
    "Log file integrity validation makes CloudTrail deliver an hourly digest file "
    "with a SHA-256 hash of every log file, signed with RSA and chained to the "
    "previous digest. 'aws cloudtrail validate-logs' can then prove whether a log "
    "file was modified, deleted or forged after delivery. Without it, an attacker "
    "with write access to the log bucket can erase or edit the records of their "
    "own actions and an investigation cannot tell; the logs lose their value as "
    "evidence"
)


def _is_logging(trail: dict[str, Any]) -> bool | None:
    status = trail.get("TrailStatus")
    if not isinstance(status, dict) or "IsLogging" not in status:
        return None
    return status["IsLogging"] is True


def _trail_account(trail: dict[str, Any]) -> str | None:
    parts = (trail.get("TrailARN") or "").split(":")
    return parts[4] if len(parts) > 4 and parts[4] else None


@registry.register
class CloudTrailConfigCheck:
    metadata = CheckMetadata(
        id="CG-CLOUDTRAIL-001",
        title="CloudTrail misconfiguration",
        description=(
            "Detects accounts without an active multi-region CloudTrail trail, and "
            "trails that are stopped or have log file integrity validation disabled."
        ),
        service="cloudtrail",
        default_severity=Severity.CRITICAL,
        references=[
            Reference(
                title="Creating a trail for your AWS account",
                url="https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html",
            ),
            Reference(
                title="Validating CloudTrail log file integrity",
                url="https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html",
            ),
            Reference(
                title="Creating a trail for an organization",
                url="https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html",
            ),
            Reference(
                title="Security Hub controls for CloudTrail",
                url="https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html",
            ),
        ],
        false_positive_note=(
            "An organization may centralize auditing in a dedicated log archive account "
            "through an AWS Organizations trail; in that case the absence of a local "
            "trail is not a problem, and an organization trail owned by the management "
            "account cannot be changed from a member account. The check does not verify "
            "the S3 bucket policy, encryption, CloudWatch Logs integration, event "
            "selectors (data events) or whether logs are actually delivered."
        ),
        tags=["cloudtrail", "logging", "audit", "detection", "forensics"],
    )

    required_data = ("cloudtrail_trails",)

    def run(self, data: CollectedData) -> list[Finding]:
        trails = data["cloudtrail_trails"]
        account_id = data.get("account_id")
        return [self._account_coverage(trails, account_id),
                *(self._evaluate_trail(trail, account_id) for trail in trails)]

    # --- 1. account coverage ------------------------------------------------------

    def _account_coverage(self, trails: list[dict[str, Any]], account_id: str | None) -> Finding:
        covering = [t["Name"] for t in trails
                    if t.get("IsMultiRegionTrail") is True and _is_logging(t)]
        common = {
            "resource_id": account_id or UNKNOWN_ACCOUNT,
            "resource_type": "AWS::::Account",
            "account_id": account_id,
            "evidence": {
                "trail_count": len(trails),
                "trails": [{"Name": t.get("Name"), "HomeRegion": t.get("HomeRegion"),
                            "IsMultiRegionTrail": t.get("IsMultiRegionTrail"),
                            "IsLogging": _is_logging(t),
                            "IsOrganizationTrail": t.get("IsOrganizationTrail")}
                           for t in trails],
                "covering_trails": covering,
            },
        }
        account = account_id or "the scanned account"

        if covering:
            return make_finding(
                self.metadata, status=FindingStatus.PASS,
                description=(f"Account {account} has an active multi-region trail "
                             f"({', '.join(covering)}): API activity in every region is "
                             "recorded."),
                **common,
            )
        if not trails:
            return make_finding(
                self.metadata, status=FindingStatus.FAIL, severity=Severity.CRITICAL,
                description=(f"Account {account} has no CloudTrail trail: API activity is "
                             "only kept for 90 days in Event history, with no copy you "
                             "control, and an incident cannot be reconstructed after that."),
                remediation=self._create_trail_remediation(),
                **common,
            )
        return make_finding(
            self.metadata, status=FindingStatus.FAIL, severity=Severity.HIGH,
            description=(f"Account {account} has {len(trails)} trail(s) but none is "
                         "multi-region and logging: activity in other regions (a common "
                         "place to hide resources) is not recorded."),
            remediation=self._create_trail_remediation(),
            **common,
        )

    # --- 2. each trail ------------------------------------------------------------

    def _evaluate_trail(self, trail: dict[str, Any], account_id: str | None) -> Finding:
        name = trail["Name"]
        region = trail.get("HomeRegion")
        logging = _is_logging(trail)
        validation = trail.get("LogFileValidationEnabled") is True
        common = {
            "resource_id": name,
            "resource_type": "AWS::CloudTrail::Trail",
            "resource_arn": trail.get("TrailARN"),
            "region": region,
            "account_id": _trail_account(trail) or account_id,
            "evidence": {
                "Name": name,
                "TrailARN": trail.get("TrailARN"),
                "HomeRegion": region,
                "IsMultiRegionTrail": trail.get("IsMultiRegionTrail"),
                "IsOrganizationTrail": trail.get("IsOrganizationTrail"),
                "LogFileValidationEnabled": trail.get("LogFileValidationEnabled"),
                "S3BucketName": trail.get("S3BucketName"),
                "TrailStatus": trail.get("TrailStatus"),
            },
        }
        scope = "multi-region" if trail.get("IsMultiRegionTrail") else "single-region"

        if logging is None:
            return make_finding(
                self.metadata, status=FindingStatus.ERROR,
                description=(f"Trail '{name}': logging status (get_trail_status) is "
                             "unavailable; the trail was not evaluated."),
                **common,
            )

        problems: list[tuple[Severity, str]] = []
        if not logging:
            stopped = (trail.get("TrailStatus") or {}).get("StopLoggingTime")
            since = f" since {stopped}" if stopped else ""
            problems.append((Severity.CRITICAL,
                             f"logging is stopped{since}: the trail exists but records "
                             "nothing, a typical step of an attacker covering their tracks"))
        if not validation:
            problems.append((Severity.MEDIUM,
                             f"log file integrity validation is disabled. {VALIDATION_EXPLAINED}"))

        if not problems:
            return make_finding(
                self.metadata, status=FindingStatus.PASS,
                description=(f"Trail '{name}' ({scope}) is logging with log file "
                             "integrity validation enabled."),
                **common,
            )
        return make_finding(
            self.metadata, status=FindingStatus.FAIL,
            severity=highest([severity for severity, _ in problems]),
            description=f"Trail '{name}' ({scope}): " + "; ".join(t for _, t in problems) + ".",
            remediation=self._trail_remediation(name, region, logging, validation),
            **common,
        )

    # --- remediation --------------------------------------------------------------

    @staticmethod
    def _create_trail_remediation() -> Remediation:
        return Remediation(
            summary="Create (or convert to) a multi-region trail with log file "
                    "validation, and make sure it is logging.",
            steps=[
                "If the account belongs to an AWS Organization, confirm whether an "
                "organization trail already records it before creating a local one.",
                "Create a dedicated S3 bucket for the logs with a restrictive bucket "
                "policy, or reuse the central log archive bucket.",
                "Create a multi-region trail with log file validation enabled and "
                "start logging.",
                "Optionally send the trail to CloudWatch Logs and encrypt it with KMS.",
            ],
            cli_command=(
                "aws cloudtrail create-trail --name account-audit "
                "--s3-bucket-name <log-bucket> --is-multi-region-trail "
                "--include-global-service-events --enable-log-file-validation\n"
                "aws cloudtrail start-logging --name account-audit"
            ),
            console_path="CloudTrail > Trails > Create trail",
        )

    @staticmethod
    def _trail_remediation(
        name: str, region: str | None, logging: bool, validation: bool
    ) -> Remediation:
        region_flag = f" --region {region}" if region else ""
        steps, commands = [], []
        if not logging:
            steps.append("Find out who stopped the trail and when (CloudTrail Event "
                         "history, StopLogging event) before restarting it: an unexpected "
                         "stop is an incident indicator.")
            steps.append("Restart logging.")
            commands.append(f"aws cloudtrail start-logging{region_flag} --name {name}")
        if not validation:
            steps.append("Enable log file integrity validation; it only covers logs "
                         "delivered after it is enabled.")
            commands.append(f"aws cloudtrail update-trail{region_flag} --name {name} "
                            "--enable-log-file-validation")
        steps.append("Deny cloudtrail:StopLogging, DeleteTrail and UpdateTrail to "
                     "everyone except the security team (for example with an SCP).")
        return Remediation(
            summary="Restore the trail so it records activity and can prove the "
                    "integrity of its logs.",
            steps=steps,
            cli_command="\n".join(commands),
            console_path=f"CloudTrail > Trails > {name}",
        )
