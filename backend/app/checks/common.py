"""Helpers shared by checks. Pure functions, no I/O."""

from __future__ import annotations

from typing import Any

from app.core.models import (
    CheckMetadata,
    Finding,
    FindingStatus,
    Remediation,
    Severity,
)

NO_ACTION = Remediation(summary="No action required.")


def make_finding(
    metadata: CheckMetadata,
    *,
    status: FindingStatus,
    resource_id: str,
    resource_type: str,
    description: str,
    severity: Severity | None = None,
    remediation: Remediation = NO_ACTION,
    evidence: dict[str, Any] | None = None,
    resource_arn: str | None = None,
    region: str | None = None,
    account_id: str | None = None,
) -> Finding:
    """Build a Finding pre-filled with the check's static metadata.

    Severity describes the risk actually found:

    - FAIL: the severity computed for this resource (falls back to the check's
      ``default_severity`` if none is given);
    - PASS / NOT_APPLICABLE: ``INFO``, since no risk was found. Scoring weighs
      PASS findings by the check's ``default_severity`` instead.
    """
    if severity is None:
        severity = (metadata.default_severity if status is FindingStatus.FAIL
                    else Severity.INFO)
    return Finding(
        check_id=metadata.id,
        title=metadata.title,
        severity=severity,
        status=status,
        service=metadata.service,
        resource_id=resource_id,
        resource_type=resource_type,
        resource_arn=resource_arn,
        region=region,
        account_id=account_id,
        description=description,
        evidence=evidence or {},
        remediation=remediation,
        references=list(metadata.references),
        false_positive_note=metadata.false_positive_note,
    )


def highest(severities: list[Severity]) -> Severity:
    """Return the most severe value of a non-empty list."""
    return max(severities, key=lambda s: s.rank)
