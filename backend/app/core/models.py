"""Domain models for CloudGuard (pydantic v2).

These models are the single source of truth shared by checks, reporting and
the API. They contain no I/O and no AWS SDK code.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections import Counter
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    computed_field,
    field_validator,
    model_validator,
)

# CG-<SERVICE>-<NNN>, e.g. CG-S3-001, CG-EC2-002, CG-IAM-010
CHECK_ID_PATTERN = re.compile(r"^CG-(?P<service>[A-Z0-9]+)-(?P<number>\d{3})$")


def utc_now() -> datetime:
    return datetime.now(UTC)


def _validate_check_id(value: str) -> str:
    if not CHECK_ID_PATTERN.fullmatch(value):
        raise ValueError(
            f"invalid check id {value!r}: expected CG-<SERVICE>-<NNN> (e.g. CG-S3-001)"
        )
    return value


def _to_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


class Severity(str, Enum):
    """Risk severity of a finding."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Ordering key: higher means more severe (CRITICAL=4 ... INFO=0)."""
        return _SEVERITY_RANK[self]

    @property
    def weight(self) -> int:
        """Numeric weight reserved for risk scoring (Phase 3)."""
        return _SEVERITY_WEIGHT[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class FindingStatus(str, Enum):
    FAIL = "FAIL"
    # Linters flag "PASS" as a hardcoded password: it is a status value (false positive).
    PASS = "PASS"  # noqa: S105  # nosec B105
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ScanMode(str, Enum):
    DEMO = "demo"
    LOCALSTACK = "localstack"
    AWS = "aws"


class _StrictModel(BaseModel):
    """Base model: unknown fields are rejected instead of silently dropped."""

    model_config = ConfigDict(extra="forbid")


class _FrozenModel(_StrictModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Reference(_FrozenModel):
    title: str = Field(min_length=1)
    url: HttpUrl


class Remediation(_FrozenModel):
    summary: str = Field(min_length=1)
    steps: list[str] = Field(default_factory=list)
    cli_command: str | None = None
    console_path: str | None = None


class CheckMetadata(_FrozenModel):
    """Static description of a security check."""

    id: str
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    service: str = Field(min_length=1)
    default_severity: Severity
    references: list[Reference] = Field(default_factory=list)
    false_positive_note: str = ""
    tags: list[str] = Field(default_factory=list)

    validate_check_id = field_validator("id")(_validate_check_id)

    @field_validator("service")
    @classmethod
    def normalize_service(cls, value: str) -> str:
        return value.strip().lower()

    @model_validator(mode="after")
    def check_id_matches_service(self) -> CheckMetadata:
        match = CHECK_ID_PATTERN.fullmatch(self.id)
        if match and match.group("service") != self.service.upper():
            raise ValueError(
                f"check id {self.id!r} does not match service {self.service!r}"
            )
        return self


class Finding(_FrozenModel):
    """Result of evaluating one check against one resource."""

    check_id: str
    title: str
    severity: Severity
    status: FindingStatus
    service: str
    resource_id: str = Field(min_length=1)
    resource_type: str
    resource_arn: str | None = None
    region: str | None = None
    account_id: str | None = None
    description: str
    # Raw collected data that triggered the finding (makes reports auditable).
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: Remediation
    references: list[Reference] = Field(default_factory=list)
    # Known limitations of the check / when this result may be a false positive.
    false_positive_note: str = ""
    detected_at: AwareDatetime = Field(default_factory=utc_now)

    validate_check_id = field_validator("check_id")(_validate_check_id)
    normalize_detected_at = field_validator("detected_at")(_to_utc)

    @model_validator(mode="before")
    @classmethod
    def accept_serialized_finding_id(cls, data: Any) -> Any:
        """Accept the computed ``finding_id`` when re-loading a serialized finding.

        ``finding_id`` is derived, never stored. Serialized findings (API
        responses, JSON reports) carry it, so it is accepted on input, checked
        against the value derived from the other fields and then dropped: a
        mismatch means the document was edited or is corrupt, and is rejected.
        """
        if not isinstance(data, dict) or "finding_id" not in data:
            return data
        data = dict(data)
        supplied = data.pop("finding_id")
        check_id, resource_id = data.get("check_id"), data.get("resource_id")
        if isinstance(check_id, str) and isinstance(resource_id, str):
            if supplied != _finding_id(check_id, resource_id):
                raise ValueError("finding_id does not match check_id and resource_id")
        return data

    @field_validator("service")
    @classmethod
    def normalize_service(cls, value: str) -> str:
        return value.strip().lower()

    @computed_field  # type: ignore[prop-decorator]
    @property
    def finding_id(self) -> str:
        """Stable id derived from check_id + resource_id (dedup across scans)."""
        return _finding_id(self.check_id, self.resource_id)


def _finding_id(check_id: str, resource_id: str) -> str:
    return hashlib.sha256(f"{check_id}|{resource_id}".encode()).hexdigest()[:16]


class ScanSummary(_StrictModel):
    """Aggregated counters for a scan.

    ``by_severity`` counts only FAIL findings (passing checks carry no risk);
    ``by_service`` and ``by_status`` count every finding. ``score`` (0-100) is
    computed by ``app.core.scoring``; ``None`` means nothing was evaluated.
    """

    total_findings: int = Field(default=0, ge=0)
    by_severity: dict[Severity, int] = Field(default_factory=dict)
    by_service: dict[str, int] = Field(default_factory=dict)
    by_status: dict[FindingStatus, int] = Field(default_factory=dict)
    score: float | None = Field(default=None, ge=0, le=100)

    @classmethod
    def from_findings(
        cls, findings: list[Finding], score: float | None = None
    ) -> ScanSummary:
        failed = [f for f in findings if f.status is FindingStatus.FAIL]
        severity_counts = Counter(f.severity for f in failed)
        status_counts = Counter(f.status for f in findings)
        return cls(
            total_findings=len(findings),
            by_severity={s: severity_counts.get(s, 0) for s in Severity},
            by_service=dict(Counter(f.service for f in findings)),
            by_status={s: status_counts.get(s, 0) for s in FindingStatus},
            score=score,
        )


class ScanResult(_StrictModel):
    """Full output of a scan."""

    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    mode: ScanMode
    started_at: AwareDatetime
    finished_at: AwareDatetime
    account_id: str | None = None
    regions: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    errors: list[str] = Field(default_factory=list)

    normalize_started_at = field_validator("started_at")(_to_utc)
    normalize_finished_at = field_validator("finished_at")(_to_utc)

    @model_validator(mode="before")
    @classmethod
    def drop_serialized_duration(cls, data: Any) -> Any:
        """Accept the computed ``duration_seconds`` on input and recompute it.

        It is always derived from the two timestamps, so the supplied value is
        discarded instead of trusted.
        """
        if isinstance(data, dict) and "duration_seconds" in data:
            data = {k: v for k, v in data.items() if k != "duration_seconds"}
        return data

    @model_validator(mode="after")
    def check_time_order(self) -> ScanResult:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not be earlier than started_at")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def duration_seconds(self) -> float:
        return round((self.finished_at - self.started_at).total_seconds(), 3)
