from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.core.models import (
    Finding,
    FindingStatus,
    ScanMode,
    ScanResult,
    ScanSummary,
    Severity,
)

# --- CheckMetadata id pattern ------------------------------------------------


@pytest.mark.parametrize("check_id", ["CG-S3-001", "CG-EC2-002", "CG-IAM-123"])
def test_valid_check_ids_are_accepted(make_metadata, check_id):
    service = check_id.split("-")[1].lower()
    assert make_metadata(id=check_id, service=service).id == check_id


@pytest.mark.parametrize(
    "check_id",
    ["CG-S3-1", "CG-S3-0001", "cg-s3-001", "XX-S3-001", "CG--001", "CG-S3-00A", ""],
)
def test_invalid_check_ids_are_rejected(make_metadata, check_id):
    with pytest.raises(ValidationError, match="CG-<SERVICE>-<NNN>"):
        make_metadata(id=check_id)


def test_check_id_must_match_service(make_metadata):
    with pytest.raises(ValidationError, match="does not match service"):
        make_metadata(id="CG-IAM-001", service="s3")


def test_finding_rejects_invalid_check_id(make_finding):
    with pytest.raises(ValidationError):
        make_finding(check_id="S3-001")


def test_unknown_fields_are_rejected(make_metadata):
    with pytest.raises(ValidationError):
        make_metadata(unexpected="value")


# --- Severity ordering -------------------------------------------------------


def test_severity_rank_order():
    ranks = [s.rank for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                              Severity.LOW, Severity.INFO)]
    assert ranks == sorted(ranks, reverse=True)
    assert len(set(ranks)) == len(ranks)


def test_findings_sort_by_severity(make_finding):
    findings = [
        make_finding(severity=Severity.LOW, resource_id="a"),
        make_finding(severity=Severity.CRITICAL, resource_id="b"),
        make_finding(severity=Severity.INFO, resource_id="c"),
        make_finding(severity=Severity.HIGH, resource_id="d"),
    ]
    ordered = sorted(findings, key=lambda f: f.severity.rank, reverse=True)
    assert [f.severity for f in ordered] == [
        Severity.CRITICAL, Severity.HIGH, Severity.LOW, Severity.INFO,
    ]


def test_severity_weight_is_monotonic():
    weights = [s.weight for s in sorted(Severity, key=lambda s: s.rank)]
    assert weights == sorted(weights)
    assert Severity.INFO.weight == 0


# --- Finding stable identifier ----------------------------------------------


def test_finding_id_is_stable_across_scans(make_finding):
    first = make_finding(detected_at=datetime(2026, 1, 1, tzinfo=UTC))
    second = make_finding(
        detected_at=datetime(2026, 6, 1, tzinfo=UTC),
        evidence={"changed": True},
    )
    assert first.finding_id == second.finding_id
    assert len(first.finding_id) == 16


def test_finding_id_changes_with_resource_or_check(make_finding, make_metadata):
    base = make_finding()
    assert base.finding_id != make_finding(resource_id="other-bucket").finding_id
    assert base.finding_id != make_finding(check_id="CG-S3-002").finding_id


def test_finding_id_is_serialized(make_finding):
    assert "finding_id" in make_finding().model_dump()


def test_finding_detected_at_is_utc(make_finding):
    brt = timezone(timedelta(hours=-3))
    finding = make_finding(detected_at=datetime(2026, 1, 1, 9, 0, tzinfo=brt))
    assert finding.detected_at.utcoffset() == timedelta(0)
    assert finding.detected_at.hour == 12


def test_finding_rejects_naive_datetime(make_finding):
    with pytest.raises(ValidationError):
        make_finding(detected_at=datetime(2026, 1, 1))


def test_finding_is_immutable(make_finding):
    finding = make_finding()
    with pytest.raises(ValidationError):
        finding.severity = Severity.LOW


# --- Summary / result --------------------------------------------------------


def test_scan_summary_from_findings(make_finding):
    findings = [
        make_finding(severity=Severity.HIGH, resource_id="a"),
        make_finding(severity=Severity.HIGH, resource_id="b"),
        make_finding(severity=Severity.HIGH, resource_id="c", status=FindingStatus.PASS),
        make_finding(
            check_id="CG-IAM-001", service="iam", severity=Severity.CRITICAL,
            resource_id="alice",
        ),
    ]
    summary = ScanSummary.from_findings(findings)
    assert summary.total_findings == 4
    assert summary.by_severity[Severity.HIGH] == 2  # PASS is not counted as risk
    assert summary.by_severity[Severity.CRITICAL] == 1
    assert summary.by_severity[Severity.INFO] == 0
    assert summary.by_service == {"s3": 3, "iam": 1}
    assert summary.by_status[FindingStatus.FAIL] == 3
    assert summary.by_status[FindingStatus.PASS] == 1


def test_scan_result_duration_and_order():
    start = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    result = ScanResult(
        mode=ScanMode.DEMO, started_at=start, finished_at=start + timedelta(seconds=2.5)
    )
    assert result.duration_seconds == 2.5
    assert result.scan_id
    with pytest.raises(ValidationError, match="finished_at"):
        ScanResult(mode=ScanMode.DEMO, started_at=start, finished_at=start - timedelta(1))


@pytest.mark.parametrize("raw", ["S3", " s3 ", "s3"])
def test_service_is_normalized(make_metadata, make_finding, raw):
    assert make_metadata(service=raw).service == "s3"
    assert make_finding(service=raw).service == "s3"


def test_serialized_finding_reloads_with_its_finding_id(make_finding):
    finding = make_finding()
    assert Finding.model_validate(finding.model_dump(mode="json")) == finding


def test_tampered_finding_id_is_rejected(make_finding):
    data = make_finding().model_dump(mode="json")
    data["finding_id"] = "0" * 16
    with pytest.raises(ValidationError, match="finding_id does not match"):
        Finding.model_validate(data)


def test_serialized_scan_result_reloads_and_recomputes_duration(make_finding):
    started = datetime(2026, 1, 1, tzinfo=UTC)
    result = ScanResult(
        mode=ScanMode.DEMO,
        started_at=started,
        finished_at=started + timedelta(seconds=3),
        findings=[make_finding()],
    )
    data = result.model_dump(mode="json")
    data["duration_seconds"] = 999.0  # derived value: never trusted on input
    reloaded = ScanResult.model_validate(data)
    assert reloaded == result
    assert reloaded.duration_seconds == 3.0
