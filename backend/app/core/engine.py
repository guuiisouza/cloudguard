"""Audit engine: collect once, run every registered check, build the result.

Failure isolation is a core requirement. One check raising an exception must
not abort the scan: the error is recorded in ``ScanResult.errors`` with the
check id, and every other check still runs. Likewise, if one resource type
cannot be collected, only the checks that depend on it are skipped.

Error messages exposed in the result carry the check id and the exception
type only. Full details (which may contain paths or raw data) go to the
server log.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime
from typing import Any

from app.collectors.base import BaseCollector
from app.core.models import Finding, FindingStatus, ScanResult, ScanSummary, utc_now
from app.core.registry import Check, CheckRegistry
from app.core.registry import registry as default_registry
from app.core.scoring import calculate_score

logger = logging.getLogger("cloudguard.engine")

# Context added to the collected data next to the resources. It is not
# collected (it cannot fail), so it never appears in ``required_data``.
ACCOUNT_ID_KEY = "account_id"

# FAIL first, then most severe, then stable ordering by check and resource.
_STATUS_ORDER = {
    FindingStatus.FAIL: 0,
    FindingStatus.ERROR: 1,
    FindingStatus.PASS: 2,
    FindingStatus.NOT_APPLICABLE: 3,
}


def _sort_key(finding: Finding) -> tuple[int, int, str, str]:
    return (
        _STATUS_ORDER[finding.status],
        -finding.severity.rank,
        finding.check_id,
        finding.resource_id,
    )


class AuditEngine:
    """Runs the registered checks against data from one collector."""

    def __init__(
        self,
        collector: BaseCollector,
        registry: CheckRegistry = default_registry,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._collector = collector
        self._registry = registry
        self._clock = clock

    def collect(self) -> tuple[dict[str, Any], list[str]]:
        """Collect every resource type once. Returns (data, errors)."""
        collector = self._collector
        sources: dict[str, Callable[[], Any]] = {
            "s3_buckets": collector.s3_buckets,
            "security_groups": lambda: self._per_region(collector.security_groups),
            "ebs_volumes": lambda: self._per_region(collector.ebs_volumes),
            "iam_users": collector.iam_users,
            "iam_policies": collector.iam_policies,
            "cloudtrail_trails": collector.cloudtrail_trails,
        }
        data: dict[str, Any] = {ACCOUNT_ID_KEY: collector.account_id}
        errors: list[str] = []
        for key, fetch in sources.items():
            try:
                data[key] = fetch()
            except Exception as exc:
                logger.exception("collection failed for %s", key)
                errors.append(f"collector: failed to collect {key} ({type(exc).__name__})")
        return data, errors

    def _per_region(self, fetch: Callable[[str], Any]) -> dict[str, Any]:
        """Call a regional collector method once per configured region."""
        return {region: fetch(region) for region in self._collector.regions}

    def run(self) -> ScanResult:
        started_at = self._clock()
        data, errors = self.collect()

        findings: list[Finding] = []
        for check in self._registry.list_checks():
            findings.extend(self._run_check(check, data, errors))

        account_id = self._collector.account_id
        if account_id:
            findings = [
                f if f.account_id else f.model_copy(update={"account_id": account_id})
                for f in findings
            ]
        findings.sort(key=_sort_key)

        defaults = {c.metadata.id: c.metadata.default_severity
                    for c in self._registry.list_checks()}
        summary = ScanSummary.from_findings(findings, score=calculate_score(findings, defaults))

        return ScanResult(
            mode=self._collector.mode,
            started_at=started_at,
            finished_at=self._clock(),
            account_id=account_id,
            regions=list(self._collector.regions),
            findings=findings,
            summary=summary,
            errors=errors,
        )

    @staticmethod
    def _run_check(check: Check, data: dict[str, Any], errors: list[str]) -> list[Finding]:
        check_id = check.metadata.id
        missing = [key for key in getattr(check, "required_data", ()) if key not in data]
        if missing:
            errors.append(f"{check_id}: skipped, required data "
                          f"{', '.join(repr(k) for k in missing)} unavailable")
            return []
        try:
            result = check.run(data)
        except Exception as exc:
            # Isolate the failure: record it and keep scanning with the other checks.
            logger.exception("check %s failed", check_id)
            errors.append(f"{check_id}: check failed ({type(exc).__name__})")
            return []
        if not isinstance(result, list) or not all(isinstance(f, Finding) for f in result):
            errors.append(f"{check_id}: check returned an invalid result")
            return []
        return result
