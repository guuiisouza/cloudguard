"""Security score for a scan.

Formula::

    score = 100 * (1 - failed_weight / evaluated_weight)

where:

- ``failed_weight``    = sum of ``Severity.weight`` of every FAIL finding,
                          using the severity of that finding;
- ``passed_weight``    = sum of ``Severity.weight`` of every PASS finding,
                          using the ``default_severity`` of its check;
- ``evaluated_weight`` = ``failed_weight + passed_weight``.

NOT_APPLICABLE and ERROR findings are excluded: they say nothing about the
security of the evaluated resources. The result is rounded to one decimal.

If nothing with weight was evaluated the score is ``None``, never 100:
absence of data is not evidence of security.

The score is relative to the evaluated set. It is useful to track one
environment over time, not to compare environments of different sizes.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from app.core.models import Finding, FindingStatus, Severity


def calculate_score(
    findings: Iterable[Finding],
    default_severities: Mapping[str, Severity],
) -> float | None:
    """Return the 0-100 score, or ``None`` when nothing was evaluated.

    ``default_severities`` maps check id -> the check's ``default_severity``.
    A PASS from an unknown check falls back to the finding's own severity.
    """
    failed_weight = 0
    passed_weight = 0
    for finding in findings:
        if finding.status is FindingStatus.FAIL:
            failed_weight += finding.severity.weight
        elif finding.status is FindingStatus.PASS:
            severity = default_severities.get(finding.check_id, finding.severity)
            passed_weight += severity.weight

    evaluated_weight = failed_weight + passed_weight
    if evaluated_weight == 0:
        return None
    return round(100 * (1 - failed_weight / evaluated_weight), 1)
