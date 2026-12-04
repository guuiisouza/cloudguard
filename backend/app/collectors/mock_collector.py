"""Demo collector backed by local JSON fixtures.

No network access and no AWS SDK: it only reads files from ``fixtures_dir``.
Every fixture follows the boto3 response shape documented in
``BaseCollector``, with datetimes serialized as ISO 8601 strings.

Fixture files:

- ``s3_buckets.json``      list of buckets
- ``iam_users.json``       list of users
- ``security_groups.json`` object mapping region -> list of security groups
  (one ``describe_security_groups`` result per region)
- ``iam_policies.json``    list of customer managed policies
- ``ebs_volumes.json``     object mapping region -> list of volumes
  (one ``describe_volumes`` result per region)
- ``cloudtrail_trails.json`` list of trails (already de-duplicated)
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from app.collectors.base import BaseCollector, CollectorError, ResourceDict
from app.core.models import ScanMode

DEMO_ACCOUNT_ID = "000000000000"
DEMO_REGIONS: tuple[str, ...] = ("us-east-1", "sa-east-1")

S3_BUCKETS_FILE = "s3_buckets.json"
SECURITY_GROUPS_FILE = "security_groups.json"
IAM_USERS_FILE = "iam_users.json"
IAM_POLICIES_FILE = "iam_policies.json"
EBS_VOLUMES_FILE = "ebs_volumes.json"
CLOUDTRAIL_TRAILS_FILE = "cloudtrail_trails.json"


class FixtureError(CollectorError):
    """A fixture file is missing, unreadable or malformed."""


class MockCollector(BaseCollector):
    """Collector that serves simulated AWS data from JSON fixtures."""

    def __init__(
        self,
        fixtures_dir: Path,
        account_id: str | None = DEMO_ACCOUNT_ID,
        regions: Sequence[str] = DEMO_REGIONS,
    ) -> None:
        super().__init__(account_id=account_id, regions=regions)
        self._fixtures_dir = Path(fixtures_dir)

    @property
    def mode(self) -> ScanMode:
        return ScanMode.DEMO

    def s3_buckets(self) -> list[ResourceDict]:
        return self._load_resource_list(S3_BUCKETS_FILE, self._load(S3_BUCKETS_FILE))

    def iam_users(self) -> list[ResourceDict]:
        return self._load_resource_list(IAM_USERS_FILE, self._load(IAM_USERS_FILE))

    def iam_policies(self) -> list[ResourceDict]:
        return self._load_resource_list(IAM_POLICIES_FILE, self._load(IAM_POLICIES_FILE))

    def cloudtrail_trails(self) -> list[ResourceDict]:
        return self._load_resource_list(
            CLOUDTRAIL_TRAILS_FILE, self._load(CLOUDTRAIL_TRAILS_FILE)
        )

    def security_groups(self, region: str) -> list[ResourceDict]:
        return self._load_regional(SECURITY_GROUPS_FILE, region)

    def ebs_volumes(self, region: str) -> list[ResourceDict]:
        return self._load_regional(EBS_VOLUMES_FILE, region)

    # --- helpers -----------------------------------------------------------

    def _load_regional(self, filename: str, region: str) -> list[ResourceDict]:
        """Load one region's list from a fixture shaped as ``{region: [...]}``."""
        if region not in self.regions:
            raise ValueError(
                f"region {region!r} is not configured for this collector {self.regions}"
            )
        by_region = self._load(filename)
        if not isinstance(by_region, dict):
            raise FixtureError(f"{filename}: expected an object mapping region -> list")
        if region not in by_region:
            raise FixtureError(f"{filename}: no entry for region {region!r}")
        return self._load_resource_list(f"{filename}[{region}]", by_region[region])

    def _load(self, filename: str) -> Any:
        path = self._fixtures_dir / filename
        if not path.is_file():
            raise FixtureError(f"fixture file not found: {filename} (in {self._fixtures_dir})")
        try:
            with path.open(encoding="utf-8") as handle:
                return json.load(handle)
        except json.JSONDecodeError as exc:
            raise FixtureError(
                f"invalid JSON in {filename}: line {exc.lineno}, column {exc.colno}: {exc.msg}"
            ) from exc
        except OSError as exc:
            raise FixtureError(f"cannot read fixture {filename}: {exc.strerror}") from exc

    @staticmethod
    def _load_resource_list(source: str, payload: Any) -> list[ResourceDict]:
        if not isinstance(payload, list):
            raise FixtureError(f"{source}: expected a JSON list, got {type(payload).__name__}")
        for index, item in enumerate(payload):
            if not isinstance(item, dict):
                raise FixtureError(f"{source}[{index}]: expected an object")
        return payload
