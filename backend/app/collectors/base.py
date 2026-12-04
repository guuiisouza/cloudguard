"""Abstract collector contract.

A collector gathers raw resource data and returns it as plain dicts that use
the SAME shape and key names boto3 returns. Because of that, the demo
collector (JSON fixtures) and the real AWS collector are interchangeable and
checks never need to change.

Concrete implementations (not in this phase):
- Phase 3: ``MockCollector``  - reads JSON fixtures from ``fixtures_dir``.
- Phase 8: ``AWSCollector``   - boto3, strictly READ-ONLY calls
  (List*/Get*/Describe*). It is the only module allowed to import boto3.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any

from app.core.models import ScanMode

ResourceDict = dict[str, Any]


class CollectorError(RuntimeError):
    """Raised when a collector cannot provide the requested data.

    Collectors must raise instead of returning an empty list: an empty result
    would be indistinguishable from "no resources", hiding the failure.
    """


class BaseCollector(ABC):
    """Base class for every data source (fixtures, LocalStack, AWS)."""

    def __init__(self, account_id: str | None, regions: Sequence[str]) -> None:
        if not regions:
            raise ValueError("at least one region is required")
        self._account_id = account_id
        self._regions = tuple(regions)

    @property
    @abstractmethod
    def mode(self) -> ScanMode:
        """Which data source this collector represents."""

    @property
    def account_id(self) -> str | None:
        return self._account_id

    @property
    def regions(self) -> tuple[str, ...]:
        return self._regions

    @abstractmethod
    def s3_buckets(self) -> list[ResourceDict]:
        """Return S3 buckets (global service).

        Each item follows ``s3.list_buckets()["Buckets"][i]`` (``Name``,
        ``CreationDate``) enriched with the raw responses of per-bucket calls,
        under their boto3 response keys, ``None`` when not configured:

        - ``BucketRegion``: from ``get_bucket_location``
        - ``PublicAccessBlockConfiguration``: from ``get_public_access_block``
        - ``ServerSideEncryptionConfiguration``: from ``get_bucket_encryption``
        - ``Versioning``: response of ``get_bucket_versioning``
        - ``Policy``: JSON string from ``get_bucket_policy``
        - ``Grants``: from ``get_bucket_acl``
        """

    @abstractmethod
    def security_groups(self, region: str) -> list[ResourceDict]:
        """Return ``ec2.describe_security_groups()["SecurityGroups"]`` for a region.

        Items are returned exactly as boto3 returns them (``GroupId``,
        ``GroupName``, ``VpcId``, ``IpPermissions``, ``IpPermissionsEgress``...).
        """

    @abstractmethod
    def iam_users(self) -> list[ResourceDict]:
        """Return IAM users (global service).

        Each item follows ``iam.list_users()["Users"][i]`` (``UserName``,
        ``UserId``, ``Arn``, ``CreateDate``, ``PasswordLastUsed``) enriched with:

        - ``AccessKeyMetadata``: from ``list_access_keys``
        - ``MFADevices``: from ``list_mfa_devices``
        - ``LoginProfile``: from ``get_login_profile`` (``None`` if no console access)
        - ``AttachedPolicies``: from ``list_attached_user_policies``
        """

    @abstractmethod
    def iam_policies(self) -> list[ResourceDict]:
        """Return CUSTOMER managed IAM policies with their default version document.

        Each item follows ``iam.list_policies(Scope="Local")["Policies"][i]``
        (``PolicyName``, ``PolicyId``, ``Arn``, ``Path``, ``DefaultVersionId``,
        ``AttachmentCount``, ``IsAttachable``, ``CreateDate``, ``UpdateDate``)
        enriched with:

        - ``PolicyVersion``: ``get_policy_version(PolicyArn=Arn,
          VersionId=DefaultVersionId)["PolicyVersion"]`` (``Document``,
          ``VersionId``, ``IsDefaultVersion``, ``CreateDate``). boto3 returns
          ``Document`` already URL-decoded and parsed into a dict.

        ``Scope="Local"`` excludes AWS managed policies on purpose: they are
        maintained by AWS and are not something the account authored.
        """

    @abstractmethod
    def ebs_volumes(self, region: str) -> list[ResourceDict]:
        """Return ``ec2.describe_volumes()["Volumes"]`` for a region.

        Items are returned exactly as boto3 returns them (``VolumeId``,
        ``Size``, ``VolumeType``, ``State``, ``Encrypted``, ``KmsKeyId``,
        ``AvailabilityZone``, ``CreateTime``, ``Attachments`` with ``InstanceId``,
        ``Device`` and ``State``, ``Tags``...).
        """

    @abstractmethod
    def cloudtrail_trails(self) -> list[ResourceDict]:
        """Return every CloudTrail trail visible to the account, once each.

        Each item follows ``cloudtrail.describe_trails()["trailList"][i]``
        (``Name``, ``TrailARN``, ``HomeRegion``, ``IsMultiRegionTrail``,
        ``LogFileValidationEnabled``, ``S3BucketName``, ``IsOrganizationTrail``,
        ``KmsKeyId``...) enriched with:

        - ``TrailStatus``: ``get_trail_status(Name=TrailARN)`` without
          ``ResponseMetadata`` (``IsLogging``, ``LatestDeliveryTime``,
          ``StartLoggingTime``, ``StopLoggingTime``...).

        ``describe_trails`` is regional and lists multi-region trails in every
        region ("shadow trails"); implementations query each configured region
        and de-duplicate by ``TrailARN``. An empty list means "no trail".
        """
