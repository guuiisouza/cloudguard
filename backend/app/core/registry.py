"""Pluggable check registry.

A check is pure logic: it receives already-collected, normalized data and
returns findings. It never imports boto3 and never performs I/O.

Usage (checks are added in Phase 3)::

    @registry.register
    class S3PublicAccessBlock:
        metadata = CheckMetadata(id="CG-S3-001", ...)

        def run(self, data: CollectedData) -> list[Finding]:
            ...
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol, TypeVar, runtime_checkable

from app.core.models import CheckMetadata, Finding

# Normalized output of a collector, keyed by resource kind
# (e.g. {"s3_buckets": [...], "security_groups": {region: [...]}, ...}) plus
# the "account_id" of the scanned account (may be None).
CollectedData = Mapping[str, Any]


@runtime_checkable
class Check(Protocol):
    """Contract every security check must satisfy (structural typing)."""

    metadata: CheckMetadata
    # Optional (not enforced by the protocol): keys of the collected data this
    # check reads, e.g. ("ebs_volumes",). If any of them could not be
    # collected, the engine skips the check and records why, instead of
    # letting it fail on a missing key.
    #     required_data: tuple[str, ...]

    def run(self, data: CollectedData) -> list[Finding]:
        """Evaluate the collected data and return findings. Must not do I/O."""
        ...


class CheckRegistryError(Exception):
    """Base error for registry problems."""


class DuplicateCheckError(CheckRegistryError, ValueError):
    """Raised when two checks are registered with the same id."""


class CheckNotFoundError(CheckRegistryError, LookupError):
    """Raised when a check id is not registered."""


class InvalidCheckError(CheckRegistryError, TypeError):
    """Raised when a class does not satisfy the Check protocol."""


C = TypeVar("C", bound=type)


class CheckRegistry:
    """In-memory catalog of check instances, indexed by check id."""

    def __init__(self) -> None:
        self._checks: dict[str, Check] = {}

    def register(self, check_cls: C) -> C:
        """Class decorator: instantiate and register a check.

        Returns the class unchanged so it can still be imported and tested.
        """
        instance = check_cls()
        if not isinstance(instance, Check) or not isinstance(
            getattr(instance, "metadata", None), CheckMetadata
        ):
            raise InvalidCheckError(
                f"{check_cls.__name__} must define 'metadata: CheckMetadata' "
                "and 'run(data) -> list[Finding]'"
            )
        check_id = instance.metadata.id
        if check_id in self._checks:
            existing = type(self._checks[check_id]).__name__
            raise DuplicateCheckError(
                f"check id {check_id!r} already registered by {existing}"
            )
        self._checks[check_id] = instance
        return check_cls

    def get(self, check_id: str) -> Check:
        try:
            return self._checks[check_id]
        except KeyError:
            raise CheckNotFoundError(f"check {check_id!r} is not registered") from None

    def list_checks(self) -> list[Check]:
        """All registered checks, sorted by id for deterministic output."""
        return [self._checks[cid] for cid in sorted(self._checks)]

    def by_service(self, service: str) -> list[Check]:
        wanted = service.strip().lower()
        return [c for c in self.list_checks() if c.metadata.service == wanted]

    def __contains__(self, check_id: object) -> bool:
        return check_id in self._checks

    def __len__(self) -> int:
        return len(self._checks)


# Global registry used by the application. Checks register here in Phase 3.
registry = CheckRegistry()
