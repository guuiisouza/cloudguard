"""Select the collector for the configured scan mode."""

from __future__ import annotations

from app.collectors.base import BaseCollector
from app.collectors.mock_collector import MockCollector
from app.config import Settings


class UnsupportedScanModeError(NotImplementedError):
    """The configured scan mode has no collector implementation yet."""


def build_collector(settings: Settings) -> BaseCollector:
    if settings.scan_mode == "demo":
        return MockCollector(settings.fixtures_dir)
    # "localstack" and "aws" collectors arrive in later phases.
    raise UnsupportedScanModeError(settings.scan_mode)
