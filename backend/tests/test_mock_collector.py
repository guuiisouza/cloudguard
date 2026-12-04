from __future__ import annotations

import json
import shutil

import pytest

from app.collectors.base import CollectorError
from app.collectors.mock_collector import (
    DEMO_ACCOUNT_ID,
    DEMO_REGIONS,
    FixtureError,
    MockCollector,
)
from app.config import Settings
from app.core.models import ScanMode


@pytest.fixture
def fixtures_dir():
    return Settings(_env_file=None).fixtures_dir


@pytest.fixture
def collector(fixtures_dir):
    return MockCollector(fixtures_dir)


@pytest.fixture
def copy_fixtures(tmp_path, fixtures_dir):
    """A writable copy of the real fixtures, to corrupt in individual tests."""
    for path in fixtures_dir.glob("*.json"):
        shutil.copy(path, tmp_path / path.name)
    return tmp_path


def test_loads_demo_fixtures(collector):
    assert collector.mode is ScanMode.DEMO
    assert collector.account_id == DEMO_ACCOUNT_ID
    assert collector.regions == DEMO_REGIONS
    assert len(collector.s3_buckets()) == 6
    assert len(collector.iam_users()) == 5
    assert all("Name" in b for b in collector.s3_buckets())
    assert all("UserName" in u for u in collector.iam_users())


def test_security_groups_are_filtered_by_region(collector):
    us = collector.security_groups("us-east-1")
    sa = collector.security_groups("sa-east-1")
    assert {g["GroupId"] for g in us}.isdisjoint({g["GroupId"] for g in sa})
    assert len(us) == 5 and len(sa) == 3


def test_unconfigured_region_is_rejected(collector):
    with pytest.raises(ValueError, match="eu-west-1"):
        collector.security_groups("eu-west-1")


def test_region_missing_from_file_raises(fixtures_dir):
    collector = MockCollector(fixtures_dir, regions=("us-east-1", "eu-west-1"))
    with pytest.raises(FixtureError, match="no entry for region 'eu-west-1'"):
        collector.security_groups("eu-west-1")


def test_missing_file_raises_clear_error(copy_fixtures):
    (copy_fixtures / "iam_users.json").unlink()
    collector = MockCollector(copy_fixtures)
    with pytest.raises(FixtureError, match=r"fixture file not found: iam_users\.json"):
        collector.iam_users()
    assert len(collector.s3_buckets()) == 6  # other files are unaffected


def test_invalid_json_raises_clear_error(copy_fixtures):
    (copy_fixtures / "s3_buckets.json").write_text('[{"Name": "x",]', encoding="utf-8")
    with pytest.raises(FixtureError, match=r"invalid JSON in s3_buckets\.json: line 1"):
        MockCollector(copy_fixtures).s3_buckets()


@pytest.mark.parametrize(
    ("filename", "content", "method", "message"),
    [
        ("s3_buckets.json", {"Buckets": []}, "s3_buckets", "expected a JSON list"),
        ("iam_users.json", ["not-an-object"], "iam_users", r"\[0\]: expected an object"),
        ("security_groups.json", [], "security_groups", "mapping region"),
    ],
)
def test_wrong_shape_raises(copy_fixtures, filename, content, method, message):
    (copy_fixtures / filename).write_text(json.dumps(content), encoding="utf-8")
    collector = MockCollector(copy_fixtures)
    call = getattr(collector, method)
    with pytest.raises(FixtureError, match=message):
        call("us-east-1") if method == "security_groups" else call()


def test_fixture_error_is_a_collector_error():
    assert issubclass(FixtureError, CollectorError)


def test_requires_at_least_one_region(fixtures_dir):
    with pytest.raises(ValueError):
        MockCollector(fixtures_dir, regions=())
