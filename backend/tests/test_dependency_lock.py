"""Consistency guard between requirements.txt and requirements.lock.

requirements.txt declares the version ranges the project supports;
requirements.lock pins the exact versions installed in the Docker image.
Dependabot updates the ranges but does not regenerate the lock, and the image
installs the lock with `pip install --no-deps` (so `pip check` only validates
the packages against each other, never against requirements.txt). Without
this guard, a raised minimum (typically a security fix) would be declared in
requirements.txt while the image keeps installing the older, vulnerable
version, and nothing would fail.

Version semantics follow PEP 440 through `packaging`, the reference
implementation used by pip itself (declared in requirements-dev.txt).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

BACKEND = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND.parent
REQUIREMENTS = (BACKEND / "requirements.txt").read_text(encoding="utf-8")
LOCK = (BACKEND / "requirements.lock").read_text(encoding="utf-8")
DOCKERFILE = (REPO_ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")


def _image_environment() -> dict[str, str]:
    """PEP 508 marker environment of the image: Linux and its Python version."""
    match = re.search(r"^FROM python:(\d+)\.(\d+)\.(\d+)-", DOCKERFILE, re.MULTILINE)
    assert match, "Python version not found in docker/Dockerfile"
    major, minor, micro = match.groups()
    return {
        "python_version": f"{major}.{minor}",
        "python_full_version": f"{major}.{minor}.{micro}",
        "sys_platform": "linux",
        "platform_system": "Linux",
        "os_name": "posix",
        "platform_machine": "x86_64",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
    }


def _lines(text: str) -> list[str]:
    """Non-empty lines without comments (full-line or trailing)."""
    return [line.split(" #", 1)[0].strip() for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def parse_lock(lock_text: str) -> tuple[dict[str, Version], list[str]]:
    """Exact pins of the lock, by canonical name, plus format errors."""
    pins: dict[str, Version] = {}
    errors: list[str] = []
    for line in _lines(lock_text):
        name, sep, version = line.partition("==")
        if not sep or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name.strip()):
            errors.append(f"lock line is not an exact 'name==version' pin: {line!r}")
            continue
        key = canonicalize_name(name.strip())
        if key in pins:
            errors.append(f"{key} is pinned twice in the lock")
        try:
            pins[key] = Version(version.strip())
        except InvalidVersion:
            errors.append(f"{key}: invalid version {version.strip()!r} in the lock")
    return pins, errors


def lock_violations(requirements_text: str, lock_text: str,
                    environment: dict[str, str]) -> list[str]:
    """Every way in which the lock does not satisfy requirements.txt."""
    pins, errors = parse_lock(lock_text)
    for line in _lines(requirements_text):
        if line.startswith("-"):
            errors.append(f"pip option not supported by the guard: {line!r}")
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement as exc:
            errors.append(f"invalid requirement {line!r}: {exc}")
            continue
        if requirement.marker and not requirement.marker.evaluate(environment):
            continue  # not installed in the image (e.g. Windows-only)
        key = canonicalize_name(requirement.name)
        if key not in pins:
            errors.append(f"{key}: required by requirements.txt ({requirement}) "
                          "but missing from requirements.lock")
        elif not requirement.specifier.contains(pins[key], prereleases=True):
            errors.append(f"{key}: requirements.lock pins {pins[key]}, outside the "
                          f"range '{requirement.specifier}' of requirements.txt")
    return errors


# --- The real files ---------------------------------------------------------------


def test_lock_satisfies_every_range_of_requirements_txt():
    violations = lock_violations(REQUIREMENTS, LOCK, _image_environment())
    assert not violations, (
        "requirements.lock does not match requirements.txt. Regenerate the lock "
        "as described in its header.\n  - " + "\n  - ".join(violations))


# --- The guard itself: it must fail when the files diverge ------------------------

ENV = {"python_version": "3.15", "python_full_version": "3.15.2",
       "sys_platform": "linux", "platform_system": "Linux", "os_name": "posix",
       "platform_machine": "x86_64", "implementation_name": "cpython",
       "platform_python_implementation": "CPython"}


@pytest.mark.parametrize(("requirements", "lock", "expected"), [
    # Dependabot raised the minimum, the lock still has the old version.
    ("pydantic>=2.14.4,<3.0", "pydantic==2.10.0", "outside the range"),
    # Upper bound (e.g. a known-broken release) exceeded by the lock.
    ("opentelemetry-api>=1.44.0,<1.46", "opentelemetry-api==1.46.0", "outside the range"),
    # Excluded version.
    ("fastapi>=0.115,!=0.120.0", "fastapi==0.120.0", "outside the range"),
    # Compatible-release operator.
    ("anyio~=4.16", "anyio==5.0.0", "outside the range"),
    # New dependency added to requirements.txt but not to the lock.
    ("boto3>=1.35", "pydantic==2.14.4", "missing from requirements.lock"),
    # Name normalization does not hide a mismatch (PEP 503).
    ("Pydantic_Settings>=2.16.3", "pydantic-settings==2.7.0", "outside the range"),
    # Extras are ignored for the version check, not for the lookup.
    ("uvicorn[standard]>=0.55", "uvicorn==0.32.0", "outside the range"),
    # The lock must contain exact pins only.
    ("click>=8", "click>=8.5", "not an exact"),
    ("click>=8", "click==8.5.1\nclick==8.5.0", "pinned twice"),
])
def test_guard_detects_divergence(requirements, lock, expected):
    violations = lock_violations(requirements, lock, ENV)
    assert any(expected in v for v in violations), violations


@pytest.mark.parametrize(("requirements", "lock"), [
    ("pydantic>=2.14.4,<3.0", "pydantic==2.14.4"),            # minimum is inclusive
    ("Pydantic_Settings>=2.16.3  # comment", "pydantic-settings==2.16.4"),
    ("uvicorn[standard]>=0.32,<1.0", "uvicorn==0.55.0\nuvloop==0.23.0"),
    ('pywin32>=300; sys_platform == "win32"', "pydantic==2.14.4"),  # not in the image
])
def test_guard_accepts_consistent_files(requirements, lock):
    assert lock_violations(requirements, lock, ENV) == []
