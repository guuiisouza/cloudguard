"""Static guards for the container setup.

They read docker/ as text (no Docker daemon, no network) and fail if a later
edit silently drops a hardening measure or lets secrets into the build.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKER_DIR = REPO_ROOT / "docker"
DOCKERFILE = (DOCKER_DIR / "Dockerfile").read_text(encoding="utf-8")
IGNORE = (DOCKER_DIR / "Dockerfile.dockerignore").read_text(encoding="utf-8")
COMPOSE = (DOCKER_DIR / "docker-compose.yml").read_text(encoding="utf-8")
LOCK = (REPO_ROOT / "backend" / "requirements.lock").read_text(encoding="utf-8")
REQUIREMENTS = (REPO_ROOT / "backend" / "requirements.txt").read_text(encoding="utf-8")


def _instructions(text: str) -> list[str]:
    """Dockerfile instructions with continuations joined and comments removed."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    return [i.strip() for i in re.sub(r"\\\n", " ", "\n".join(lines)).splitlines()
            if i.strip()]


INSTRUCTIONS = _instructions(DOCKERFILE)


def _names(pattern: str) -> list[str]:
    return [i for i in INSTRUCTIONS if re.match(pattern, i, re.IGNORECASE)]


def _ignore_rules() -> list[str]:
    return [line.strip() for line in IGNORE.splitlines()
            if line.strip() and not line.startswith("#")]


# --- Dockerfile ----------------------------------------------------------------


def test_multi_stage_with_explicit_python_version():
    froms = _names(r"FROM ")
    assert len(froms) == 2
    for instruction in froms:
        image = instruction.split()[1]
        assert re.fullmatch(r"python:3\.\d+\.\d+-slim-\w+(@sha256:[0-9a-f]{64})?", image), image
    assert "latest" not in " ".join(froms)
    assert re.search(r"COPY --from=build /opt/venv /opt/venv", DOCKERFILE)


def test_runs_as_numeric_non_root_user_before_cmd():
    users = _names(r"USER ")
    assert users, "no USER instruction"
    user = users[-1].split()[1]
    assert user.split(":")[0] not in {"0", "root"}
    assert INSTRUCTIONS.index(users[-1]) < INSTRUCTIONS.index(_names(r"CMD ")[-1])


def test_server_header_disabled_and_healthcheck_uses_the_api():
    cmd = _names(r"CMD ")[-1]
    assert "--no-server-header" in cmd
    assert "app.main:app" in cmd
    assert "/api/health" in _names(r"HEALTHCHECK ")[0]
    assert _names(r"EXPOSE 8000")


def test_python_and_pip_settings():
    assert DOCKERFILE.count("PYTHONDONTWRITEBYTECODE=1") == 2
    assert DOCKERFILE.count("PYTHONUNBUFFERED=1") == 2
    install = next(i for i in _names(r"RUN ") if "pip install" in i)
    assert "--no-cache-dir" in install and "requirements.lock" in install
    assert "requirements-dev" not in DOCKERFILE.replace("requirements-dev.txt (", "")


def test_only_runtime_code_is_copied():
    sources = [i.split()[1] for i in _names(r"COPY ") if "--from" not in i]
    assert sorted(sources) == ["backend/app", "backend/requirements.lock", "frontend"]


@pytest.mark.parametrize("word", ["SECRET", "PASSWORD", "TOKEN", "KEY", "CREDENTIAL", "AWS_"])
def test_no_secret_in_arg_or_env(word):
    for instruction in _names(r"(ARG|ENV) "):
        assert word not in instruction.upper().replace("PYTHON_", ""), instruction


# --- build-context filter ----------------------------------------------------------


def test_ignore_file_is_an_allow_list():
    rules = _ignore_rules()
    assert rules[0] == "*"
    allowed = [r for r in rules if r.startswith("!")]
    assert allowed == ["!backend/requirements.lock", "!backend/app/", "!frontend/"]


@pytest.mark.parametrize("rule", ["**/.env", "**/.env.*", "**/.git", "**/.venv",
                                  "**/__pycache__", "**/.pytest_cache", "**/.aws"])
def test_sensitive_paths_are_re_excluded(rule):
    assert rule in _ignore_rules()


# --- compose runtime hardening -------------------------------------------------------


@pytest.mark.parametrize("setting", [
    r"read_only:\s*true",
    r"cap_drop:\s*\n\s*- ALL",
    r"security_opt:\s*\n\s*- no-new-privileges:true",
    r"tmpfs:\s*\n\s*- /tmp:rw,noexec,nosuid,nodev",
    r"mem_limit:\s*\d+m",
    r"cpus:\s*[\d.]+",
    r"pids_limit:\s*\d+",
    r"CLOUDGUARD_SCAN_MODE:\s*demo",
    r'"127\.0\.0\.1:\$\{CLOUDGUARD_HOST_PORT:-8000\}:8000"',
])
def test_compose_hardening(setting):
    assert re.search(setting, COMPOSE), setting


def test_compose_has_no_privileged_or_host_access():
    for forbidden in ("privileged", "cap_add", "network_mode: host", "docker.sock",
                      "env_file", "volumes:"):
        assert forbidden not in COMPOSE, forbidden


# --- dependency lock ------------------------------------------------------------------


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _lock_pins() -> dict[str, str]:
    pins = {}
    for line in LOCK.splitlines():
        if line and not line.startswith("#"):
            name, version = line.split("==")
            pins[_normalize(name)] = version
    return pins


def test_lock_pins_every_direct_requirement_exactly():
    pins = _lock_pins()
    for line in REQUIREMENTS.splitlines():
        if line and not line.startswith("#"):
            name = _normalize(re.split(r"[\[<>=!~]", line, maxsplit=1)[0])
            assert name in pins, name


def test_lock_respects_the_opentelemetry_cap():
    major, minor, *_ = (int(x) for x in _lock_pins()["opentelemetry-api"].split("."))
    assert (major, minor) < (1, 46)
