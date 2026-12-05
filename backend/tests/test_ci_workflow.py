"""Static guards for the CI pipeline (.github/workflows/).

They read the workflow files as text and fail if a later edit weakens the
pipeline's own security: an action referenced by a mutable tag, a broader
token, a secret, or a smoke test that no longer runs.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
WORKFLOWS = sorted(WORKFLOW_DIR.glob("*.y*ml"))
CI = (WORKFLOW_DIR / "ci.yml").read_text(encoding="utf-8")
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)(.*)$", re.MULTILINE)


def _code(text: str) -> str:
    """Workflow text without full-line comments."""
    return "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("#"))


def test_there_is_a_workflow():
    assert WORKFLOWS


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_by_full_commit_sha(workflow):
    uses = USES.findall(workflow.read_text(encoding="utf-8"))
    assert uses, "no action used"
    for ref, comment in uses:
        if ref.startswith("./"):
            continue  # local action: versioned with this repository
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"#\s*v\d+\.\d+\.\d+", comment), f"{ref}: missing '# vX.Y.Z'"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_token_permissions_are_read_only(workflow):
    code = _code(workflow.read_text(encoding="utf-8"))
    # Exactly one block, at the top level, granting only contents: read; no
    # job widens it with its own permissions block.
    assert re.search(r"^permissions:\n  contents: read\n(?!  )", code, re.MULTILINE)
    assert code.count("permissions:") == 1
    assert "write" not in code


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_no_secret_and_no_unsafe_trigger(workflow):
    code = _code(workflow.read_text(encoding="utf-8"))
    assert "secrets." not in code
    # pull_request_target runs fork code with a privileged token.
    assert "pull_request_target" not in code


def test_ci_runs_the_quality_gates():
    code = _code(CI)
    for command in ("ruff check .", "pytest --cov=app", "bandit -r app",
                    "pytest tests/test_dependency_lock.py",
                    "pip_audit -r requirements.txt -r requirements-dev.txt",
                    "pip_audit -r requirements.lock --no-deps --disable-pip"):
        assert command in code, command


def test_ci_builds_with_the_readme_command_and_runs_the_smoke_test():
    command = "docker compose -f docker/docker-compose.yml up --build -d"
    assert command in README
    assert command in _code(CI)
    assert "bash docker/smoke-test.sh" in _code(CI)
    # The image is never published from CI.
    assert not re.search(r"docker (image )?push|docker login", _code(CI))


def test_coverage_floor_is_configured():
    pyproject = (REPO_ROOT / "backend" / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r"^fail_under\s*=\s*(\d+)", pyproject, re.MULTILINE)
    assert match and int(match.group(1)) >= 90


def test_ci_scans_the_built_image_and_gates_only_fixable_findings():
    code = _code(CI)
    assert "aquasecurity/trivy-action@" in code
    assert "image-ref: cloudguard:0.1.0" in code
    gate = code.split("Image vulnerability gate", 1)[1]
    assert "ignore-unfixed: true" in gate
    assert 'exit-code: "1"' in gate
    assert "severity: HIGH,CRITICAL" in gate


def test_dependabot_covers_every_pinned_ecosystem():
    config = _code((REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = set(re.findall(r"package-ecosystem:\s*(\S+)", config))
    assert ecosystems == {"github-actions", "pip", "docker"}
    assert config.count("interval: weekly") == len(ecosystems)
    assert config.count("open-pull-requests-limit:") == len(ecosystems)
