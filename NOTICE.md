# Third-party notices

CloudGuard's own source code is distributed under a proprietary license (see
[LICENSE](LICENSE)). **That license covers only the author's own work.** The
third-party packages below are not part of it: each one remains subject to
its own license, and nothing in CloudGuard's license restricts or changes the
rights granted by those licenses.

The packages are installed from PyPI by the user; none of their source code
is copied into this repository.

Licenses were verified against each package's published metadata
(`License-Expression` / license classifiers) for the versions resolved on
2026-12-03. **Update this file whenever a dependency is added, removed or
changes license.**

## Runtime dependencies (`backend/requirements.txt`)

| Package | Purpose in CloudGuard | License |
|---------|-----------------------|---------|
| [fastapi](https://github.com/fastapi/fastapi) | HTTP API framework (routes, validation, OpenAPI docs) | MIT |
| [uvicorn](https://github.com/encode/uvicorn) (`[standard]` extras) | ASGI server that runs the API | BSD-3-Clause |
| [pydantic](https://github.com/pydantic/pydantic) | Domain models and data validation | MIT |
| [pydantic-settings](https://github.com/pydantic/pydantic-settings) | Typed configuration from `CLOUDGUARD_*` environment variables | MIT |

`uvicorn[standard]` also pulls optional transitive packages (e.g. `uvloop`
on Linux/macOS, `httptools`, `websockets`, `watchfiles`, `python-dotenv`),
each under its own license. `fastapi` requires `opentelemetry-api`
(Apache-2.0); `requirements.txt` only caps its version (see the comment
there), it is not a new dependency. `backend/requirements.lock` lists the exact
resolution of these packages installed in the Docker image.

## Docker image (`docker/Dockerfile`)

The image is built locally by the user and is not published. It is based on
the official [`python`](https://hub.docker.com/_/python) image (Python under
the PSF License; Debian packages under their own licenses, listed in
`/usr/share/doc/*/copyright` inside the image) and contains the runtime
packages above. Docker itself is a tool used to build and run the image; it
is not a project dependency and nothing from it is copied into the repository.

## CI actions (`.github/workflows/ci.yml`)

GitHub Actions run on GitHub's runners during CI only. They are referenced by
commit SHA, not installed or copied into the repository, and are not part of
the application. Licenses verified in each repository at the pinned commit.

| Action | Pinned release | Purpose in CloudGuard | License |
|--------|----------------|-----------------------|---------|
| [actions/checkout](https://github.com/actions/checkout) | v7.0.1 | Checks out the repository in the CI job | MIT |
| [actions/setup-python](https://github.com/actions/setup-python) | v7.1.0 | Installs the image's Python version and caches pip downloads | MIT |
| [aquasecurity/trivy-action](https://github.com/aquasecurity/trivy-action) | v0.36.0 (Trivy v0.70.0) | Vulnerability scan of the built Docker image | Apache-2.0 |

The CI runner also uses tools preinstalled on GitHub's Ubuntu image (Docker,
Docker Compose, ShellCheck, curl). They are not project dependencies.

## Development dependencies (`backend/requirements-dev.txt`)

| Package | Purpose in CloudGuard | License |
|---------|-----------------------|---------|
| [pytest](https://github.com/pytest-dev/pytest) | Test runner | MIT |
| [pytest-cov](https://github.com/pytest-dev/pytest-cov) | Test coverage reports | MIT |
| [httpx](https://github.com/encode/httpx) | HTTP client required by FastAPI's `TestClient` | BSD-3-Clause |
| [ruff](https://github.com/astral-sh/ruff) | Linter | MIT |
| [bandit](https://github.com/PyCQA/bandit) | Static security analysis (SAST) for Python | Apache-2.0 |
| [pip-audit](https://github.com/pypa/pip-audit) | Dependency vulnerability scanning (SCA) | Apache-2.0 |
| [packaging](https://github.com/pypa/packaging) | PEP 440 version parsing for the lock consistency test (already required by pytest and pip-audit) | Apache-2.0 OR BSD-2-Clause |

Development dependencies are used only to build and test the project; they
are not shipped as part of the application.
