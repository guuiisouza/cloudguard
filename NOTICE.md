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
each under its own license.

## Development dependencies (`backend/requirements-dev.txt`)

| Package | Purpose in CloudGuard | License |
|---------|-----------------------|---------|
| [pytest](https://github.com/pytest-dev/pytest) | Test runner | MIT |
| [pytest-cov](https://github.com/pytest-dev/pytest-cov) | Test coverage reports | MIT |
| [httpx](https://github.com/encode/httpx) | HTTP client required by FastAPI's `TestClient` | BSD-3-Clause |
| [ruff](https://github.com/astral-sh/ruff) | Linter | MIT |
| [bandit](https://github.com/PyCQA/bandit) | Static security analysis (SAST) for Python | Apache-2.0 |
| [pip-audit](https://github.com/pypa/pip-audit) | Dependency vulnerability scanning (SCA) | Apache-2.0 |

Development dependencies are used only to build and test the project; they
are not shipped as part of the application.
