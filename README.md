# CloudGuard

**AWS Security Auditor**: detects insecure AWS configurations, classifies their risk and reports them.

![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License: Proprietary](https://img.shields.io/badge/license-proprietary-lightgrey)
![CI](https://img.shields.io/badge/CI-not%20configured%20yet-lightgrey)

> **Disclaimer.** CloudGuard is an educational and portfolio project. It is
> **not** a certified security, audit or compliance product, and its results
> are informational only. It runs **only on simulated data**: there is no AWS
> account behind this project and it does not create, modify or read any real
> cloud resource.

## Key design decision

Checks never talk to AWS. Data collection is inverted behind a collector
interface:

```
Collector (fixtures OR boto3) -> normalized dict -> Check -> Finding
```

- Collectors are the **only** layer allowed to do I/O. They return plain
  dicts in the same shape boto3 returns.
- A check is pure logic: it receives those dicts and returns findings. No
  check imports boto3 (enforced by an automated test).

Why it matters:

- **Tests without AWS**: checks are tested with plain dictionaries, with no
  account, network or HTTP mocking, so tests are fast and deterministic.
- **Zero cost**: a demo collector reading JSON fixtures feeds the exact same
  checks a real collector would, so the project runs fully without a cloud
  account.
- **Auditable safety**: every external call lives in one folder, which makes
  it easy to verify the tool never writes to AWS.

## Architecture

```mermaid
flowchart LR
    FX[(JSON fixtures)] --> C[Collector]
    AWS[(AWS API<br/>read-only, planned)] -.-> C
    C -- "boto3-shaped dict" --> K[Check.run]
    R[CheckRegistry] --> K
    K --> F[Finding]
    F --> REP[Report - planned]
    F --> API[FastAPI /api]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Tech stack

| Area | Tools |
|------|-------|
| Language | Python 3.12+ (developed on 3.14) |
| API | FastAPI, Uvicorn |
| Models / config | Pydantic v2, pydantic-settings |
| Tests | pytest, pytest-cov, httpx (TestClient) |
| Code quality / security | ruff, bandit (SAST), pip-audit (dependency CVEs) |

## Getting started

```bash
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux/macOS:  source .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt

cd backend
uvicorn app.main:app --reload     # then open http://127.0.0.1:8000/api/health
pytest --cov=app                  # run the tests
ruff check .                      # lint
python -m bandit -r app           # static security analysis
python -m pip_audit -r requirements.txt -r requirements-dev.txt
```

Example response of `GET /api/health`:

```json
{"status": "ok", "version": "0.1.0", "scan_mode": "demo", "timestamp": "2026-12-03T17:09:25.418095Z"}
```

Configuration is optional: copy `.env.example` to `.env` and adjust the
`CLOUDGUARD_*` variables.

## Project status

In development: **Phase 2, project foundation**.

Implemented:

- FastAPI app factory with CORS, sanitized error handler, and `GET /api/health`
- Typed configuration via `CLOUDGUARD_*` environment variables
- Pydantic v2 domain models (`Finding`, `CheckMetadata`, `ScanResult`, `ScanSummary`, ...)
- Pluggable check registry (currently empty)
- Abstract `BaseCollector` contract for S3 buckets, security groups and IAM users
- Automated tests, linting and security scanning

There are **no security checks yet**.

## Roadmap

| Item | Status |
|------|--------|
| Backend foundation (models, registry, health API) | Done |
| Demo collector (fixtures) and first S3 / Security Group / IAM checks | Planned |
| Risk scoring and reports | Planned |
| Web frontend | Planned |
| Docker and LocalStack | Planned |
| CI pipeline (GitHub Actions) | Planned |
| Terraform examples (`plan` only) | Planned |
| Read-only AWS collector | Planned |

## Security

- No credentials are stored in the code or the repository; `.env` and AWS
  credential files are git-ignored.
- Unhandled errors return a generic message with an error id; stack traces
  stay in the server log.
- Interactive API docs are disabled when `CLOUDGUARD_ENVIRONMENT=production`.
- The code is scanned with bandit and dependencies with pip-audit.
- Checks may cite public guidance (e.g. CIS AWS Foundations Benchmark) as
  technical references. This does not mean compliance with that guidance.

## Limitations

Simulated data only, no real AWS integration, no authentication, and
findings are not persisted. See [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License

Proprietary, all rights reserved. Viewing and running the code to evaluate
the author's work is permitted; reuse is not. See [LICENSE](LICENSE).
Third-party packages keep their own licenses: see [NOTICE.md](NOTICE.md).

## Author

Guilherme Lemos de Souza
