# CloudGuard

**AWS Security Auditor**: detects insecure AWS configurations, classifies their risk and reports them.

![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License: Proprietary](https://img.shields.io/badge/license-proprietary-lightgrey)
[![CI](https://github.com/guuiisouza/cloudguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guuiisouza/cloudguard/actions/workflows/ci.yml)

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
    C -- "boto3-shaped dict<br/>(collected once)" --> E[AuditEngine]
    R[CheckRegistry] --> E
    E --> K[Check.run]
    K --> F[Finding]
    F --> S[Score 0-100]
    F & S --> RES[ScanResult]
    RES --> API[FastAPI<br/>POST /api/scan]
    API --> UI[Dashboard]
    UI -- "ScanResult in body" --> REP[POST /api/reports/csv, json]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Tech stack

| Area | Tools |
|------|-------|
| Language | Python 3.12+ (developed on 3.14; image and CI: 3.15) |
| API | FastAPI, Uvicorn |
| Models / config | Pydantic v2, pydantic-settings |
| Tests | pytest, pytest-cov, httpx (TestClient) |
| Code quality / security | ruff, bandit (SAST), pip-audit (dependency CVEs) |
| Packaging | Docker (multi-stage, non-root), Docker Compose |
| CI | GitHub Actions (actions pinned by SHA, read-only token) |

## Run with Docker

The quickest way: the only prerequisite is [Docker](https://docs.docker.com/get-docker/)
(Docker Desktop, or Docker Engine with the Compose plugin). No Python, no AWS
account and no credentials are needed. The container runs in **demo mode on
simulated data** (fictional account `000000000000`) and makes no call to AWS.

From the repository root:

```bash
docker compose -f docker/docker-compose.yml up --build -d
```

Open <http://localhost:8000/> and click **Run scan**. Then:

```bash
curl http://localhost:8000/api/health                   # {"status":"ok",...,"scan_mode":"demo"}
curl -X POST http://localhost:8000/api/scan             # findings of the six checks
docker compose -f docker/docker-compose.yml ps          # STATUS shows "(healthy)"
docker compose -f docker/docker-compose.yml exec cloudguard whoami   # cloudguard (not root)
docker compose -f docker/docker-compose.yml down        # stop and remove the container
```

To verify the running container the same way CI does (health, scan,
dashboard, non-root uid, read-only filesystem, dropped capabilities,
`no-new-privileges`, no `server` header, `healthy` status), run from the
repository root, with bash (Linux, macOS, WSL or Git Bash):

```bash
bash docker/smoke-test.sh
```

If port 8000 is already in use (for example by a local `uvicorn`), pick another
host port: `CLOUDGUARD_HOST_PORT=8001 docker compose -f docker/docker-compose.yml up --build -d`
(on PowerShell: `$env:CLOUDGUARD_HOST_PORT=8001` first). The smoke test
reads the same variable.

The image is hardened: multi-stage build, exact dependency versions, non-root
user, no pip, no tests or dev tools, `HEALTHCHECK` on `/api/health`. The
container runs with a read-only root filesystem, every Linux capability
dropped, `no-new-privileges`, memory/CPU/process limits, and is published on
`127.0.0.1` only. Interactive API docs are disabled in the container
(`CLOUDGUARD_ENVIRONMENT=production`). Details: [docker/Dockerfile](docker/Dockerfile),
[docker/docker-compose.yml](docker/docker-compose.yml) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#packaging-docker).

## Getting started (local Python)

```bash
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux/macOS:  source .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
```

One command starts the API **and** the web dashboard (served by the same
process, no Node or build step):

```bash
cd backend
uvicorn app.main:app --reload --no-server-header
```

`--no-server-header` stops uvicorn from announcing itself (`server: uvicorn`)
in every response; the Docker image always runs with it.

Open <http://127.0.0.1:8000/> and click **Run scan**. The dashboard makes no
request outside this server and works offline. The interactive API docs are at
`/docs` (they load Swagger UI from a CDN, so they need internet access).

Development checks, also from `backend/`:

```bash
pytest --cov=app                  # run the tests
ruff check .                      # lint
python -m bandit -r app           # static security analysis
python -m pip_audit -r requirements.txt -r requirements-dev.txt
python -m pip_audit -r requirements.lock --no-deps --disable-pip   # image versions
```

The same checks run in CI on every push and pull request to `main`
(see [Continuous integration](#continuous-integration)).

With the server running:

```bash
curl http://127.0.0.1:8000/api/health          # liveness
curl http://127.0.0.1:8000/api/checks          # check catalog
curl -X POST http://127.0.0.1:8000/api/scan    # run a scan on the demo data
# export: the ScanResult goes in the body (nothing is re-scanned or stored)
curl -s -X POST http://127.0.0.1:8000/api/scan -o scan.json
curl -X POST http://127.0.0.1:8000/api/reports/csv -H "Content-Type: application/json" \n     --data-binary @scan.json -OJ
```

Example response of `POST /api/scan` (real output, trimmed to one finding):

```json
{
  "scan_id": "92009c38-c447-4b1d-b486-d536066734bf",
  "mode": "demo",
  "duration_seconds": 0.002,
  "account_id": "000000000000",
  "regions": ["us-east-1", "sa-east-1"],
  "summary": {
    "total_findings": 19,
    "by_severity": {"CRITICAL": 6, "HIGH": 3, "MEDIUM": 1, "LOW": 1, "INFO": 0},
    "by_service": {"ec2": 8, "iam": 5, "s3": 6},
    "by_status": {"FAIL": 11, "PASS": 7, "ERROR": 0, "NOT_APPLICABLE": 1},
    "score": 42.7
  },
  "errors": [],
  "findings": [
    {
      "check_id": "CG-EC2-001",
      "title": "Security group allows unrestricted ingress",
      "severity": "CRITICAL",
      "status": "FAIL",
      "resource_id": "sg-0a1b2c3d4e5f60003",
      "resource_arn": "arn:aws:ec2:us-east-1:000000000000:security-group/sg-0a1b2c3d4e5f60003",
      "region": "us-east-1",
      "description": "Security group 'bastion-ssh' (sg-0a1b2c3d4e5f60003) allows inbound traffic from the internet: tcp/22: administrative port 22 (SSH).",
      "evidence": {
        "GroupName": "bastion-ssh",
        "open_rules": [
          {"protocol": "tcp", "ports": "22", "sources": ["0.0.0.0/0"],
           "severity": "CRITICAL", "reason": "administrative port 22 (SSH)"}
        ]
      },
      "remediation": {
        "summary": "Restrict inbound rules to known sources instead of the whole internet.",
        "cli_command": "aws ec2 revoke-security-group-ingress --region us-east-1 --group-id sg-0a1b2c3d4e5f60003 --ip-permissions '[{\"IpProtocol\":\"tcp\",\"FromPort\":22,\"ToPort\":22,\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\"}]}]'",
        "console_path": "EC2 > Security Groups > sg-0a1b2c3d4e5f60003 > Inbound rules"
      },
      "finding_id": "2c82d567433d3d46"
    }
  ]
}
```

The demo data is fictional (account `000000000000`); see
[backend/app/fixtures/README.md](backend/app/fixtures/README.md).

Configuration is optional: copy `.env.example` to `.env` and adjust the
`CLOUDGUARD_*` variables.

## Project status

MVP complete: **phases 1 to 8 done** (six security checks across S3, EC2,
IAM and CloudTrail, web dashboard, reports, hardened Docker image, CI). Every
result comes from simulated data; the read-only AWS collector does not exist
yet.

Implemented:

- Continuous integration (GitHub Actions): lint, tests with a coverage floor,
  bandit and pip-audit; the Docker image is built with the README command and
  smoke-tested with the runtime hardening active (see
  [Continuous integration](#continuous-integration))

- Docker packaging: one command (`docker compose up`) runs the API and the
  dashboard on a machine with only Docker installed; hardened image and runtime
  (see [Run with Docker](#run-with-docker))

- Report export: `POST /api/reports/csv` and `POST /api/reports/json`
  - The client sends the ScanResult it holds (all findings or the filtered
    subset); the server stays stateless and never re-runs the scan
  - CSV: one row per finding, UTF-8 with BOM, standard `csv` module quoting,
    and protection against CSV (formula) injection from attacker-controlled
    resource names
  - JSON: the full ScanResult, reloadable as a validated `ScanResult`
  - Reports page in the dashboard with scope (all / filtered) selection

- Web dashboard (plain HTML/CSS/JavaScript modules, no framework, no build
  step, no external resources):
  - Dashboard: score, totals, severity donut and per-service bars (hand-written
    SVG with text equivalents)
  - Findings: table sorted by severity, combinable filters, expandable detail
    with raw evidence, remediation, copyable CLI command and false-positive note
  - Checks catalog and About page; persistent demo-mode banner
  - Keyboard navigable, severity always shown as text plus color, responsive

- Six security checks (catalog in [docs/CHECKS.md](docs/CHECKS.md)):
  - `CG-S3-001` S3 bucket allows public access (policy, ACL, Block Public Access)
  - `CG-EC2-001` Security group allows unrestricted ingress (rated by port/protocol)
  - `CG-IAM-001` IAM user with console access but no MFA
  - `CG-IAM-002` Overly permissive customer managed policy (`*`, `service:*`,
    `iam:PassRole` on every resource, `Allow` + `NotAction`)
  - `CG-EC2-002` EBS volume not encrypted (rated by attachment)
  - `CG-CLOUDTRAIL-001` CloudTrail misconfiguration: account coverage
    (first account-level check) and per-trail logging and integrity validation
- `MockCollector` reading boto3-shaped JSON fixtures, with explicit errors on
  missing or malformed files
- `AuditEngine`: collects once, runs every check, isolates a failing check
  without aborting the scan
- Security score 0-100 (`null` when nothing was evaluated)
- API: `POST /api/scan`, `GET /api/checks`, `GET /api/health`; stateless,
  `501` for scan modes not implemented yet
- FastAPI app factory with CORS and a sanitized error handler
- Typed configuration via `CLOUDGUARD_*` environment variables
- Pydantic v2 domain models and a pluggable check registry
- 512 automated tests, linting and security scanning, including guards that
  keep the frontend free of external resources and unsafe DOM APIs

## Roadmap

| Item | Status |
|------|--------|
| Backend foundation (models, registry, health API) | Done |
| Demo collector (fixtures) and first S3 / Security Group / IAM checks | Done |
| IAM policy, EBS encryption and CloudTrail checks | Done |
| Audit engine and risk score | Done |
| Reports (export: CSV, JSON) | Done |
| Web dashboard | Done |
| Docker packaging (hardened image and runtime) | Done |
| CI pipeline (GitHub Actions) | Done |
| LocalStack | Planned |
| Terraform examples (`plan` only) | Planned |
| Read-only AWS collector | Planned |

## Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push and
pull request to `main`, with two jobs:

| Job | What it proves |
|-----|----------------|
| `quality` | `ruff check .`, `pytest --cov=app` (fails below the coverage floor in `pyproject.toml`), `bandit -r app`, `pip-audit` on `requirements.txt`, `requirements-dev.txt` and the image lock, on the same Python version as the image |
| `docker` | Builds and starts the image with the README command, then [`docker/smoke-test.sh`](docker/smoke-test.sh) checks the live container: `healthy` status, `GET /api/health`, findings from `POST /api/scan`, dashboard page, server process uid 10001 (not root), read-only root filesystem, zero capabilities, `no-new-privileges`, no `server` header. Trivy then scans the built image (Debian and Python packages) and fails on HIGH/CRITICAL vulnerabilities that have a fix. The image size is printed in the job summary; the image is never pushed |

The pipeline protects itself: the `GITHUB_TOKEN` is limited to
`contents: read`, every action is pinned by commit SHA, no secret is used,
and the checkout does not keep the token. The YAML comments explain each
choice; `tests/test_ci_workflow.py` fails if one of them is removed.

[Dependabot](.github/dependabot.yml) checks weekly for new versions of the
pinned actions, the Python dependencies and the base image, and opens pull
requests that go through this same pipeline: pinned versions get updated
deliberately instead of freezing.

## Security

- No credentials are stored in the code or the repository; `.env` and AWS
  credential files are git-ignored.
- Unhandled errors return a generic message with an error id; stack traces
  stay in the server log.
- Interactive API docs are disabled when `CLOUDGUARD_ENVIRONMENT=production`
  (the default in the Docker setup).
- The server does not disclose its software (`--no-server-header`).
- The container runs as an unprivileged user with a read-only filesystem, no
  Linux capabilities and `no-new-privileges`; the image contains no secrets,
  tests or development tools.
- The dashboard is served with a strict Content-Security-Policy (same-origin
  only, no inline code) plus `nosniff`, `no-referrer` and frame denial.
- Data shown in the dashboard is inserted as text, never as HTML: resource
  names and policies from an audited account cannot inject markup.
- The code is scanned with bandit, Python dependencies with pip-audit and
  the container image (OS and Python packages) with Trivy.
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
