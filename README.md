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
    C -- "boto3-shaped dict<br/>(collected once)" --> E[AuditEngine]
    R[CheckRegistry] --> E
    E --> K[Check.run]
    K --> F[Finding]
    F --> S[Score 0-100]
    F & S --> RES[ScanResult]
    RES --> API[FastAPI<br/>POST /api/scan]
    RES -.-> REP[Report - planned]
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
uvicorn app.main:app --reload     # then open http://127.0.0.1:8000/docs
pytest --cov=app                  # run the tests
ruff check .                      # lint
python -m bandit -r app           # static security analysis
python -m pip_audit -r requirements.txt -r requirements-dev.txt
```

With the server running:

```bash
curl http://127.0.0.1:8000/api/health          # liveness
curl http://127.0.0.1:8000/api/checks          # check catalog
curl -X POST http://127.0.0.1:8000/api/scan    # run a scan on the demo data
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

In development: **Phase 3, audit engine working end to end on simulated data**.

Implemented:

- Three security checks (catalog in [docs/CHECKS.md](docs/CHECKS.md)):
  - `CG-S3-001` S3 bucket allows public access (policy, ACL, Block Public Access)
  - `CG-EC2-001` Security group allows unrestricted ingress (rated by port/protocol)
  - `CG-IAM-001` IAM user with console access but no MFA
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
- 165 automated tests (99% coverage), linting and security scanning

## Roadmap

| Item | Status |
|------|--------|
| Backend foundation (models, registry, health API) | Done |
| Demo collector (fixtures) and first S3 / Security Group / IAM checks | Done |
| Audit engine and risk score | Done |
| Reports (export) | Planned |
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
