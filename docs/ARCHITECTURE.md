# CloudGuard architecture

## Overview

```mermaid
flowchart LR
    subgraph Sources["Data sources"]
        FX[(JSON fixtures<br/>demo)]
        LS[(LocalStack<br/>planned)]
        AWS[(AWS API<br/>read-only, planned)]
    end

    subgraph Collectors["collectors/ (only I/O layer)"]
        MC[MockCollector]
        BC[BaseCollector]
    end

    subgraph Core["core/ + checks/ (pure logic)"]
        ENG[AuditEngine<br/>collect once,<br/>isolate failures]
        REG[CheckRegistry]
        CHK[Check.run]
        F[Finding]
        SC[scoring<br/>0-100]
    end

    subgraph Out["Output"]
        API[FastAPI<br/>POST /api/scan<br/>GET /api/checks<br/>POST /api/reports/*]
        UI[Dashboard<br/>static HTML/CSS/JS<br/>served at /]
        REP[reporting/<br/>CSV and JSON exporters]
    end

    FX --> MC
    LS -.-> BC
    AWS -.-> BC
    MC -. implements .-> BC
    BC -- "normalized dict<br/>(boto3 shape)" --> ENG
    REG -- "registered checks" --> ENG
    ENG --> CHK
    CHK --> F
    F --> SC
    F --> ENG
    SC --> ENG
    ENG -- "ScanResult" --> API
    UI -- "fetch (same origin)" --> API
    ENG -.-> REP
```

## Layers

| Layer | Path | Responsibility | May do I/O? |
|-------|------|----------------|-------------|
| Config | `app/config.py` | Typed settings from `CLOUDGUARD_*` env vars | Reads env only |
| API | `app/api/`, `app/main.py` | HTTP routes, CORS, sanitized error handling; settings live in `app.state` | HTTP only |
| Core models | `app/core/models.py` | Pydantic models: single source of truth | No |
| Registry | `app/core/registry.py` | Check contract (`Protocol`) and catalog | No |
| Collectors | `app/collectors/` | Fetch resource data, return boto3-shaped dicts | **Yes (only layer)** |
| Engine | `app/core/engine.py` | Collect once, run every check, isolate failures, build `ScanResult` | No (delegates to collector) |
| Scoring | `app/core/scoring.py` | 0-100 score from FAIL/PASS weights | No |
| Dashboard | `frontend/` | Static UI: renders the ScanResult, filters in the browser | Same-origin `fetch` only |
| Checks | `app/checks/` | Evaluate data, produce `Finding`s | No |
| Reporting | `app/reporting/` | Pure exporters: `ScanResult` in, bytes out (CSV, JSON) | No (the API sends the bytes) |

## Key decision: dependency inversion in data collection

Checks depend on a **data shape** (the boto3 response format), not on boto3
itself. Collectors are the only adapters to the outside world.

```
Collector (fixtures OR boto3) -> normalized dict -> Check -> Finding
```

Consequences:

1. **Demo mode with no duplicated code**: a fixture-based collector feeds the
   exact same checks the real collector will feed.
2. **Fast, deterministic tests**: checks are tested with plain dicts. No AWS
   account, no network, no mocking of HTTP calls.
3. **Zero risk of writing to AWS**: all external calls live in one auditable
   folder, and the real collector will use only read-only APIs.

This rule is enforced automatically by a test that parses every module
outside `app/collectors/` and fails if any imports `boto3`/`botocore`.

## Audit engine

`AuditEngine` receives a collector, collects every resource type **once**
(`s3_buckets`, `security_groups` and `ebs_volumes` per region, `iam_users`,
`iam_policies`, `cloudtrail_trails`), adds the scanned `account_id` as
context, and runs every registered check against that same data.

Each check declares the data keys it reads (`required_data`, e.g.
`("ebs_volumes",)`). The dependency is per check, not per service: two EC2
checks read different data, so losing EBS data must not skip the security
group check.

Failure isolation:

- A check that raises is recorded in `ScanResult.errors` with its id and the
  exception type, and the scan continues with the other checks.
- A resource type that cannot be collected is recorded as a collector error;
  only the checks that need it are skipped.
- Errors exposed in the result never include exception messages (which may
  contain paths or raw data); full details go to the server log.

Findings are sorted (FAIL first, then by severity), the summary and score are
computed, and the complete `ScanResult` is returned.

## Score

```
score = 100 * (1 - failed_weight / evaluated_weight)
```

FAIL findings weigh their own severity; PASS findings weigh their check's
default severity; NOT_APPLICABLE and ERROR are excluded. If nothing was
evaluated the score is `null`, not 100. See `app/core/scoring.py` and the
limitations in [LIMITATIONS.md](LIMITATIONS.md).

## Stateless API

`POST /api/scan` runs a scan and returns the full `ScanResult`; nothing is
stored on the server. `GET /api/checks` returns the check catalog. Modes
without a collector (`localstack`, `aws`) answer `501 Not Implemented`.

`POST /api/reports/csv` and `POST /api/reports/json` receive a `ScanResult`
in the request body and return it as a file download. The server does not
re-run the scan nor look anything up: the client owns the result, so the
export matches exactly what the user is looking at (including a filtered
subset), and a second scan, which could return different data, is never
involved. The body is validated against the same pydantic model (unknown
fields rejected, the derived `finding_id` verified), so a bad body is a 422.
The CSV exporter neutralizes spreadsheet formulas (CSV injection); the
rationale is documented in `app/reporting/csv_exporter.py` and
[LIMITATIONS.md](LIMITATIONS.md).

## Web dashboard

`frontend/` is plain HTML, CSS and native ES modules: no framework, no Node,
no build step. The FastAPI process serves it (`GET /` plus `StaticFiles` on
`/css` and `/js`; deliberately no catch-all mount, so `/api/*` keeps its own
404/405 behaviour).

| File | Responsibility |
|------|----------------|
| `js/api.js` | HTTP client, turns status codes (e.g. 501) into readable errors |
| `js/state.js` | Last ScanResult in memory, filters, sorting, derived counts |
| `js/charts.js` | Hand-written SVG donut (stroke-dasharray) and bar chart |
| `js/table.js` | Findings table, filters, expandable detail |
| `js/dom.js` | DOM helpers that only insert data as text |
| `js/reports.js` | Reports page: export scope, download via `fetch` + object URL (no CSP change) |
| `js/app.js` | Hash routing, scan flow, dashboard and catalog rendering |

Design rules: the browser keeps the last result in memory only (no
`localStorage`, matching the stateless API); data from the API is never
inserted as HTML; a Content-Security-Policy restricts every script, style,
image and connection to the same origin, so the UI works offline. Tests in
`backend/tests/test_frontend.py` enforce the no-external-resource and
no-unsafe-DOM rules.

## Zero-cost constraint

CloudGuard is designed to be built and evaluated without any AWS account or
cloud spend. This is a hard constraint, not a temporary shortcut:

- No AWS account is used and no real resource is ever provisioned.
- Data comes from JSON fixtures (demo mode), `moto` in tests and, later,
  LocalStack running in Docker.
- Terraform code, when added, is documentation-grade: it is validated with
  `terraform plan` only and is **never applied**.
- Collectors are strictly read-only: only `List*`, `Get*` and `Describe*`
  API calls are allowed. No code may create, modify or delete AWS resources.

## Packaging (Docker)

`docker/` holds the container setup; the build context is the repository root
(the image needs `backend/app` and `frontend/`), filtered by
`docker/Dockerfile.dockerignore` in allow-list form: only
`backend/requirements.lock`, `backend/app/` and `frontend/` reach the builder.

- **Multi-stage build.** A `build` stage installs the exact versions of
  `backend/requirements.lock` into `/opt/venv` and removes pip from it; the
  `runtime` stage starts from a clean `python:<version>-slim` image and copies
  only that virtualenv and the code. No compiler, cache, tests, dev tools,
  `.git` or `.env` reaches the final image.
- **Runtime identity.** A system user (`cloudguard`, UID/GID 10001, no shell,
  no home) runs the process; the code and packages are owned by root and only
  readable by it, so the process cannot modify itself.
- **Same app, same config.** The container runs `uvicorn app.main:app
  --no-server-header` with `CLOUDGUARD_*` variables; there is no
  container-specific code path. `config.py` resolves `frontend/` relative to
  the code, so the image keeps the repository layout under `/opt/cloudguard`.
- **Runtime hardening** lives in `docker-compose.yml`: read-only root
  filesystem with a `noexec` tmpfs on `/tmp`, `cap_drop: ALL`,
  `no-new-privileges`, memory/CPU/PID limits, port published on `127.0.0.1`.
- **Health.** The image's `HEALTHCHECK` calls `GET /api/health` with the
  standard library (the slim image has no curl).

`requirements.txt` states the supported ranges; `requirements.lock` freezes
the tested Linux resolution used by the image, so two builds of the same
commit install the same code.

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request to `main`.
Its role in the architecture is to verify the two artifacts the project
ships, the code and the container image, on a clean machine:

```
push / PR -> quality: ruff -> pytest (coverage floor) -> bandit -> pip-audit
          -> docker:  shellcheck -> compose up --build (README command)
                      -> docker/smoke-test.sh -> Trivy image scan
                      -> image size -> compose down
```

- **Same interpreter as the image.** The `quality` job reads the Python
  version from the `FROM` line of `docker/Dockerfile`, so tests run on the
  exact version that ships; there is one place to change it.
- **Same command as the README, same hardening as Compose.** The `docker` job
  starts the container with `docker compose ... up --build -d`, so the
  read-only root filesystem, `cap_drop: ALL`, `no-new-privileges` and limits
  of `docker-compose.yml` are active during the test; nothing is relaxed for
  CI. The smoke test then checks them from the kernel's side
  (`/proc/1/status`, `/proc/mounts`) and exercises the real HTTP API.
- **Pipeline security.** The `GITHUB_TOKEN` is read-only (`contents: read`),
  third-party actions are pinned by full commit SHA, the checkout does not
  persist credentials, no secret exists, and the image is never pushed.
  `tests/test_ci_workflow.py` guards these properties, like
  `tests/test_docker.py` guards the Dockerfile.
- **Coverage floor** lives in `backend/pyproject.toml` (`fail_under`), so the
  local `pytest --cov=app` and CI enforce the same threshold.

The two jobs run in parallel and are independent: a failing test does not
hide a broken image, and vice versa.

## Check contract

```python
class Check(Protocol):
    metadata: CheckMetadata          # id CG-<SERVICE>-<NNN>, severity, references...
    def run(self, data: CollectedData) -> list[Finding]: ...
```

Checks register through `@registry.register`; duplicate ids raise an error at
import time.

`app/checks/__init__.py` imports each check module explicitly (no directory
scanning), so the set of active checks is visible in one place and a broken
check fails at import time. The catalog is in [CHECKS.md](CHECKS.md).

### Check id convention

Every check has an id of the form `CG-<SERVICE>-<NNN>`, for example
`CG-S3-001`, `CG-EC2-001` or `CG-IAM-001`. `<SERVICE>` must equal the check's
`service` field upper-cased and `<NNN>` is a three-digit number. Both rules
are validated by the `CheckMetadata` model, so a malformed or inconsistent id
fails at import time instead of reaching a report.

## Finding identity

`Finding.finding_id` is a hash of `check_id + resource_id`. The same problem
on the same resource keeps the same id across scans, which allows
deduplication and tracking whether an issue was fixed.

Every finding also carries:

- `evidence`: the raw collected data that triggered it, so a reviewer can
  verify the result without re-running the scan.
- `false_positive_note`: the known limitations of the check and the
  scenarios in which the result may be a false positive.

Timestamps are timezone-aware and stored in UTC, and models reject unknown
fields, so malformed data fails loudly instead of being silently dropped.

## Phase map (architecture-relevant)

- Phase 2: models, registry, collector contract, health API.
- Phase 3: `MockCollector` (fixtures), first three checks, engine, scoring,
  scan and catalog API.
- Phase 4: static web dashboard served by the API.
- Phase 5: report export (CSV, JSON) from the client-held result.
- Phase 6: IAM policy, EBS encryption and CloudTrail checks;
  per-check data dependencies; first account-level check.
- Phase 7: hardened Docker image and Compose runtime.
- Phase 8 (current, MVP complete): CI pipeline; the Docker image is built
  and smoke-tested with its runtime hardening on every push.
- Next: `AWSCollector` (boto3, read-only), LocalStack, Terraform (`plan` only).

The frontend is plain HTML/CSS/JavaScript with no build step and no
Node toolchain. This is deliberate: the dashboard has about four screens, and
a build pipeline would add complexity without benefit.
