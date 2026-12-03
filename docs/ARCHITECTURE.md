# CloudGuard architecture

## Overview

```mermaid
flowchart LR
    subgraph Sources["Data sources"]
        FX[(JSON fixtures<br/>demo)]
        LS[(LocalStack<br/>later)]
        AWS[(AWS API<br/>read-only, later)]
    end

    subgraph Collectors["collectors/ (only I/O layer)"]
        BC[BaseCollector]
    end

    subgraph Core["core/ + checks/ (pure logic)"]
        REG[CheckRegistry]
        CHK[Check.run]
        F[Finding]
    end

    subgraph Out["Output"]
        REP[reporting/]
        API[FastAPI /api]
    end

    FX --> BC
    LS --> BC
    AWS --> BC
    BC -- "normalized dict<br/>(boto3 shape)" --> CHK
    REG -- "provides checks" --> CHK
    CHK --> F
    F --> REP
    F --> API
```

## Layers

| Layer | Path | Responsibility | May do I/O? |
|-------|------|----------------|-------------|
| Config | `app/config.py` | Typed settings from `CLOUDGUARD_*` env vars | Reads env only |
| API | `app/api/`, `app/main.py` | HTTP routes, CORS, sanitized error handling; settings live in `app.state` | HTTP only |
| Core models | `app/core/models.py` | Pydantic models: single source of truth | No |
| Registry | `app/core/registry.py` | Check contract (`Protocol`) and catalog | No |
| Collectors | `app/collectors/` | Fetch resource data, return boto3-shaped dicts | **Yes (only layer)** |
| Checks | `app/checks/` | Evaluate data, produce `Finding`s | No |
| Reporting | `app/reporting/` | Render scan results | Writes reports (later) |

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

## Check contract

```python
class Check(Protocol):
    metadata: CheckMetadata          # id CG-<SERVICE>-<NNN>, severity, references...
    def run(self, data: CollectedData) -> list[Finding]: ...
```

Checks register through `@registry.register`; duplicate ids raise an error at
import time.

## Finding identity

`Finding.finding_id` is a hash of `check_id + resource_id`. The same problem
on the same resource keeps the same id across scans, which allows
deduplication and tracking whether an issue was fixed.

## Phase map (architecture-relevant)

- Phase 2 (current): models, registry, collector contract, health API.
- Phase 3: `MockCollector` (fixtures), first checks, scoring.
- Phase 8: `AWSCollector` (boto3, read-only).
