# Known limitations

This document is intentionally honest about what CloudGuard does **not** do.
It is updated as the project evolves.

## Current state (Phase 2)

- **Demo mode with simulated data only.** There is no AWS account behind this
  project. Scans will run against JSON fixtures that imitate boto3 responses;
  results describe those fixtures, not a real environment.
- **No real AWS integration yet.** `scan_mode=localstack` and `scan_mode=aws`
  are accepted by the configuration but have no collector implementation.
  A read-only AWS collector is planned for a later phase.
- **No security checks yet.** The check registry is empty; the first checks
  arrive in Phase 3.
- **No authentication or authorization.** The API is meant to run locally.
  Do not expose it on a public network.
- **Findings are ephemeral.** There is no database; results are not persisted
  between runs or across restarts.
- **Not a compliance tool.** Checks may reference public guidance (e.g. CIS
  AWS Foundations Benchmark) as technical background only. CloudGuard does
  not certify or attest compliance with any standard.
- **Finding identity** is derived from `check_id + resource_id`. Two accounts
  with a resource of the same name would produce the same `finding_id`;
  multi-account support would need the account id in the hash.

## False positives per check

Each check documents its known false-positive scenarios in
`CheckMetadata.false_positive_note`. This section will summarize them once
checks exist.

| Check ID | Known false-positive scenarios |
|----------|-------------------------------|
| _none yet_ | — |
