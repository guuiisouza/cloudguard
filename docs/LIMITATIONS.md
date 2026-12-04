# Known limitations

This document is intentionally honest about what CloudGuard does **not** do.
It is updated as the project evolves.

## Current state (Phase 4)

- **Demo mode with simulated data only.** There is no AWS account behind this
  project. Scans run against JSON fixtures that imitate boto3 responses;
  results describe those fixtures, not a real environment.
- **No real AWS integration yet.** `scan_mode=localstack` and `scan_mode=aws`
  are accepted by the configuration but `POST /api/scan` answers
  `501 Not Implemented` for them. A read-only AWS collector is planned.
- **Only three checks.** S3 public access, security group ingress and IAM
  console MFA. Many relevant areas (encryption, logging, key rotation, ...)
  are not covered yet.
- **Demo regions are fixed** to `us-east-1` and `sa-east-1`;
  `CLOUDGUARD_AWS_REGION` is not used in demo mode.
- **No authentication or authorization.** The API is meant to run locally.
  Do not expose it on a public network: `POST /api/scan` is unauthenticated.
- **Findings are ephemeral.** The API is stateless by design; nothing is
  persisted between scans or across restarts. Clients keep the results.
- **Not a compliance tool.** Checks reference AWS documentation and Security
  Hub controls as technical background only. CloudGuard does not certify or
  attest compliance with any standard.
- **Finding identity** is derived from `check_id + resource_id`. Two accounts
  with a resource of the same name would produce the same `finding_id`;
  multi-account support would need the account id in the hash.

## Web dashboard

- **Results are lost on reload.** The page keeps the last scan in memory only,
  by design (stateless API, no browser storage).
- **No column sorting or text search** in the findings table yet; it is sorted
  by severity and filtered by severity, service and status.
- **`/docs` is not offline.** FastAPI's interactive docs load Swagger UI from
  a CDN; the dashboard itself makes no external request.
- **Single scan at a time**, no comparison between scans.
- Browser support targets current evergreen browsers (native ES modules,
  `CSS.escape`, Clipboard API with a manual-copy fallback).

## Security score

`summary.score` (0-100) is computed as
`100 * (1 - failed_weight / evaluated_weight)`, see `app/core/scoring.py`.

- **Relative, not absolute.** The score only reflects the resources and
  checks that were evaluated. It is useful to follow one environment over
  time, but it is **not comparable between environments of different sizes**
  or with different sets of checks: one critical issue among 5 resources and
  among 500 resources weigh very differently.
- **No data is not a good score.** When nothing was evaluated the score is
  `null`, never 100.
- Weights per severity (`CRITICAL=10, HIGH=7, MEDIUM=4, LOW=1, INFO=0`) are a
  design choice, not an industry standard.

## False positives per check

Each check documents its known false-positive scenarios in
`CheckMetadata.false_positive_note` (also returned in every finding). Details
in [CHECKS.md](CHECKS.md).

| Check ID | Known false-positive scenarios |
|----------|-------------------------------|
| CG-S3-001 | Buckets public by design (static website, open dataset). Policy `Condition` blocks (`aws:SourceIp`, `aws:PrincipalOrgID`, `aws:SourceVpce`) are not interpreted. Account-level Block Public Access is ignored, and public grants already neutralized by `IgnorePublicAcls`/`RestrictPublicBuckets` are still reported. |
| CG-EC2-001 | Ports 80/443 open on a public web front end are expected (reported as LOW). Security groups not attached to any resource are reported the same way. Compensating controls (NACL, WAF, load balancer in front) are not evaluated. |
| CG-IAM-001 | Break-glass accounts with out-of-band hardware MFA. Environments using IAM Identity Center or federation, where MFA is enforced by the identity provider. Admin rights inherited from groups or inline policies are not detected (possible under-rating). |
