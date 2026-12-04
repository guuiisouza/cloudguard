# Demo fixtures (simulated data)

**Everything in this folder is fictional.** These files imitate AWS API
responses so CloudGuard can run a complete scan without an AWS account.
No resource described here exists, and no data here came from a real
environment.

- Account id: `000000000000` (a placeholder, not a real account)
- Names, ids, ARNs and dates are invented but follow real AWS formats.
- The only access key id is `AKIAIOSFODNN7EXAMPLE`, the example value from the
  AWS documentation. No secret key is stored anywhere.

## Files and shape

Each file follows the boto3 response shape documented in
`app/collectors/base.py`. Datetimes are ISO 8601 strings because JSON has no
datetime type.

| File | Shape | boto3 source |
|------|-------|--------------|
| `s3_buckets.json` | list of buckets | `list_buckets` + per-bucket `get_*` calls |
| `security_groups.json` | object: region -> list of groups | `describe_security_groups`, one call per region |
| `iam_users.json` | list of users | `list_users` + per-user `list_*` / `get_login_profile` |

## Scenarios covered on purpose

The data deliberately mixes secure and insecure configurations, so a demo
scan shows every outcome:

| Check | PASS | FAIL | NOT_APPLICABLE |
|-------|------|------|----------------|
| CG-S3-001 | `acme-prod-app-logs`, `acme-finance-reports` | CRITICAL write (`acme-legacy-uploads`), CRITICAL read (`acme-marketing-website`), HIGH (`acme-partner-exchange`), MEDIUM (`acme-data-backups`) | — |
| CG-EC2-001 | both `default` groups, `app-internal` | CRITICAL (`bastion-ssh`, `legacy-debug-any`, `reporting-postgres`), HIGH (`monitoring-prometheus`), LOW (`web-alb-public`) | — |
| CG-IAM-001 | `carla.secops`, `diego.analyst` | CRITICAL (`alice.admin`), HIGH (`bruno.dev`) | `ci-deploy-bot` (no console access) |

A test (`tests/test_fixtures_quality.py`) fails if a change to these files
removes any of these outcomes.
