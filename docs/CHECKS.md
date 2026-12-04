# Check catalog

Every check is pure logic: it receives boto3-shaped data from a collector and
returns one finding per resource with status `PASS`, `FAIL` or
`NOT_APPLICABLE`. `FAIL` findings carry the severity computed for that
resource, the raw `evidence` that triggered them and a `remediation` with
steps and an AWS CLI command. `PASS` and `NOT_APPLICABLE` findings use
severity `INFO`.

The live catalog is also available from the API: `GET /api/checks`.

| ID | Title | Service | Possible severities |
|----|-------|---------|---------------------|
| [CG-S3-001](#cg-s3-001--s3-bucket-allows-public-access) | S3 bucket allows public access | s3 | CRITICAL, HIGH, MEDIUM |
| [CG-EC2-001](#cg-ec2-001--security-group-allows-unrestricted-ingress) | Security group allows unrestricted ingress | ec2 | CRITICAL, HIGH, LOW |
| [CG-IAM-001](#cg-iam-001--iam-user-without-mfa) | IAM user without MFA | iam | CRITICAL, HIGH |

---

## CG-S3-001 — S3 bucket allows public access

**Default severity:** CRITICAL · **Source:** `backend/app/checks/s3_public_access.py`

Evaluates three exposure vectors per bucket and reports the most severe one:

| Condition | Result |
|-----------|--------|
| Bucket policy `Allow` with `Principal: "*"` (read or write) | FAIL · CRITICAL |
| ACL grant to `AllUsers` (READ, READ_ACP, WRITE, WRITE_ACP, FULL_CONTROL) | FAIL · CRITICAL |
| ACL grant to `AuthenticatedUsers` (any AWS account) | FAIL · HIGH |
| No public grant, but any of the four Block Public Access flags disabled or missing | FAIL · MEDIUM |
| All four Block Public Access flags enabled and no public grant | PASS |

The evidence records each vector found (source, grantee, read/write access)
and the missing Block Public Access flags. An unparsable bucket policy makes
the check raise, so the engine reports an error instead of a false PASS.

**References:**
[Blocking public access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) ·
[ACL overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html) ·
[Bucket policies](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-policies.html) ·
[Security Hub S3 controls](https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html)

**Known false positives / limitations:**
- Buckets that are public by design (static websites, open datasets).
- Policy `Condition` blocks (`aws:SourceIp`, `aws:PrincipalOrgID`,
  `aws:SourceVpce`, ...) are not interpreted: a restricted `Principal: "*"`
  statement is still reported (flagged with `has_condition: true`).
- Account-level Block Public Access is not considered.
- A public ACL or policy is reported even if `IgnorePublicAcls` /
  `RestrictPublicBuckets` would neutralize it.

---

## CG-EC2-001 — Security group allows unrestricted ingress

**Default severity:** CRITICAL · **Source:** `backend/app/checks/ec2_open_ingress.py`

Inspects every inbound rule for sources `0.0.0.0/0` or `::/0`, classifies
each open rule and reports the most severe one per security group. A port
inside a declared range counts (`20-25` exposes SSH).

| Open rule | Result |
|-----------|--------|
| `IpProtocol: "-1"` (all protocols and ports) | FAIL · CRITICAL |
| Range of 1000 ports or more (e.g. `0-65535`) | FAIL · CRITICAL |
| Administrative ports: 22 (SSH), 3389 (RDP) | FAIL · CRITICAL |
| Database/cache ports: 3306, 5432, 1433, 1521, 27017, 6379, 9200, 5984, 11211 | FAIL · CRITICAL |
| Only ports 80 and/or 443 | FAIL · LOW |
| Any other port or protocol (e.g. 8080, UDP 53, ICMP) | FAIL · HIGH |
| No rule open to the internet | PASS |

The remediation includes a `revoke-security-group-ingress` command that
removes only the open sources of the offending rules.

**References:**
[Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html) ·
[VPC security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html) ·
[Security Hub EC2 controls](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html)

**Known false positives / limitations:**
- Ports 80/443 open to the internet are expected on a public web front end
  (hence LOW, not HIGH).
- The check does not know whether the security group is attached to any
  resource; an unused group is reported the same way.
- Compensating controls (network ACLs, WAF, a load balancer in front) are not
  evaluated.

---

## CG-IAM-001 — IAM user without MFA

**Default severity:** HIGH · **Source:** `backend/app/checks/iam_user_mfa.py`

| Condition | Result |
|-----------|--------|
| No `LoginProfile` (programmatic access only) | NOT_APPLICABLE |
| Console access and at least one MFA device | PASS |
| Console access, no MFA, `AdministratorAccess` or `IAMFullAccess` attached | FAIL · CRITICAL |
| Console access, no MFA, no administrative policy | FAIL · HIGH |

Administrative policies are matched by their exact AWS-managed ARN, so a
customer-managed policy that only reuses the name is not treated as admin.
`IAMFullAccess` counts as admin because it allows privilege escalation.

**References:**
[MFA in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html) ·
[IAM security best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html) ·
[Security Hub IAM controls](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html)

**Known false positives / limitations:**
- Break-glass accounts may intentionally rely on hardware MFA kept out of
  band or on other controls.
- With IAM Identity Center or federation, local IAM users are the exception
  and MFA is enforced by the identity provider.
- Only directly attached managed policies are inspected: admin rights from
  groups or inline policies are missed, which can under-rate a user as HIGH.
