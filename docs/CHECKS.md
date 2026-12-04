# Check catalog

Every check is pure logic: it receives boto3-shaped data from a collector and
returns one finding per resource with status `PASS`, `FAIL`,
`NOT_APPLICABLE` or `ERROR` (data present but unreadable: never a silent
PASS). `FAIL` findings carry the severity computed for that resource, the raw `evidence` that triggered them and a `remediation` with
steps and an AWS CLI command. `PASS`, `NOT_APPLICABLE` and `ERROR` findings use
severity `INFO`.

The live catalog is also available from the API: `GET /api/checks`.

| ID | Title | Service | Possible severities |
|----|-------|---------|---------------------|
| [CG-S3-001](#cg-s3-001--s3-bucket-allows-public-access) | S3 bucket allows public access | s3 | CRITICAL, HIGH, MEDIUM |
| [CG-EC2-001](#cg-ec2-001--security-group-allows-unrestricted-ingress) | Security group allows unrestricted ingress | ec2 | CRITICAL, HIGH, LOW |
| [CG-IAM-001](#cg-iam-001--iam-user-without-mfa) | IAM user without MFA | iam | CRITICAL, HIGH |
| [CG-IAM-002](#cg-iam-002--overly-permissive-customer-managed-policy) | Overly permissive customer managed policy | iam | CRITICAL, HIGH |
| [CG-EC2-002](#cg-ec2-002--ebs-volume-not-encrypted) | EBS volume not encrypted | ec2 | HIGH, MEDIUM |
| [CG-CLOUDTRAIL-001](#cg-cloudtrail-001--cloudtrail-misconfiguration) | CloudTrail misconfiguration (account and trails) | cloudtrail | CRITICAL, HIGH, MEDIUM |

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

---

## CG-IAM-002 — Overly permissive customer managed policy

**Default severity:** HIGH · **Source:** `backend/app/checks/iam_policy_permissive.py`

Evaluates the default version of every **customer managed** policy. The
issue is not that broad permissions exist, but that a policy the account
wrote grants more than it needs. Every `Allow` statement is inspected and
the policy takes the most severe pattern found:

| Condition | Result |
|-----------|--------|
| `Action: "*"` (or `"*:*"`) on `Resource: "*"` | FAIL · CRITICAL |
| Whole-service wildcard (`"s3:*"`, `"iam:*"`...) on `Resource: "*"` | FAIL · HIGH |
| An action matching `iam:PassRole` (including `iam:Pass*`) on `Resource: "*"` | FAIL · HIGH |
| `Allow` with `NotAction` (any resource) | FAIL · HIGH |
| None of the above | PASS |
| AWS managed policy (`arn:aws:iam::aws:policy/...`) | NOT_APPLICABLE |
| Default version document missing or unreadable | ERROR |

`iam:PassRole` on every resource is a privilege escalation path: the
principal can hand any role of the account, including an administrative
one, to a service it controls (EC2 instance profile, Lambda, Glue...) and
then act with that role's permissions. `Allow` + `NotAction` grants every
action of every service except the ones listed, including services created
later. Action matching is case-insensitive and honours IAM wildcards (`*`,
`?`). `Deny` statements are ignored because they only restrict.

**References:**
[IAM best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html) ·
[Passing a role to an AWS service](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html) ·
[NotAction](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html) ·
[Security Hub IAM controls](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html)

**Known false positives / limitations:**
- AWS managed policies such as `AdministratorAccess` are not evaluated: they
  are legitimate as policies, and the risk is **who they are attached to**,
  which is a different check.
- `Condition` blocks are not interpreted: a statement limited by source IP,
  MFA, tags or organization is still reported (flagged `has_condition`).
- Unattached policies are reported too (latent risk; see `AttachmentCount`).
- Inline policies, permissions boundaries, SCPs, partial wildcards
  (`"s3:Get*"`) and wildcard role ARNs (`role/*`) are not evaluated, so a
  PASS is not proof of least privilege.

---

## CG-EC2-002 — EBS volume not encrypted

**Default severity:** HIGH · **Source:** `backend/app/checks/ebs_encryption.py`

| Condition | Result |
|-----------|--------|
| `Encrypted: true` | PASS |
| Not encrypted, attached to an instance (attachment not `detached`) | FAIL · HIGH |
| Not encrypted, not attached (`State: available`) | FAIL · MEDIUM |

A missing `Encrypted` key counts as not encrypted. The remediation explains
that a volume cannot be encrypted in place (snapshot, encrypted copy, new
volume) and enables encryption by default for the region.

**References:**
[Amazon EBS encryption](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html) ·
[Encryption by default](https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html) ·
[Security Hub EC2 controls](https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html)

**Known false positives / limitations:**
- Encryption at rest does not protect against access through the instance's
  operating system nor against compromised credentials allowed to use the
  volume or its KMS key.
- Volumes created before encryption by default was adopted may already be
  part of a planned migration.
- The KMS key in use (AWS managed vs. customer managed) is not evaluated.

---

## CG-CLOUDTRAIL-001 — CloudTrail misconfiguration

**Default severity:** CRITICAL · **Source:** `backend/app/checks/cloudtrail_config.py`

The first **account-level** check. It answers two questions, each with its
own resource, so a finding never mixes two problems:

**1. Account coverage** — one finding per account. `resource_id` is the
account id (`resource_type: AWS::::Account`, the type AWS Config uses for
the account itself), so the `finding_id` stays stable across scans and
differs between accounts. If the account id is unknown it falls back to
`current-account`.

| Condition | Result |
|-----------|--------|
| No trail at all | FAIL · CRITICAL |
| No multi-region trail that is logging | FAIL · HIGH |
| A multi-region trail is logging | PASS |

**2. Each trail** — one finding per trail (`resource_id`: trail name).

| Condition | Result |
|-----------|--------|
| `TrailStatus.IsLogging` false (trail stopped) | FAIL · CRITICAL |
| `LogFileValidationEnabled` false | FAIL · MEDIUM |
| Logging with validation | PASS |
| Status unavailable | ERROR |

A multi-region, logging, validated trail therefore gives PASS on both
levels. Log file integrity validation delivers hourly digest files (SHA-256
hashes signed with RSA, chained to the previous digest); `aws cloudtrail
validate-logs` then proves whether a log file was changed, deleted or forged
after delivery, which is what makes the logs usable as evidence.

**References:**
[Creating a trail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html) ·
[Log file integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) ·
[Organization trails](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html) ·
[Security Hub CloudTrail controls](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html)

**Known false positives / limitations:**
- An organization may centralize auditing in a log archive account through
  an AWS Organizations trail; then the absence of a local trail is not a
  problem (an organization trail visible to the account counts as coverage),
  and it cannot be changed from a member account.
- A stopped single trail yields two findings (trail CRITICAL, account HIGH):
  the same root cause seen as "this trail is stopped" and "the account has
  no coverage".
- The S3 bucket policy and encryption, CloudWatch Logs integration, data
  event selectors and actual log delivery are not verified.
