"""Security checks: pure logic, no I/O, no AWS SDK imports.

Each module registers its check in the global registry when imported. The
imports below are explicit on purpose (no directory scanning): the set of
active checks is visible in one place, and a broken check fails at import
time instead of silently disappearing at runtime.
"""

from app.checks import (
    cloudtrail_config,
    ebs_encryption,
    ec2_open_ingress,
    iam_policy_permissive,
    iam_user_mfa,
    s3_public_access,
)

__all__ = [
    "cloudtrail_config",
    "ebs_encryption",
    "ec2_open_ingress",
    "iam_policy_permissive",
    "iam_user_mfa",
    "s3_public_access",
]
