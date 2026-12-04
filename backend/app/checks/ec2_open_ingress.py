"""CG-EC2-001 - Security group allows unrestricted ingress.

Every ``IpPermissions`` entry is inspected for sources ``0.0.0.0/0`` (IPv4) or
``::/0`` (IPv6). Each open rule is classified, and the security group finding
takes the most severe rule:

- all protocols (``IpProtocol == "-1"``)                     -> CRITICAL
- wide port range (>= ``WIDE_RANGE_MIN_PORTS`` ports)         -> CRITICAL
- range containing an administrative port (22, 3389)          -> CRITICAL
- range containing a database/cache port                      -> CRITICAL
- only ports 80 and/or 443                                    -> LOW
- any other port or protocol                                  -> HIGH

A port inside a declared range counts: 20-25 exposes SSH (22).
"""

from __future__ import annotations

import json
from typing import Any

from app.checks.common import highest, make_finding
from app.core.models import (
    CheckMetadata,
    Finding,
    FindingStatus,
    Reference,
    Remediation,
    Severity,
)
from app.core.registry import CollectedData, registry

OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DATABASE_PORTS = {
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    1433: "SQL Server",
    1521: "Oracle",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch/OpenSearch",
    5984: "CouchDB",
    11211: "Memcached",
}
WEB_PORTS = {80, 443}
# A rule exposing this many ports or more is treated as "everything open".
WIDE_RANGE_MIN_PORTS = 1000

PROTOCOL_ALIASES = {"-1": "all", "all": "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}


def _protocol(raw: Any) -> str:
    value = str(raw).lower()
    return PROTOCOL_ALIASES.get(value, value)


def _classify(protocol: str, from_port: int, to_port: int) -> tuple[Severity, str]:
    if protocol == "all":
        return Severity.CRITICAL, "all protocols and ports are open"
    if protocol not in ("tcp", "udp"):
        return Severity.HIGH, f"protocol {protocol} is open"

    port_count = to_port - from_port + 1
    if port_count >= WIDE_RANGE_MIN_PORTS:
        return Severity.CRITICAL, f"wide port range ({port_count} ports)"

    exposed = range(from_port, to_port + 1)
    admin = [f"{p} ({ADMIN_PORTS[p]})" for p in exposed if p in ADMIN_PORTS]
    if admin:
        return Severity.CRITICAL, f"administrative port {', '.join(admin)}"
    databases = [f"{p} ({DATABASE_PORTS[p]})" for p in exposed if p in DATABASE_PORTS]
    if databases:
        return Severity.CRITICAL, f"database port {', '.join(databases)}"
    if set(exposed) <= WEB_PORTS:
        return Severity.LOW, "web port (HTTP/HTTPS)"
    return Severity.HIGH, "non-web service port"


def _port_label(protocol: str, from_port: int, to_port: int) -> str:
    if protocol == "all":
        return "all"
    if protocol not in ("tcp", "udp"):
        return "n/a"
    return str(from_port) if from_port == to_port else f"{from_port}-{to_port}"


def _open_rules(permissions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rules = []
    for permission in permissions or []:
        ipv4 = [r["CidrIp"] for r in permission.get("IpRanges", []) if r.get("CidrIp") == OPEN_IPV4]
        ipv6 = [r["CidrIpv6"] for r in permission.get("Ipv6Ranges", [])
                if r.get("CidrIpv6") == OPEN_IPV6]
        if not ipv4 and not ipv6:
            continue
        protocol = _protocol(permission.get("IpProtocol", "-1"))
        from_port = int(permission.get("FromPort", 0))
        to_port = int(permission.get("ToPort", 65535))
        severity, reason = _classify(protocol, from_port, to_port)
        rules.append(
            {
                "protocol": protocol,
                "ports": _port_label(protocol, from_port, to_port),
                "sources": ipv4 + ipv6,
                "severity": severity.value,
                "reason": reason,
                "raw": permission,
            }
        )
    return rules


def _revoke_payload(rule: dict[str, Any]) -> dict[str, Any]:
    raw = rule["raw"]
    payload: dict[str, Any] = {"IpProtocol": raw.get("IpProtocol", "-1")}
    for key in ("FromPort", "ToPort"):
        if key in raw:
            payload[key] = raw[key]
    if OPEN_IPV4 in rule["sources"]:
        payload["IpRanges"] = [{"CidrIp": OPEN_IPV4}]
    if OPEN_IPV6 in rule["sources"]:
        payload["Ipv6Ranges"] = [{"CidrIpv6": OPEN_IPV6}]
    return payload


@registry.register
class SecurityGroupOpenIngressCheck:
    metadata = CheckMetadata(
        id="CG-EC2-001",
        title="Security group allows unrestricted ingress",
        description=(
            "Detects security group inbound rules open to the whole internet "
            "(0.0.0.0/0 or ::/0) and rates them by the protocol and ports exposed."
        ),
        service="ec2",
        default_severity=Severity.CRITICAL,
        references=[
            Reference(
                title="Security group rules",
                url="https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
            ),
            Reference(
                title="Control traffic to your AWS resources using security groups",
                url="https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html",
            ),
            Reference(
                title="Security Hub controls for Amazon EC2",
                url="https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html",
            ),
        ],
        false_positive_note=(
            "Ports 80/443 open to the internet are expected on a public web front end "
            "(reported as LOW). The check does not know whether the security group is "
            "attached to any resource, and it does not evaluate compensating controls "
            "such as network ACLs, WAF or a load balancer in front of the instances."
        ),
        tags=["ec2", "network", "exposure", "security-group"],
    )

    required_data = ("security_groups",)

    def run(self, data: CollectedData) -> list[Finding]:
        findings = []
        for region, groups in data["security_groups"].items():
            findings.extend(self._evaluate(region, group) for group in groups)
        return findings

    def _evaluate(self, region: str, group: dict[str, Any]) -> Finding:
        group_id = group["GroupId"]
        name = group.get("GroupName", group_id)
        owner = group.get("OwnerId")
        rules = _open_rules(group.get("IpPermissions", []))

        common = {
            "resource_id": group_id,
            "resource_type": "AWS::EC2::SecurityGroup",
            "resource_arn": (f"arn:aws:ec2:{region}:{owner}:security-group/{group_id}"
                             if owner else None),
            "region": region,
            "account_id": owner,
            "evidence": {
                "GroupId": group_id,
                "GroupName": name,
                "VpcId": group.get("VpcId"),
                "IpPermissions": group.get("IpPermissions", []),
                "open_rules": [{k: v for k, v in r.items() if k != "raw"} for r in rules],
            },
        }

        if not rules:
            return make_finding(
                self.metadata,
                status=FindingStatus.PASS,
                description=f"Security group '{name}' ({group_id}) has no inbound rule "
                            "open to the internet.",
                **common,
            )

        severity = highest([Severity(r["severity"]) for r in rules])
        summary = "; ".join(f"{r['protocol']}/{r['ports']}: {r['reason']}" for r in rules)
        return make_finding(
            self.metadata,
            status=FindingStatus.FAIL,
            severity=severity,
            description=(f"Security group '{name}' ({group_id}) allows inbound traffic "
                         f"from the internet: {summary}."),
            remediation=self._remediation(region, group_id, rules, severity),
            **common,
        )

    @staticmethod
    def _remediation(
        region: str, group_id: str, rules: list[dict[str, Any]], severity: Severity
    ) -> Remediation:
        payload = json.dumps([_revoke_payload(r) for r in rules], separators=(",", ":"))
        steps = [
            "Replace 0.0.0.0/0 and ::/0 with the specific CIDRs or security groups "
            "that need access.",
            "For SSH/RDP, prefer AWS Systems Manager Session Manager over open ports.",
            "Keep databases and caches in private subnets, reachable only from the "
            "application tier.",
        ]
        if severity is Severity.LOW:
            steps.insert(0, "Confirm the group belongs to a public web tier; if so, "
                            "consider placing a load balancer or CloudFront in front.")
        return Remediation(
            summary="Restrict inbound rules to known sources instead of the whole internet.",
            steps=steps,
            cli_command=(f"aws ec2 revoke-security-group-ingress --region {region} "
                         f"--group-id {group_id} --ip-permissions '{payload}'"),
            console_path=f"EC2 > Security Groups > {group_id} > Inbound rules",
        )
