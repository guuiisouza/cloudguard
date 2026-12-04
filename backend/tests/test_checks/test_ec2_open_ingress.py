from __future__ import annotations

import pytest

from app.checks.ec2_open_ingress import DATABASE_PORTS, SecurityGroupOpenIngressCheck
from app.core.models import FindingStatus, Severity


def rule(protocol="tcp", from_port=None, to_port=None, *, v4="0.0.0.0/0", v6=None):
    entry = {
        "IpProtocol": protocol,
        "IpRanges": [{"CidrIp": v4}] if v4 else [],
        "Ipv6Ranges": [{"CidrIpv6": v6}] if v6 else [],
        "PrefixListIds": [],
        "UserIdGroupPairs": [],
    }
    if from_port is not None:
        entry["FromPort"] = from_port
        entry["ToPort"] = from_port if to_port is None else to_port
    return entry


def group(*rules, group_id="sg-0123456789abcdef0", owner="000000000000"):
    return {
        "GroupId": group_id,
        "GroupName": "test-sg",
        "OwnerId": owner,
        "VpcId": "vpc-0123456789abcdef0",
        "IpPermissions": list(rules),
    }


def evaluate(*rules):
    data = {"security_groups": {"us-east-1": [group(*rules)]}}
    findings = SecurityGroupOpenIngressCheck().run(data)
    assert len(findings) == 1
    return findings[0]


@pytest.mark.parametrize(
    ("rules", "status", "severity"),
    [
        # --- PASS ---------------------------------------------------------
        ((), FindingStatus.PASS, Severity.INFO),
        ((rule(from_port=22, v4="10.0.0.0/8"),), FindingStatus.PASS, Severity.INFO),
        ((rule("-1", v4=None),), FindingStatus.PASS, Severity.INFO),
        # --- CRITICAL -------------------------------------------------------
        ((rule("-1"),), FindingStatus.FAIL, Severity.CRITICAL),
        ((rule("tcp", 0, 65535),), FindingStatus.FAIL, Severity.CRITICAL),
        ((rule("tcp", 2000, 2999),), FindingStatus.FAIL, Severity.CRITICAL),  # 1000 ports
        ((rule(from_port=22),), FindingStatus.FAIL, Severity.CRITICAL),
        ((rule(from_port=3389),), FindingStatus.FAIL, Severity.CRITICAL),
        ((rule("tcp", 20, 25),), FindingStatus.FAIL, Severity.CRITICAL),  # range contains 22
        ((rule("6", 22),), FindingStatus.FAIL, Severity.CRITICAL),  # numeric protocol alias
        ((rule(from_port=22, v4=None, v6="::/0"),), FindingStatus.FAIL, Severity.CRITICAL),
        # --- HIGH -------------------------------------------------------------
        ((rule(from_port=8080),), FindingStatus.FAIL, Severity.HIGH),
        ((rule("tcp", 2000, 2998),), FindingStatus.FAIL, Severity.HIGH),  # 999 ports
        ((rule("tcp", 80, 443),), FindingStatus.FAIL, Severity.HIGH),  # not only 80/443
        ((rule("udp", 53),), FindingStatus.FAIL, Severity.HIGH),
        ((rule("icmp", -1, -1),), FindingStatus.FAIL, Severity.HIGH),
        # --- LOW --------------------------------------------------------------
        ((rule(from_port=80),), FindingStatus.FAIL, Severity.LOW),
        ((rule(from_port=443, v6="::/0"),), FindingStatus.FAIL, Severity.LOW),
        ((rule(from_port=80), rule(from_port=443)), FindingStatus.FAIL, Severity.LOW),
        # --- highest rule wins ------------------------------------------------
        ((rule(from_port=443), rule(from_port=22)), FindingStatus.FAIL, Severity.CRITICAL),
        ((rule(from_port=443), rule(from_port=8080)), FindingStatus.FAIL, Severity.HIGH),
    ],
    ids=[
        "pass-no-rules", "pass-private-cidr", "pass-self-reference",
        "critical-all-protocols", "critical-full-range", "critical-1000-ports",
        "critical-ssh", "critical-rdp", "critical-range-with-ssh", "critical-protocol-6",
        "critical-ssh-ipv6",
        "high-8080", "high-999-ports", "high-80-443-range", "high-udp-dns", "high-icmp",
        "low-http", "low-https-ipv6", "low-http-and-https",
        "highest-critical", "highest-high",
    ],
)
def test_severity_table(rules, status, severity):
    finding = evaluate(*rules)
    assert finding.status is status
    assert finding.severity is severity


@pytest.mark.parametrize("port", sorted(DATABASE_PORTS))
def test_every_database_port_is_critical(port):
    finding = evaluate(rule(from_port=port))
    assert finding.severity is Severity.CRITICAL
    assert "database port" in finding.evidence["open_rules"][0]["reason"]


@pytest.mark.parametrize(
    ("rules", "reason"),
    [
        ((rule("-1"),), "all protocols"),
        ((rule("tcp", 2000, 2999),), "wide port range (1000 ports)"),
        ((rule("tcp", 1000, 1500),), "database port 1433 (SQL Server)"),
        ((rule("tcp", 20, 25),), "administrative port 22 (SSH)"),
        ((rule(from_port=443),), "web port"),
    ],
)
def test_reason_explains_classification(rules, reason):
    assert reason in evaluate(*rules).evidence["open_rules"][0]["reason"]


def test_regions_are_iterated_and_arn_is_built():
    data = {"security_groups": {
        "us-east-1": [group(rule(from_port=22), group_id="sg-aaa")],
        "sa-east-1": [group(group_id="sg-bbb")],
    }}
    findings = {f.resource_id: f for f in SecurityGroupOpenIngressCheck().run(data)}
    assert findings["sg-aaa"].region == "us-east-1"
    assert findings["sg-bbb"].region == "sa-east-1"
    assert findings["sg-aaa"].resource_arn == (
        "arn:aws:ec2:us-east-1:000000000000:security-group/sg-aaa")
    assert findings["sg-aaa"].account_id == "000000000000"


def test_fail_has_raw_evidence_and_revoke_command():
    finding = evaluate(rule(from_port=5432, v4="0.0.0.0/0", v6="::/0"))
    assert finding.evidence["IpPermissions"][0]["FromPort"] == 5432
    open_rule = finding.evidence["open_rules"][0]
    assert open_rule["sources"] == ["0.0.0.0/0", "::/0"]
    assert open_rule["ports"] == "5432"
    command = finding.remediation.cli_command
    assert command.startswith("aws ec2 revoke-security-group-ingress --region us-east-1")
    assert '"CidrIpv6":"::/0"' in command and '"FromPort":5432' in command


def test_metadata_is_complete():
    meta = SecurityGroupOpenIngressCheck.metadata
    assert meta.id == "CG-EC2-001"
    assert meta.references and meta.tags
    note = meta.false_positive_note
    assert "80/443" in note and "attached" in note and "WAF" in note
