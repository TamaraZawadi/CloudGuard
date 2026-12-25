
from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


def create_group(rule):
    return SecurityGroup(
        group_id="sg-egress-test",
        group_name="egress-test-group",
        description="Test security group for outbound traffic",
        vpc_id="vpc-test-001",
        criticality="medium",
        egress_rules=(rule,),
    )


def test_detects_unrestricted_ipv4_egress():
    rule = SecurityRule(
        direction="egress",
        protocol="-1",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
        description="Allow all outbound traffic",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "outbound" in findings[0].title.lower()
    assert findings[0].risk_score == 6.0


def test_detects_unrestricted_ipv6_egress():
    rule = SecurityRule(
        direction="egress",
        protocol="-1",
        from_port=None,
        to_port=None,
        cidr="::/0",
        description="Allow all IPv6 outbound traffic",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_restricted_egress_produces_no_findings():
    rule = SecurityRule(
        direction="egress",
        protocol="-1",
        from_port=None,
        to_port=None,
        cidr="10.0.1.0/24",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_specific_public_https_egress_is_not_flagged():
    rule = SecurityRule(
        direction="egress",
        protocol="tcp",
        from_port=443,
        to_port=443,
        cidr="0.0.0.0/0",
        description="Allow outbound HTTPS",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_egress_finding_has_correct_evidence():
    rule = SecurityRule(
        direction="egress",
        protocol="-1",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].evidence == (
        "Protocol: -1, ports: None-None, source: 0.0.0.0/0"
    )
