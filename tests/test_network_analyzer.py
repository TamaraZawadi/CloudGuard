from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


def create_group(rule):
    return SecurityGroup(
        group_id="sg-test-001",
        group_name="test-group",
        description="Test security group",
        vpc_id="vpc-test-001",
        ingress_rules=(rule,),
    )


def test_detects_public_ssh():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "SSH" in findings[0].title


def test_detects_public_rdp():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=3389,
        to_port=3389,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "RDP" in findings[0].title


def test_detects_public_mysql():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=3306,
        to_port=3306,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "MySQL" in findings[0].title


def test_public_https_is_informational():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=443,
        to_port=443,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "informational"


def test_restricted_ssh_produces_no_findings():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="10.0.1.0/24",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_detects_public_ipv6_ssh():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="::/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_detects_all_ports_exposed():
    rule = SecurityRule(
        direction="ingress",
        protocol="-1",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "critical"

def test_public_udp_mysql_produces_no_findings():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=3306,
        to_port=3306,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_public_udp_rdp_is_detected():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=3389,
        to_port=3389,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "RDP" in findings[0].title