
from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


def create_group(rule):
    return SecurityGroup(
        group_id="sg-udp-test",
        group_name="udp-test-group",
        description="Test security group for UDP exposure",
        vpc_id="vpc-test-001",
        criticality="medium",
        ingress_rules=(rule,),
    )


def test_detects_public_dns_udp():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=53,
        to_port=53,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "DNS" in findings[0].title


def test_detects_public_ntp_udp():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=123,
        to_port=123,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "NTP" in findings[0].title


def test_detects_public_snmp_udp():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=161,
        to_port=161,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "SNMP" in findings[0].title


def test_detects_public_ssdp_udp():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=1900,
        to_port=1900,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "SSDP" in findings[0].title


def test_does_not_flag_private_dns_udp():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=53,
        to_port=53,
        cidr="10.0.1.0/24",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_does_not_flag_dns_over_tcp():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=53,
        to_port=53,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []
