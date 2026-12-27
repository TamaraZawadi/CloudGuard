from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


def create_group(rule):
    return SecurityGroup(
        group_id="sg-port-range-test",
        group_name="port-range-test-group",
        description="Test security group for broad port ranges",
        vpc_id="vpc-test-001",
        criticality="medium",
        ingress_rules=(rule,),
    )


def test_detects_broad_public_port_range():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=8000,
        to_port=8100,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "port range" in findings[0].title.lower()


def test_does_not_flag_small_public_port_range():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=8000,
        to_port=8010,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_does_not_flag_private_broad_port_range():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=8000,
        to_port=8100,
        cidr="10.0.1.0/24",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_does_not_duplicate_all_ports_finding():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=0,
        to_port=65535,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].title == "All ports exposed to the internet"


def test_detects_broad_public_udp_port_range():
    rule = SecurityRule(
        direction="ingress",
        protocol="udp",
        from_port=8000,
        to_port=8100,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "port range" in findings[0].title.lower()


def test_does_not_flag_exactly_100_ports():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=8000,
        to_port=8099,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []
