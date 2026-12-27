
from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.collectors.simulated import SimulatedSecurityGroupCollector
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


def test_public_ssh_finding_has_cwe_reference():
    findings = NetworkAnalyzer().analyze(
        SimulatedSecurityGroupCollector().collect()
    )

    ssh_finding = next(
        finding for finding in findings
        if finding.title == "SSH exposed to the internet"
    )

    assert ssh_finding.cwe_id == "CWE-668"
    assert ssh_finding.cwe_name == (
        "Exposure of Resource to Wrong Sphere"
    )


def test_public_database_finding_has_cwe_reference():
    group = SecurityGroup(
        group_id="sg-database",
        group_name="database-sg",
        description="Database server",
        vpc_id="vpc-123",
        ingress_rules=(
            SecurityRule(
                direction="ingress",
                protocol="tcp",
                from_port=3306,
                to_port=3306,
                cidr="0.0.0.0/0",
            ),
        ),
    )

    findings = NetworkAnalyzer().analyze([group])

    assert findings[0].cwe_id == "CWE-668"


def test_public_https_finding_has_no_cwe_reference():
    findings = NetworkAnalyzer().analyze(
        SimulatedSecurityGroupCollector().collect()
    )

    https_finding = next(
        finding for finding in findings
        if finding.title == "Public HTTPS service"
    )

    assert https_finding.cwe_id is None
    assert https_finding.cwe_name is None


def test_all_ports_exposure_has_cwe_reference():
    group = SecurityGroup(
        group_id="sg-open",
        group_name="open-sg",
        description="Unrestricted access",
        vpc_id="vpc-123",
        ingress_rules=(
            SecurityRule(
                direction="ingress",
                protocol="-1",
                from_port=None,
                to_port=None,
                cidr="0.0.0.0/0",
            ),
        ),
    )

    findings = NetworkAnalyzer().analyze([group])

    assert findings[0].cwe_id == "CWE-668"


def test_public_ssh_finding_has_risk_score():
    groups = SimulatedSecurityGroupCollector().collect()

    findings = NetworkAnalyzer().analyze(groups)

    ssh_finding = next(
        finding
        for finding in findings
        if finding.title == "SSH exposed to the internet"
    )

    assert ssh_finding.risk_score == 9.0


def test_all_ports_exposure_has_critical_risk_score():
    groups = [
        SecurityGroup(
            group_id="sg-test-001",
            group_name="test-group",
            description="Test security group",
            vpc_id="vpc-test-001",
            ingress_rules=(
                SecurityRule(
                    direction="ingress",
                    protocol="-1",
                    from_port=None,
                    to_port=None,
                    cidr="0.0.0.0/0",
                ),
            ),
        )
    ]

    findings = NetworkAnalyzer().analyze(groups)

    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert findings[0].risk_score == 10.0


def test_public_https_finding_has_informational_risk_score():
    groups = SimulatedSecurityGroupCollector().collect()

    findings = NetworkAnalyzer().analyze(groups)

    https_finding = next(
        finding
        for finding in findings
        if finding.title == "Public HTTPS service"
    )

    assert https_finding.risk_score == 2.0

def test_detects_public_ipv6_rdp():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=3389,
        to_port=3389,
        cidr="::/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "RDP" in findings[0].title


def test_restricted_ipv6_ssh_produces_no_findings():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="2001:db8:1234::/48",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []

def test_detects_public_icmp():
    rule = SecurityRule(
        direction="ingress",
        protocol="1",
        from_port=8,
        to_port=0,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "ICMP" in findings[0].title


def test_detects_public_icmpv6():
    rule = SecurityRule(
        direction="ingress",
        protocol="58",
        from_port=128,
        to_port=0,
        cidr="::/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "ICMPv6" in findings[0].title

def test_public_gre_is_not_misclassified_as_icmp():
    rule = SecurityRule(
        direction="ingress",
        protocol="47",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert "GRE" in findings[0].title
    assert "ICMP" not in findings[0].title

def test_detects_public_gre():
    rule = SecurityRule(
        direction="ingress",
        protocol="47",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "GRE" in findings[0].title


def test_detects_public_esp():
    rule = SecurityRule(
        direction="ingress",
        protocol="50",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "ESP" in findings[0].title


def test_detects_public_ah():
    rule = SecurityRule(
        direction="ingress",
        protocol="51",
        from_port=None,
        to_port=None,
        cidr="0.0.0.0/0",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "AH" in findings[0].title

def test_duplicate_security_rules_produce_one_finding():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="0.0.0.0/0",
    )

    group = create_group(rule)

    duplicate_group = SecurityGroup(
        group_id=group.group_id,
        group_name=group.group_name,
        description=group.description,
        vpc_id=group.vpc_id,
        ingress_rules=(rule, rule),
    )

    findings = NetworkAnalyzer().analyze([duplicate_group])

    assert len(findings) == 1
    assert "SSH" in findings[0].title

def test_security_group_reference_is_not_detected_as_public():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr=None,
        source_type="security_group",
        source_id="sg-12345678",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []


def test_prefix_list_reference_is_not_detected_as_public():
    rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=443,
        to_port=443,
        cidr=None,
        source_type="prefix_list",
        source_id="pl-12345678",
    )

    findings = NetworkAnalyzer().analyze([create_group(rule)])

    assert findings == []

def test_detects_combined_public_administrative_access():
    ssh_rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=22,
        to_port=22,
        cidr="0.0.0.0/0",
    )

    rdp_rule = SecurityRule(
        direction="ingress",
        protocol="tcp",
        from_port=3389,
        to_port=3389,
        cidr="0.0.0.0/0",
    )

    group = SecurityGroup(
        group_id="sg-admin-test",
        group_name="admin-access-group",
        description="Administrative access",
        vpc_id="vpc-test-001",
        ingress_rules=(ssh_rule, rdp_rule),
    )

    findings = NetworkAnalyzer().analyze([group])

    combined_finding = next(
        (
            finding for finding in findings
            if finding.title
            == "Multiple administrative services exposed to the internet"
        ),
        None,
    )

    assert combined_finding is not None
    assert combined_finding.severity == "high"
    assert "SSH" in combined_finding.description
    assert "RDP" in combined_finding.description

def test_does_not_combine_admin_services_from_different_groups():
    ssh_group = create_group(
        SecurityRule(
            direction="ingress",
            protocol="tcp",
            from_port=22,
            to_port=22,
            cidr="0.0.0.0/0",
        )
    )

    rdp_group = SecurityGroup(
        group_id="sg-test-002",
        group_name="rdp-group",
        description="RDP access",
        vpc_id="vpc-test-001",
        ingress_rules=(
            SecurityRule(
                direction="ingress",
                protocol="tcp",
                from_port=3389,
                to_port=3389,
                cidr="0.0.0.0/0",
            ),
        ),
    )

    findings = NetworkAnalyzer().analyze([ssh_group, rdp_group])

    combined_findings = [
        finding for finding in findings
        if finding.title
        == "Multiple administrative services exposed to the internet"
    ]

    assert combined_findings == []