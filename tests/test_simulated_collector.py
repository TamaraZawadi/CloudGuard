
from cloudguard.collectors.simulated import SimulatedSecurityGroupCollector


def test_collector_returns_four_security_groups():
    collector = SimulatedSecurityGroupCollector()

    groups = collector.collect()

    assert len(groups) == 4


def test_collector_returns_expected_security_group_names():
    collector = SimulatedSecurityGroupCollector()

    groups = collector.collect()

    group_names = [group.group_name for group in groups]

    assert "web-server-sg" in group_names
    assert "database-sg" in group_names
    assert "admin-sg" in group_names
    assert "udp-services-sg" in group_names


def test_web_server_has_public_ssh_rule():
    collector = SimulatedSecurityGroupCollector()

    groups = collector.collect()

    web_server = next(
        group for group in groups
        if group.group_name == "web-server-sg"
    )

    ssh_rule = next(
        rule for rule in web_server.ingress_rules
        if rule.from_port == 22
    )

    assert ssh_rule.protocol == "tcp"
    assert ssh_rule.cidr == "0.0.0.0/0"


def test_database_access_is_restricted():
    collector = SimulatedSecurityGroupCollector()

    groups = collector.collect()

    database = next(
        group for group in groups
        if group.group_name == "database-sg"
    )

    mysql_rule = database.ingress_rules[0]

    assert mysql_rule.from_port == 3306
    assert mysql_rule.cidr == "10.0.1.0/24"


def test_udp_services_group_has_public_snmp_rule():
    collector = SimulatedSecurityGroupCollector()

    groups = collector.collect()

    udp_group = next(
        group for group in groups
        if group.group_name == "udp-services-sg"
    )

    snmp_rule = next(
        rule for rule in udp_group.ingress_rules
        if rule.from_port == 161
    )

    assert snmp_rule.protocol == "udp"
    assert snmp_rule.to_port == 161
    assert snmp_rule.cidr == "0.0.0.0/0"
