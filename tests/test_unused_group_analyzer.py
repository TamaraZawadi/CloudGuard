
from cloudguard.analyzers.unused_group_analyzer import (
    UnusedSecurityGroupAnalyzer,
)
from cloudguard.models.network_interface import NetworkInterface
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


def create_security_group(group_id, group_name):
    return SecurityGroup(
        group_id=group_id,
        group_name=group_name,
        description="Test security group",
        vpc_id="vpc-test",
    )


def test_detects_unused_security_group():
    groups = [
        create_security_group("sg-used", "used-group"),
        create_security_group("sg-unused", "unused-group"),
    ]

    interfaces = [
        NetworkInterface(
            interface_id="eni-123",
            security_group_ids=("sg-used",),
        )
    ]

    findings = UnusedSecurityGroupAnalyzer().analyze(
        groups,
        interfaces,
    )

    assert len(findings) == 1
    assert findings[0].group_id == "sg-unused"
    assert findings[0].title == "Unused security group"
    assert findings[0].severity == "low"
    assert findings[0].rule is None


def test_does_not_flag_attached_security_groups():
    groups = [
        create_security_group("sg-attached", "attached-group"),
    ]

    interfaces = [
        NetworkInterface(
            interface_id="eni-123",
            security_group_ids=("sg-attached",),
        )
    ]

    findings = UnusedSecurityGroupAnalyzer().analyze(
        groups,
        interfaces,
    )

    assert findings == []



def test_does_not_flag_referenced_security_groups():
    referenced_group = create_security_group(
        "sg-referenced",
        "referenced-group",
    )

    referencing_group = SecurityGroup(
        group_id="sg-reference",
        group_name="reference-group",
        description="References another security group",
        vpc_id="vpc-test",
        ingress_rules=(
            SecurityRule(
                direction="ingress",
                protocol="tcp",
                from_port=3306,
                to_port=3306,
                source_type="security_group",
                source_id="sg-referenced",
            ),
        ),
    )

    interfaces = [
        NetworkInterface(
            interface_id="eni-123",
            security_group_ids=("sg-reference",),
        )
    ]

    findings = UnusedSecurityGroupAnalyzer().analyze(
        [referenced_group, referencing_group],
        interfaces,
    )

    assert findings == []



def test_detects_all_groups_when_no_interfaces_or_references():
    groups = [
        create_security_group("sg-one", "group-one"),
        create_security_group("sg-two", "group-two"),
    ]

    findings = UnusedSecurityGroupAnalyzer().analyze(
        groups,
        [],
    )

    assert len(findings) == 2
    assert {finding.group_id for finding in findings} == {
        "sg-one",
        "sg-two",
    }


def test_handles_empty_security_group_inventory():
    findings = UnusedSecurityGroupAnalyzer().analyze(
        [],
        [],
    )

    assert findings == []