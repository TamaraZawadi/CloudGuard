
import boto3
from botocore.stub import Stubber

from cloudguard.cloud.aws_collector import AWSSecurityGroupCollector


def test_collect_converts_aws_security_groups():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    response = {
        "SecurityGroups": [
            {
                "GroupId": "sg-12345678",
                "GroupName": "web-server",
                "Description": "Test web server",
                "VpcId": "vpc-12345678",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [
                            {
                                "CidrIp": "0.0.0.0/0",
                                "Description": "Public SSH",
                            }
                        ],
                        "Ipv6Ranges": [
                            {
                                "CidrIpv6": "::/0",
                                "Description": "Public IPv6 SSH",
                            }
                        ],
                    }
                ],
                "IpPermissionsEgress": [
                    {
                        "IpProtocol": "-1",
                        "IpRanges": [
                            {"CidrIp": "0.0.0.0/0"}
                        ],
                    }
                ],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_security_groups",
            response,
            {},
        )

        collector = AWSSecurityGroupCollector(ec2)
        groups = collector.collect()

    assert len(groups) == 1

    group = groups[0]

    assert group.group_id == "sg-12345678"
    assert group.group_name == "web-server"
    assert group.vpc_id == "vpc-12345678"

    assert len(group.ingress_rules) == 2
    assert group.ingress_rules[0].cidr == "0.0.0.0/0"
    assert group.ingress_rules[1].cidr == "::/0"

    assert group.ingress_rules[0].direction == "ingress"
    assert group.ingress_rules[0].protocol == "tcp"
    assert group.ingress_rules[0].from_port == 22

    assert len(group.egress_rules) == 1
    assert group.egress_rules[0].direction == "egress"
    assert group.egress_rules[0].protocol == "-1"
    assert group.egress_rules[0].from_port is None


def test_collect_handles_empty_security_group_response():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_security_groups",
            {"SecurityGroups": []},
            {},
        )

        collector = AWSSecurityGroupCollector(ec2)
        groups = collector.collect()

    assert groups == []


def test_collect_converts_security_group_references():
    rules = AWSSecurityGroupCollector._convert_permissions(
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 3306,
                "ToPort": 3306,
                "UserIdGroupPairs": [
                    {
                        "GroupId": "sg-database-source",
                        "Description": "Application server access",
                    }
                ],
            }
        ],
        "ingress",
    )

    assert len(rules) == 1
    assert rules[0].source_type == "security_group"
    assert rules[0].source_id == "sg-database-source"
    assert rules[0].cidr is None
    assert rules[0].protocol == "tcp"
    assert rules[0].from_port == 3306
    assert rules[0].direction == "ingress"


def test_collect_converts_prefix_list_references():
    rules = AWSSecurityGroupCollector._convert_permissions(
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "PrefixListIds": [
                    {
                        "PrefixListId": "pl-12345678",
                        "Description": "Trusted AWS prefix list",
                    }
                ],
            }
        ],
        "egress",
    )

    assert len(rules) == 1
    assert rules[0].source_type == "prefix_list"
    assert rules[0].source_id == "pl-12345678"
    assert rules[0].cidr is None
    assert rules[0].protocol == "tcp"
    assert rules[0].from_port == 443
    assert rules[0].direction == "egress"

def test_collect_retrieves_security_groups_from_multiple_pages():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    first_page = {
        "SecurityGroups": [
            {
                "GroupId": "sg-page-one",
                "GroupName": "first-group",
                "Description": "First page group",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }
        ],
        "NextToken": "next-page-token",
    }

    second_page = {
        "SecurityGroups": [
            {
                "GroupId": "sg-page-two",
                "GroupName": "second-group",
                "Description": "Second page group",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_security_groups",
            first_page,
            {},
        )

        stubber.add_response(
            "describe_security_groups",
            second_page,
            {"NextToken": "next-page-token"},
        )

        collector = AWSSecurityGroupCollector(ec2)
        groups = collector.collect()

    assert len(groups) == 2

    assert groups[0].group_id == "sg-page-one"
    assert groups[1].group_id == "sg-page-two"


def test_collect_converts_aws_tags_into_dictionary():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    response = {
        "SecurityGroups": [
            {
                "GroupId": "sg-tagged",
                "GroupName": "production-database",
                "Description": "Production database",
                "VpcId": "vpc-12345678",
                "Tags": [
                    {"Key": "Environment", "Value": "Production"},
                    {"Key": "Criticality", "Value": "Critical"},
                    {"Key": "Application", "Value": "Payment-Service"},
                ],
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_security_groups",
            response,
            {},
        )

        collector = AWSSecurityGroupCollector(ec2)
        groups = collector.collect()

    assert len(groups) == 1

    assert groups[0].tags == {
        "Environment": "Production",
        "Criticality": "Critical",
        "Application": "Payment-Service",
    }


def test_collect_handles_security_groups_without_tags():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    response = {
        "SecurityGroups": [
            {
                "GroupId": "sg-untagged",
                "GroupName": "untagged-group",
                "Description": "Group without tags",
                "VpcId": "vpc-12345678",
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_security_groups",
            response,
            {},
        )

        collector = AWSSecurityGroupCollector(ec2)
        groups = collector.collect()

    assert len(groups) == 1
    assert groups[0].tags == {}


def test_collect_ignores_incomplete_aws_tags():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    response = {
        "SecurityGroups": [
            {
                "GroupId": "sg-incomplete-tags",
                "GroupName": "incomplete-tags-group",
                "Description": "Group with incomplete tags",
                "VpcId": "vpc-12345678",
                "Tags": [
                    {"Key": "Environment", "Value": "Production"},
                    {"Key": "Criticality"},
                    {"Value": "High"},
                ],
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_security_groups",
            response,
            {},
        )

        collector = AWSSecurityGroupCollector(ec2)
        groups = collector.collect()

    assert groups[0].tags == {
        "Environment": "Production",
    }
