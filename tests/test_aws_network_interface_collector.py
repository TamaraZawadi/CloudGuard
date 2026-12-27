
import boto3
from botocore.stub import Stubber

from cloudguard.cloud.aws_network_interface_collector import (
    AWSNetworkInterfaceCollector,
)


def test_collect_converts_network_interfaces():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    response = {
        "NetworkInterfaces": [
            {
                "NetworkInterfaceId": "eni-12345678",
                "Groups": [
                    {"GroupId": "sg-12345678"},
                    {"GroupId": "sg-87654321"},
                ],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_network_interfaces",
            response,
            {},
        )

        collector = AWSNetworkInterfaceCollector(ec2)
        interfaces = collector.collect()

    assert len(interfaces) == 1
    assert interfaces[0].interface_id == "eni-12345678"
    assert interfaces[0].security_group_ids == (
        "sg-12345678",
        "sg-87654321",
    )


def test_collect_handles_empty_response():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_network_interfaces",
            {"NetworkInterfaces": []},
            {},
        )

        collector = AWSNetworkInterfaceCollector(ec2)
        interfaces = collector.collect()

    assert interfaces == []


def test_collect_handles_interfaces_without_security_groups():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    response = {
        "NetworkInterfaces": [
            {
                "NetworkInterfaceId": "eni-empty",
                "Groups": [],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_network_interfaces",
            response,
            {},
        )

        collector = AWSNetworkInterfaceCollector(ec2)
        interfaces = collector.collect()

    assert len(interfaces) == 1
    assert interfaces[0].security_group_ids == ()


def test_collect_retrieves_interfaces_from_multiple_pages():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    ec2 = session.client("ec2")

    first_page = {
        "NetworkInterfaces": [
            {
                "NetworkInterfaceId": "eni-page-one",
                "Groups": [{"GroupId": "sg-one"}],
            }
        ],
        "NextToken": "next-page-token",
    }

    second_page = {
        "NetworkInterfaces": [
            {
                "NetworkInterfaceId": "eni-page-two",
                "Groups": [{"GroupId": "sg-two"}],
            }
        ]
    }

    with Stubber(ec2) as stubber:
        stubber.add_response(
            "describe_network_interfaces",
            first_page,
            {},
        )

        stubber.add_response(
            "describe_network_interfaces",
            second_page,
            {"NextToken": "next-page-token"},
        )

        collector = AWSNetworkInterfaceCollector(ec2)
        interfaces = collector.collect()

    assert len(interfaces) == 2
    assert interfaces[0].interface_id == "eni-page-one"
    assert interfaces[1].interface_id == "eni-page-two"
