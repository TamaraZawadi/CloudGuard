
from cloudguard.models.network_interface import NetworkInterface


class AWSNetworkInterfaceCollector:
    """Collect AWS network interfaces and their security group associations."""

    def __init__(self, ec2_client):
        """Initialize the collector with an EC2 client."""

        self.ec2_client = ec2_client

    def collect(self) -> list[NetworkInterface]:
        """Retrieve network interfaces using AWS pagination."""

        paginator = self.ec2_client.get_paginator(
            "describe_network_interfaces"
        )

        interfaces = []

        for page in paginator.paginate():
            for aws_interface in page.get("NetworkInterfaces", []):
                security_group_ids = tuple(
                    group["GroupId"]
                    for group in aws_interface.get("Groups", [])
                )

                interface = NetworkInterface(
                    interface_id=aws_interface["NetworkInterfaceId"],
                    security_group_ids=security_group_ids,
                )

                interfaces.append(interface)

        return interfaces
