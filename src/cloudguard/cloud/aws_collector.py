
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


class AWSSecurityGroupCollector:
    """Collect AWS security groups and convert them into CloudGuard models."""

    def __init__(self, ec2_client):
        """Initialize the collector with an EC2 client."""

        self.ec2_client = ec2_client

    def collect(self) -> list[SecurityGroup]:
        """Retrieve all AWS security groups using pagination."""

        paginator = self.ec2_client.get_paginator(
            "describe_security_groups"
        )

        groups = []

        for page in paginator.paginate():
            for aws_group in page.get("SecurityGroups", []):
                ingress_rules = self._convert_permissions(
                    aws_group.get("IpPermissions", []),
                    "ingress",
                )

                egress_rules = self._convert_permissions(
                    aws_group.get("IpPermissionsEgress", []),
                    "egress",
                )

                # Convert AWS tags into a dictionary.
                tags = {
                    tag["Key"]: tag["Value"]
                    for tag in aws_group.get("Tags", [])
                    if "Key" in tag and "Value" in tag
                }

                group = SecurityGroup(
                    group_id=aws_group["GroupId"],
                    group_name=aws_group["GroupName"],
                    description=aws_group.get("Description", ""),
                    vpc_id=aws_group.get("VpcId"),
                    ingress_rules=tuple(ingress_rules),
                    egress_rules=tuple(egress_rules),
                    tags=tags,
                )

                groups.append(group)

        return groups

    @staticmethod
    def _convert_permissions(
        permissions: list[dict],
        direction: str,
    ) -> list[SecurityRule]:
        """Convert AWS IP permissions into CloudGuard security rules."""

        rules = []

        for permission in permissions:
            protocol = permission.get("IpProtocol", "-1")
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")

            # Convert IPv4 ranges.
            for ipv4_range in permission.get("IpRanges", []):
                rules.append(
                    SecurityRule(
                        direction=direction,
                        protocol=protocol,
                        from_port=from_port,
                        to_port=to_port,
                        cidr=ipv4_range["CidrIp"],
                        description=ipv4_range.get("Description"),
                        source_type="cidr",
                    )
                )

            # Convert IPv6 ranges.
            for ipv6_range in permission.get("Ipv6Ranges", []):
                rules.append(
                    SecurityRule(
                        direction=direction,
                        protocol=protocol,
                        from_port=from_port,
                        to_port=to_port,
                        cidr=ipv6_range["CidrIpv6"],
                        description=ipv6_range.get("Description"),
                        source_type="cidr",
                    )
                )

            # Convert security group references.
            for group_pair in permission.get("UserIdGroupPairs", []):
                rules.append(
                    SecurityRule(
                        direction=direction,
                        protocol=protocol,
                        from_port=from_port,
                        to_port=to_port,
                        cidr=None,
                        description=group_pair.get("Description"),
                        source_type="security_group",
                        source_id=group_pair["GroupId"],
                    )
                )

            # Convert managed prefix list references.
            for prefix_list in permission.get("PrefixListIds", []):
                rules.append(
                    SecurityRule(
                        direction=direction,
                        protocol=protocol,
                        from_port=from_port,
                        to_port=to_port,
                        cidr=None,
                        description=prefix_list.get("Description"),
                        source_type="prefix_list",
                        source_id=prefix_list["PrefixListId"],
                    )
                )

        return rules
