
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule


class SimulatedSecurityGroupCollector:
    """Provides sample AWS security groups for local testing."""

    def collect(self) -> list[SecurityGroup]:
        """Return simulated security groups."""

        web_server = SecurityGroup(
            group_id="sg-00000000000000001",
            group_name="web-server-sg",
            description="Security group for a public web server",
            vpc_id="vpc-00000001",
            criticality="high",
            ingress_rules=(
                SecurityRule(
                    direction="ingress",
                    protocol="tcp",
                    from_port=22,
                    to_port=22,
                    cidr="0.0.0.0/0",
                    description="SSH access",
                ),
                SecurityRule(
                    direction="ingress",
                    protocol="tcp",
                    from_port=443,
                    to_port=443,
                    cidr="0.0.0.0/0",
                    description="HTTPS access",
                ),
                SecurityRule(
                    direction="ingress",
                    protocol="tcp",
                    from_port=8000,
                    to_port=8100,
                    cidr="0.0.0.0/0",
                    description="Simulated broad public TCP port range",
                ),
            ),
        )

        database = SecurityGroup(
            group_id="sg-00000000000000002",
            group_name="database-sg",
            description="Security group for a private database",
            vpc_id="vpc-00000001",
            criticality="critical",
            ingress_rules=(
                SecurityRule(
                    direction="ingress",
                    protocol="tcp",
                    from_port=3306,
                    to_port=3306,
                    cidr="10.0.1.0/24",
                    description="MySQL access from private network",
                ),
            ),
        )

        admin = SecurityGroup(
            group_id="sg-00000000000000003",
            group_name="admin-sg",
            description="Security group for administrative access",
            vpc_id="vpc-00000001",
            criticality="medium",
            ingress_rules=(
                SecurityRule(
                    direction="ingress",
                    protocol="tcp",
                    from_port=22,
                    to_port=22,
                    cidr="203.0.113.10/32",
                    description="SSH access from trusted IP",
                ),
            ),
            egress_rules=(
                SecurityRule(
                    direction="egress",
                    protocol="-1",
                    from_port=None,
                    to_port=None,
                    cidr="0.0.0.0/0",
                    description="Allow all outbound traffic",
                ),
            ),
        )

        udp_services = SecurityGroup(
        group_id="sg-00000000000000004",
        group_name="udp-services-sg",
        description="Security group for simulated UDP services",
        vpc_id="vpc-00000001",
        criticality="high",
        ingress_rules=(
            SecurityRule(
                direction="ingress",
                protocol="udp",
                from_port=161,
                to_port=161,
                cidr="0.0.0.0/0",
                description="Public SNMP access",
            ),
        ),
    )

        return [web_server, database, admin, udp_services]