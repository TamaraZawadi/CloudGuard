
from cloudguard.models.finding import Finding
from cloudguard.models.network_interface import NetworkInterface
from cloudguard.models.security_group import SecurityGroup


class UnusedSecurityGroupAnalyzer:
    """Identifies security groups with no active associations."""

    def analyze(
        self,
        security_groups: list[SecurityGroup],
        network_interfaces: list[NetworkInterface],
    ) -> list[Finding]:
        """Find security groups that are neither attached nor referenced."""

        attached_group_ids = {
            group_id
            for interface in network_interfaces
            for group_id in interface.security_group_ids
        }

        referenced_group_ids = {
            rule.source_id
            for group in security_groups
            for rule in (*group.ingress_rules, *group.egress_rules)
            if rule.source_type == "security_group"
            and rule.source_id is not None
        }

        findings = []

        for group in security_groups:
            if (
                group.group_id not in attached_group_ids
                and group.group_id not in referenced_group_ids
            ):
                findings.append(
                    Finding(
                        group_id=group.group_id,
                        group_name=group.group_name,
                        rule=None,
                        severity="low",
                        title="Unused security group",
                        description=(
                            f"Security group '{group.group_name}' is not "
                            "attached to any collected network interface "
                            "and is not referenced by another collected "
                            "security group's rules."
                        ),
                        evidence=(
                            f"Security group ID: {group.group_id}. "
                            "No network interface attachment or security "
                            "group reference was found."
                        ),
                        remediation=(
                            "Verify that the security group is no longer "
                            "required, check for dependencies, and delete "
                            "it if it is safe to do so."
                        ),
                        resource_type="security_group",
                    )
                )

        return findings
