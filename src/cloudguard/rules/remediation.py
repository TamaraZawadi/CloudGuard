
class RemediationAdvisor:
    """Provides actionable remediation recommendations for security findings."""

    RECOMMENDATIONS = {
        "all_ports_exposed": (
            "Remove unrestricted inbound access. Allow only the required "
            "protocols and ports from explicitly trusted source networks. "
            "Review the rules using the principle of least privilege."
        ),
        "sensitive_service_exposed": (
            "Remove public access to this service. Restrict access to "
            "trusted IP addresses, private subnets, or a secure VPN. "
            "Use secure administrative access mechanisms where possible."
        ),
        "broad_port_range": (
            "Replace the broad port range with specific application ports. "
            "Document the purpose of each permitted port and remove "
            "unnecessary access."
        ),
        "combined_admin_access": (
            "Remove public SSH and RDP access. Use AWS Systems Manager "
            "Session Manager, a VPN, or a controlled bastion host for "
            "administration. Restrict access to authorized administrators."
        ),
        "unrestricted_egress": (
            "Restrict outbound traffic to required destinations, protocols, "
            "and ports. Review application dependencies before removing "
            "existing outbound permissions."
        ),
        "public_web_service": (
            "Confirm that public web access is intentional. Use HTTPS for "
            "sensitive communication, configure appropriate application "
            "protections, and place public-facing services behind suitable "
            "network security controls."
        ),
        "public_non_port_protocol": (
            "Confirm that this protocol is required. Restrict access to "
            "trusted network peers and remove unnecessary protocol exposure."
        ),
    }

    def get_recommendation(self, category: str) -> str:
        """Return remediation guidance for a finding category."""

        return self.RECOMMENDATIONS.get(
            category,
            "Review this security group rule, confirm its business purpose, "
            "and restrict access to the minimum required."
        )
