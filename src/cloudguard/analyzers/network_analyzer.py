
from dataclasses import replace

from cloudguard.models.finding import Finding, Severity
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule
from cloudguard.rules.network_rules import (
    is_public_cidr,
    SENSITIVE_PORTS,
    PUBLIC_WEB_PORTS,
    CWE_REFERENCES,
)
from cloudguard.rules.risk_scoring import RiskScorer


class NetworkAnalyzer:
    """Analyzes security groups for inbound and outbound network exposure."""

    def __init__(self, risk_scorer: RiskScorer | None = None):
        """Initialize the analyzer with a risk scoring component."""

        self.risk_scorer = risk_scorer or RiskScorer()

    def analyze(self, groups: list[SecurityGroup]) -> list[Finding]:
        """Analyze inbound and outbound rules and return scored findings."""

        findings = []

        for group in groups:
            # Analyze inbound traffic.
            for rule in group.ingress_rules:
                if not is_public_cidr(rule.cidr):
                    continue

                group_findings = self._analyze_public_rule(group, rule)

                for finding in group_findings:
                    scored_finding = replace(
                        finding,
                        risk_score=self.risk_scorer.calculate_score(
                            finding,
                            group.criticality,
                        ),
                    )

                    findings.append(scored_finding)

            # Analyze outbound traffic.
            for rule in group.egress_rules:
                if not is_public_cidr(rule.cidr):
                    continue

                if not self._exposes_all_ports(rule):
                    continue

                finding = self._analyze_unrestricted_egress(group, rule)

                scored_finding = replace(
                    finding,
                    risk_score=self.risk_scorer.calculate_score(
                        finding,
                        group.criticality,
                    ),
                )

                findings.append(scored_finding)

        return findings

    def _analyze_public_rule(
        self,
        group: SecurityGroup,
        rule: SecurityRule,
    ) -> list[Finding]:
        """Analyze a single inbound rule that allows internet access."""

        findings = []
        protocol = rule.protocol.lower()

        # Detect rules that expose all ports or all protocols.
        if self._exposes_all_ports(rule):
            findings.append(
                self._create_finding(
                    group,
                    rule,
                    severity="critical",
                    title="All ports exposed to the internet",
                    description=(
                        "The security group allows unrestricted inbound "
                        "network access from the internet."
                    ),
                    remediation=(
                        "Restrict inbound access to only the required "
                        "protocols, ports and trusted source networks."
                    ),
                    cwe_key="public_network_exposure",
                )
            )
            return findings

                # Detect overly broad public port ranges.
        if (
            protocol in ("tcp", "udp")
            and rule.from_port is not None
            and rule.to_port is not None
            and rule.to_port - rule.from_port + 1 > 100
        ):
            findings.append(
                self._create_finding(
                    group,
                    rule,
                    severity="medium",
                    title="Overly permissive public port range",
                    description=(
                        "The security group exposes a broad range of "
                        "ports to the internet. This increases the "
                        "potential attack surface."
                    ),
                    remediation=(
                        "Reduce the exposed port range to only the "
                        "specific ports required by the application."
                    ),
                    cwe_key="public_network_exposure",
                )
            )
            return findings

        # Only TCP and UDP port-based rules are evaluated below.
        if protocol not in ("tcp", "udp"):
            return findings

        if rule.from_port is None or rule.to_port is None:
            return findings

        # Detect exposed sensitive services.
        for port, details in SENSITIVE_PORTS.items():
            service = details["service"]
            allowed_protocols = details["protocols"]

            if (
                protocol in allowed_protocols
                and self._port_is_in_range(port, rule)
            ):
                findings.append(
                    self._create_finding(
                        group,
                        rule,
                        severity="high",
                        title=f"{service} exposed to the internet",
                        description=(
                            f"The {service} service is accessible "
                            "from any internet address."
                        ),
                        remediation=(
                            f"Restrict {service} access to trusted "
                            "IP addresses or private networks."
                        ),
                        cwe_key="public_network_exposure",
                    )
                )

        # Public web services are recorded for review.
        if protocol == "tcp":
            for port, service in PUBLIC_WEB_PORTS.items():
                if self._port_is_in_range(port, rule):
                    findings.append(
                        self._create_finding(
                            group,
                            rule,
                            severity="informational",
                            title=f"Public {service} service",
                            description=(
                                f"{service} is publicly accessible. "
                                "This may be intentional for a web server."
                            ),
                            remediation=(
                                f"Confirm that public {service} access "
                                "is required and protected appropriately."
                            ),
                        )
                    )

        return findings

    def _analyze_unrestricted_egress(
        self,
        group: SecurityGroup,
        rule: SecurityRule,
    ) -> Finding:
        """Analyze an outbound rule allowing unrestricted internet access."""

        return self._create_finding(
            group,
            rule,
            severity="medium",
            title="Unrestricted outbound traffic",
            description=(
                "The security group allows outbound traffic to any "
                "internet address across all ports and protocols. "
                "This may increase the risk of unauthorized communication "
                "or data exfiltration if the affected resource is compromised."
            ),
            remediation=(
                "Review outbound connectivity requirements and restrict "
                "egress to only the destinations, protocols and ports "
                "required by the workload."
            ),
            cwe_key="public_network_exposure",
        )

    @staticmethod
    def _port_is_in_range(port: int, rule: SecurityRule) -> bool:
        """Check whether a port falls within a rule's port range."""

        return rule.from_port <= port <= rule.to_port

    @staticmethod
    def _exposes_all_ports(rule: SecurityRule) -> bool:
        """Check whether a rule allows all ports or protocols."""

        if rule.protocol == "-1":
            return True

        if (
            rule.protocol.lower() in ("tcp", "udp")
            and rule.from_port is not None
            and rule.to_port is not None
        ):
            return rule.from_port <= 0 and rule.to_port >= 65535

        return False

    @staticmethod
    def _create_finding(
        group: SecurityGroup,
        rule: SecurityRule,
        severity: Severity,
        title: str,
        description: str,
        remediation: str,
        cwe_key: str | None = None,
    ) -> Finding:
        """Create a standardized security finding."""

        cwe_reference = (
            CWE_REFERENCES.get(cwe_key)
            if cwe_key is not None
            else None
        )

        return Finding(
            group_id=group.group_id,
            group_name=group.group_name,
            rule=rule,
            severity=severity,
            title=title,
            description=description,
            evidence=(
                f"Protocol: {rule.protocol}, "
                f"ports: {rule.from_port}-{rule.to_port}, "
                f"source: {rule.cidr}"
            ),
            remediation=remediation,
            cwe_id=cwe_reference["id"] if cwe_reference else None,
            cwe_name=cwe_reference["name"] if cwe_reference else None,
        )
