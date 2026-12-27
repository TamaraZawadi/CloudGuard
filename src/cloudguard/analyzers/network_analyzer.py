
from dataclasses import replace

from cloudguard.models.finding import Finding, Severity
from cloudguard.models.security_group import SecurityGroup
from cloudguard.models.security_rule import SecurityRule
from cloudguard.rules.network_rules import (
    is_public_cidr,
    SENSITIVE_PORTS,
    PUBLIC_WEB_PORTS,
    NON_PORT_PROTOCOLS,
    CWE_REFERENCES,
)
from cloudguard.rules.risk_scoring import RiskScorer


class NetworkAnalyzer:
    """Analyze security groups for potentially exposed network services."""

    def __init__(self, risk_scorer: RiskScorer | None = None):
        """Initialize the analyzer with an optional risk scorer."""

        self.risk_scorer = risk_scorer or RiskScorer()

    def analyze(self, groups: list[SecurityGroup]) -> list[Finding]:
        """Analyze security groups and return identified findings."""

        findings = []

        for group in groups:
            # Analyze publicly accessible inbound rules.
            for rule in group.ingress_rules:
                if is_public_cidr(rule.cidr):
                    rule_findings = self._analyze_public_rule(group, rule)

                    for finding in rule_findings:
                        scored_finding = replace(
                            finding,
                            risk_score=self.risk_scorer.calculate_score(
                                finding,
                                group.criticality,
                            ),
                        )
                        findings.append(scored_finding)

            # Analyze unrestricted outbound rules.
            for rule in group.egress_rules:
                if is_public_cidr(rule.cidr):
                    if self._exposes_all_ports(rule):
                        finding = self._analyze_unrestricted_egress(
                            group,
                            rule,
                        )

                        scored_finding = replace(
                            finding,
                            risk_score=self.risk_scorer.calculate_score(
                                finding,
                                group.criticality,
                            ),
                        )
                        findings.append(scored_finding)

        return self._deduplicate_findings(findings)

    @staticmethod
    def _deduplicate_findings(
        findings: list[Finding],
    ) -> list[Finding]:
        """Remove duplicate findings while preserving their order."""

        unique_findings = []
        seen = set()

        for finding in findings:
            key = (
                finding.group_id,
                finding.rule.direction,
                finding.rule.protocol,
                finding.rule.from_port,
                finding.rule.to_port,
                finding.rule.cidr,
                finding.title,
            )

            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)

        return unique_findings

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

        # Detect publicly exposed ICMP and ICMPv6 traffic.
        icmp_protocols = {
            "1": "ICMP",
            "58": "ICMPv6",
        }

        if protocol in icmp_protocols:
            service = icmp_protocols[protocol]

            findings.append(
                self._create_finding(
                    group,
                    rule,
                    severity="medium",
                    title=f"Public {service} traffic",
                    description=(
                        f"{service} traffic is allowed from any "
                        "internet address. Review whether this "
                        "exposure is necessary."
                    ),
                    remediation=(
                        f"Restrict {service} traffic to the "
                        "specific types and sources required."
                    ),
                    cwe_key="public_network_exposure",
                )
            )

            return findings

        # Detect publicly exposed GRE, ESP and AH protocols.
        if protocol in NON_PORT_PROTOCOLS:
            service = NON_PORT_PROTOCOLS[protocol]

            findings.append(
                self._create_finding(
                    group,
                    rule,
                    severity="medium",
                    title=f"Public {service} traffic",
                    description=(
                        f"{service} traffic is allowed from any "
                        "internet address. Review whether this "
                        "protocol exposure is necessary."
                    ),
                    remediation=(
                        f"Restrict {service} traffic to trusted "
                        "network peers and required communication paths."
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
        """Create a finding for unrestricted outbound traffic."""

        return self._create_finding(
            group,
            rule,
            severity="medium",
            title="Unrestricted outbound traffic",
            description=(
                "The security group allows outbound traffic to the "
                "entire internet without meaningful port or protocol "
                "restrictions."
            ),
            remediation=(
                "Restrict outbound traffic to the destinations, "
                "protocols and ports required by the application."
            ),
            cwe_key="public_network_exposure",
        )

    @staticmethod
    def _port_is_in_range(port: int, rule: SecurityRule) -> bool:
        """Check whether a port falls within a rule's port range."""

        if rule.from_port is None or rule.to_port is None:
            return False

        return rule.from_port <= port <= rule.to_port

    @staticmethod
    def _exposes_all_ports(rule: SecurityRule) -> bool:
        """Check whether a rule exposes all ports or all protocols."""

        if rule.protocol == "-1":
            return True

        return (
            rule.protocol.lower() in ("tcp", "udp")
            and rule.from_port == 0
            and rule.to_port == 65535
        )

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

        cwe_reference = CWE_REFERENCES.get(cwe_key) if cwe_key else None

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
