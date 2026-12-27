
import json
from pathlib import Path

from cloudguard.models.finding import Finding


class JSONReporter:
    """Exports security findings into a JSON report."""

    def generate(
        self,
        findings: list[Finding],
        output_path: str | Path,
    ) -> None:
        """Generate and save a JSON report."""

        report_data = []

        for finding in findings:
            rule_data = None

            if finding.rule is not None:
                rule_data = {
                    "direction": finding.rule.direction,
                    "protocol": finding.rule.protocol,
                    "from_port": finding.rule.from_port,
                    "to_port": finding.rule.to_port,
                    "cidr": finding.rule.cidr,
                }

            report_data.append({
                "group_id": finding.group_id,
                "group_name": finding.group_name,
                "resource_type": finding.resource_type,
                "severity": finding.severity,
                "risk_score": finding.risk_score,
                "title": finding.title,
                "description": finding.description,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "cwe_id": finding.cwe_id,
                "cwe_name": finding.cwe_name,
                "rule": rule_data,
            })

        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with output_file.open("w", encoding="utf-8") as file:
            json.dump(report_data, file, indent=4)
