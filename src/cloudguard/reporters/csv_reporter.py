
import csv
from pathlib import Path

from cloudguard.models.finding import Finding


class CSVReporter:
    """Exports security findings into a CSV report."""

    def generate(
        self,
        findings: list[Finding],
        output_path: str | Path,
    ) -> None:
        """Generate and save a CSV report."""

        fieldnames = [
            "group_id",
            "group_name",
            "resource_type",
            "severity",
            "risk_score",
            "title",
            "description",
            "evidence",
            "remediation",
            "cwe_id",
            "cwe_name",
            "direction",
            "protocol",
            "from_port",
            "to_port",
            "cidr",
        ]

        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        with output_file.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as file:
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()

            for finding in findings:
                rule = finding.rule

                writer.writerow({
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
                    "direction": rule.direction if rule else None,
                    "protocol": rule.protocol if rule else None,
                    "from_port": rule.from_port if rule else None,
                    "to_port": rule.to_port if rule else None,
                    "cidr": rule.cidr if rule else None,
                })
