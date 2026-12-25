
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
                writer.writerow({
                    "group_id": finding.group_id,
                    "group_name": finding.group_name,
                    "severity": finding.severity,
                    "risk_score": finding.risk_score,
                    "title": finding.title,
                    "description": finding.description,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                    "cwe_id": finding.cwe_id,
                    "cwe_name": finding.cwe_name,
                    "direction": finding.rule.direction,
                    "protocol": finding.rule.protocol,
                    "from_port": finding.rule.from_port,
                    "to_port": finding.rule.to_port,
                    "cidr": finding.rule.cidr,
                })
