
from pathlib import Path

from cloudguard.cli.arguments import parse_arguments
from cloudguard.collectors.simulated import SimulatedSecurityGroupCollector
from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.reporters.json_reporter import JSONReporter
from cloudguard.reporters.csv_reporter import CSVReporter


def run_scan(report_format: str = "both") -> None:
    """Execute the CloudGuard security assessment workflow."""

    project_root = Path(__file__).resolve().parents[2]
    reports_dir = project_root / "reports"

    # Step 1: Collect security groups.
    print("\n[1/4] Collecting security groups...")

    collector = SimulatedSecurityGroupCollector()
    security_groups = collector.collect()

    print(f"Collected {len(security_groups)} security groups.")

    # Step 2: Analyze network exposure.
    print("\n[2/4] Analyzing network exposure...")

    analyzer = NetworkAnalyzer()
    findings = analyzer.analyze(security_groups)

    print(f"Analysis complete. Found {len(findings)} findings.")

    # Step 3: Generate selected reports.
    if report_format in ("json", "both"):
        print("\nGenerating JSON report...")

        json_path = reports_dir / "security_report.json"
        JSONReporter().generate(findings, json_path)

        print(f"JSON report saved to: {json_path}")

    if report_format in ("csv", "both"):
        print("\nGenerating CSV report...")

        csv_path = reports_dir / "security_report.csv"
        CSVReporter().generate(findings, csv_path)

        print(f"CSV report saved to: {csv_path}")

    # Step 4: Display findings summary.
    print("\n========== CLOUDGUARD SCAN SUMMARY ==========")

    if findings:
        for finding in findings:
            print(
                f"[{finding.severity.upper()}] "
                f"{finding.title} | "
                f"Group: {finding.group_name}"
            )
    else:
        print("No security findings detected.")

    print("\nScan completed successfully.")


def main() -> None:
    """Application entry point."""

    args = parse_arguments()
    run_scan(report_format=args.format)


if __name__ == "__main__":
    main()
