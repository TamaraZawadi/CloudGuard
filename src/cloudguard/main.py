
from pathlib import Path

from cloudguard.cli.arguments import parse_arguments
from cloudguard.config.settings import load_settings
from cloudguard.collectors.simulated import SimulatedSecurityGroupCollector
from cloudguard.cloud.aws_session import (
    create_aws_session,
    verify_aws_identity,
)
from cloudguard.cloud.aws_collector import AWSSecurityGroupCollector
from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.reporters.json_reporter import JSONReporter
from cloudguard.reporters.csv_reporter import CSVReporter


def create_collector(settings):
    """Create the appropriate security group collector."""

    if settings.mode == "simulation":
        print("Running in simulation mode.")
        return SimulatedSecurityGroupCollector()

    if settings.mode == "aws":
        print("Running in AWS mode.")

        session = create_aws_session(settings)

        print("Verifying AWS identity...")
        identity = verify_aws_identity(session)

        print(f"Connected AWS account: {identity['account']}")
        print(f"AWS identity ARN: {identity['arn']}")

        ec2_client = session.client("ec2")

        return AWSSecurityGroupCollector(ec2_client)

    raise ValueError(f"Unsupported CloudGuard mode: {settings.mode}")


def run_scan(report_format: str = "both") -> None:
    """Execute the CloudGuard security assessment workflow."""

    project_root = Path(__file__).resolve().parents[2]
    reports_dir = project_root / "reports"

    settings = load_settings()

    # Step 1: Collect security groups.
    print("\n[1/4] Collecting security groups...")

    collector = create_collector(settings)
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
