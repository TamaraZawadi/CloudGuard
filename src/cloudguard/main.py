
import logging
from pathlib import Path

import sys
from botocore.exceptions import BotoCoreError, ClientError

from cloudguard.cli.arguments import parse_arguments
from cloudguard.config.settings import load_settings
from cloudguard.config.logging_config import configure_logging

from cloudguard.collectors.simulated import SimulatedSecurityGroupCollector
from cloudguard.collectors.simulated_network_interface import (
    SimulatedNetworkInterfaceCollector,
)

from cloudguard.cloud.aws_session import (
    create_aws_session,
    verify_aws_identity,
)
from cloudguard.cloud.aws_collector import AWSSecurityGroupCollector
from cloudguard.cloud.aws_network_interface_collector import (
    AWSNetworkInterfaceCollector,
)

from cloudguard.analyzers.network_analyzer import NetworkAnalyzer
from cloudguard.analyzers.unused_group_analyzer import (
    UnusedSecurityGroupAnalyzer,
)
from cloudguard.analyzers.posture_analyzer import SecurityPostureAnalyzer

from cloudguard.reporters.json_reporter import JSONReporter
from cloudguard.reporters.csv_reporter import CSVReporter


logger = logging.getLogger(__name__)


def create_collectors(settings):
    """Create the appropriate collectors for the selected mode."""

    if settings.mode == "simulation":
        logger.info("Running in simulation mode.")

        return (
            SimulatedSecurityGroupCollector(),
            SimulatedNetworkInterfaceCollector(),
        )

    if settings.mode == "aws":
        logger.info("Running in AWS mode.")

        session = create_aws_session(settings)

        logger.info("Verifying AWS identity...")
        identity = verify_aws_identity(session)

        logger.info(
            "Connected AWS account: %s",
            identity["account"],
        )
        logger.info(
            "AWS identity ARN: %s",
            identity["arn"],
        )

        ec2_client = session.client("ec2")

        return (
            AWSSecurityGroupCollector(ec2_client),
            AWSNetworkInterfaceCollector(ec2_client),
        )

    raise ValueError(f"Unsupported CloudGuard mode: {settings.mode}")


def create_collector(settings):
    """Create and return only the security group collector."""

    group_collector, _ = create_collectors(settings)

    return group_collector


def run_scan(report_format: str = "both") -> None:
    """Execute the CloudGuard security assessment workflow."""

    project_root = Path(__file__).resolve().parents[2]
    reports_dir = project_root / "reports"

    settings = load_settings()

    # Step 1: Collect security groups and network interfaces.
    logger.info(
        "[1/4] Collecting security groups and network interfaces..."
    )

    group_collector, interface_collector = create_collectors(settings)

    security_groups = group_collector.collect()
    network_interfaces = interface_collector.collect()

    logger.info(
        "Collected %s security groups.",
        len(security_groups),
    )
    logger.info(
        "Collected %s network interfaces.",
        len(network_interfaces),
    )

    # Step 2: Analyze network exposure and unused security groups.
    logger.info("[2/4] Analyzing network security...")

    network_findings = NetworkAnalyzer().analyze(security_groups)

    unused_group_findings = UnusedSecurityGroupAnalyzer().analyze(
        security_groups,
        network_interfaces,
    )

    findings = network_findings + unused_group_findings

    # Generate overall security posture assessment.
    posture = SecurityPostureAnalyzer().analyze(
        findings,
        total_resources=len(security_groups),
    )

    logger.info(
        "Analysis complete. Found %s findings.",
        len(findings),
    )

    # Step 3: Generate selected reports.
    if report_format in ("json", "both"):
        logger.info("Generating JSON report...")

        json_path = reports_dir / "security_report.json"
        JSONReporter().generate(findings, json_path)

        logger.info("JSON report saved to: %s", json_path)

    if report_format in ("csv", "both"):
        logger.info("Generating CSV report...")

        csv_path = reports_dir / "security_report.csv"
        CSVReporter().generate(findings, csv_path)

        logger.info("CSV report saved to: %s", csv_path)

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

    # Display overall security posture.
    print("\n========== SECURITY POSTURE SUMMARY ==========")

    print(f"Security groups assessed: {posture.total_resources}")
    print(f"Total findings: {posture.total_findings}")

    print("\nFindings by severity:")
    print(f"Critical: {posture.critical_findings}")
    print(f"High: {posture.high_findings}")
    print(f"Medium: {posture.medium_findings}")
    print(f"Low: {posture.low_findings}")
    print(f"Informational: {posture.informational_findings}")

    print(f"\nAverage risk score: {posture.average_risk_score}/10")
    print(f"Overall security posture: {posture.posture_status}")

    print("\nScan completed successfully.")


def main() -> None:
    """Application entry point."""

    args = parse_arguments()
    configure_logging(args.log_level)

    try:
        run_scan(report_format=args.format)

    except (RuntimeError, ValueError, BotoCoreError, ClientError, OSError) as error:
        logger.error("CloudGuard scan failed: %s", error)
        sys.exit(1)
        
if __name__ == "__main__":
    main()

