
import argparse


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments supplied by the user."""

    parser = argparse.ArgumentParser(
        prog="CloudGuard",
        description=(
            "Automated AWS Network Exposure Detection "
            "and Security Assessment Tool."
        ),
    )

    parser.add_argument(
        "--format",
        choices=["json", "csv", "both"],
        default="both",
        help="Report format to generate (default: both).",
    )

    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        type=str.upper,
        help="Logging verbosity (default: INFO).",
    )

    return parser.parse_args()
