from unittest.mock import patch

from cloudguard.cli.arguments import parse_arguments


def test_default_report_format():
    with patch("sys.argv", ["cloudguard"]):
        args = parse_arguments()

    assert args.format == "both"


def test_json_report_format():
    with patch("sys.argv", ["cloudguard", "--format", "json"]):
        args = parse_arguments()

    assert args.format == "json"


def test_csv_report_format():
    with patch("sys.argv", ["cloudguard", "--format", "csv"]):
        args = parse_arguments()

    assert args.format == "csv"