from unittest.mock import patch

import pytest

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


def test_default_log_level():
    with patch("sys.argv", ["cloudguard"]):
        args = parse_arguments()

    assert args.log_level == "INFO"


def test_debug_log_level():
    with patch(
        "sys.argv",
        ["cloudguard", "--log-level", "DEBUG"],
    ):
        args = parse_arguments()

    assert args.log_level == "DEBUG"


def test_log_level_is_case_insensitive():
    with patch(
        "sys.argv",
        ["cloudguard", "--log-level", "warning"],
    ):
        args = parse_arguments()

    assert args.log_level == "WARNING"


def test_invalid_log_level_is_rejected():
    with patch(
        "sys.argv",
        ["cloudguard", "--log-level", "VERBOSE"],
    ):
        with pytest.raises(SystemExit):
            parse_arguments()