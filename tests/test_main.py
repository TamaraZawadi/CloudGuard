from unittest.mock import Mock, patch

from cloudguard.main import run_scan
from cloudguard.config.settings import Settings

import pytest

from cloudguard.main import main, run_scan

@patch("cloudguard.main.CSVReporter")
@patch("cloudguard.main.JSONReporter")
@patch("cloudguard.main.SecurityPostureAnalyzer")
@patch("cloudguard.main.UnusedSecurityGroupAnalyzer")
@patch("cloudguard.main.NetworkAnalyzer")
@patch("cloudguard.main.create_collectors")
@patch("cloudguard.main.load_settings")
def test_run_scan_generates_security_posture(
    mock_load_settings,
    mock_create_collectors,
    mock_network_analyzer,
    mock_unused_analyzer,
    mock_posture_analyzer,
    mock_json_reporter,
    mock_csv_reporter,
    tmp_path,
):
    # Arrange
    mock_load_settings.return_value = Settings(mode="simulation")

    group_collector = Mock()
    group_collector.collect.return_value = []

    interface_collector = Mock()
    interface_collector.collect.return_value = []

    mock_create_collectors.return_value = (
        group_collector,
        interface_collector,
    )

    mock_network_analyzer.return_value.analyze.return_value = []
    mock_unused_analyzer.return_value.analyze.return_value = []

    mock_posture = Mock()
    mock_posture.total_resources = 0
    mock_posture.total_findings = 0
    mock_posture.critical_findings = 0
    mock_posture.high_findings = 0
    mock_posture.medium_findings = 0
    mock_posture.low_findings = 0
    mock_posture.informational_findings = 0
    mock_posture.average_risk_score = 0.0
    mock_posture.posture_status = "GOOD"

    mock_posture_analyzer.return_value.analyze.return_value = mock_posture

    # Act
    with patch("cloudguard.main.Path.resolve") as mock_resolve:
        mock_resolve.return_value.parents.__getitem__.return_value = tmp_path
        run_scan(report_format="both")

    # Assert
    mock_posture_analyzer.return_value.analyze.assert_called_once_with(
        [],
        total_resources=0,
    )

    mock_json_reporter.return_value.generate.assert_called_once()
    mock_csv_reporter.return_value.generate.assert_called_once()

def test_main_handles_scan_failure():
    args = Mock(format="both", log_level="INFO")

    with patch("cloudguard.main.parse_arguments", return_value=args), \
         patch("cloudguard.main.configure_logging"), \
         patch(
             "cloudguard.main.run_scan",
             side_effect=RuntimeError("AWS connection failed"),
         ):

        with pytest.raises(SystemExit) as error:
            main()

    assert error.value.code == 1