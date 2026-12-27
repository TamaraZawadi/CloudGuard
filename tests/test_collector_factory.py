
from unittest.mock import Mock, patch

from cloudguard.config.settings import Settings
from cloudguard.collectors.simulated import SimulatedSecurityGroupCollector
from cloudguard.cloud.aws_collector import AWSSecurityGroupCollector
from cloudguard.main import create_collector


def test_simulation_mode_returns_simulated_collector():
    settings = Settings(mode="simulation")

    collector = create_collector(settings)

    assert isinstance(collector, SimulatedSecurityGroupCollector)


@patch("cloudguard.main.verify_aws_identity")
@patch("cloudguard.main.create_aws_session")
def test_aws_mode_returns_aws_collector(
    mock_create_session,
    mock_verify_identity,
):
    settings = Settings(
        mode="aws",
        aws_region="us-east-1",
    )

    mock_session = Mock()
    mock_ec2_client = Mock()

    mock_create_session.return_value = mock_session
    mock_session.client.return_value = mock_ec2_client

    mock_verify_identity.return_value = {
        "account": "123456789012",
        "user_id": "test-user",
        "arn": "arn:aws:iam::123456789012:user/test-user",
    }

    collector = create_collector(settings)

    assert isinstance(collector, AWSSecurityGroupCollector)

    mock_create_session.assert_called_once_with(settings)
    mock_verify_identity.assert_called_once_with(mock_session)
    mock_session.client.assert_called_once_with("ec2")

import pytest


def test_unsupported_mode_raises_error():
    settings = Settings(mode="invalid")

    with pytest.raises(
        ValueError,
        match="Unsupported CloudGuard mode",
    ):
        create_collector(settings)