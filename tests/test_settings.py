
import pytest

from cloudguard.config.settings import load_settings


def test_default_settings_use_simulation_mode(monkeypatch):
    monkeypatch.delenv("CLOUDGUARD_MODE", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)

    settings = load_settings()

    assert settings.mode == "simulation"
    assert settings.aws_region == "us-east-1"
    assert settings.aws_profile is None


def test_settings_load_aws_mode(monkeypatch):
    monkeypatch.setenv("CLOUDGUARD_MODE", "aws")
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("AWS_PROFILE", "cloudguard")

    settings = load_settings()

    assert settings.mode == "aws"
    assert settings.aws_region == "eu-west-1"
    assert settings.aws_profile == "cloudguard"


def test_settings_normalize_mode_to_lowercase(monkeypatch):
    monkeypatch.setenv("CLOUDGUARD_MODE", "AWS")

    settings = load_settings()

    assert settings.mode == "aws"


def test_invalid_mode_raises_error(monkeypatch):
    monkeypatch.setenv("CLOUDGUARD_MODE", "invalid")

    with pytest.raises(
        ValueError,
        match="CLOUDGUARD_MODE must be either",
    ):
        load_settings()
