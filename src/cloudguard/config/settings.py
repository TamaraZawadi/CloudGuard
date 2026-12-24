import os
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Settings:
    """Stores CloudGuard application configuration."""

    mode: Literal["simulation", "aws"] = "simulation"
    aws_region: str = "us-east-1"
    aws_profile: str | None = None


def load_settings() -> Settings:
    """Load application settings from environment variables."""

    mode = os.getenv("CLOUDGUARD_MODE", "simulation").lower()

    if mode not in ("simulation", "aws"):
        raise ValueError(
            "CLOUDGUARD_MODE must be either 'simulation' or 'aws'."
        )

    return Settings(
        mode=mode,
        aws_region=os.getenv("AWS_REGION", "us-east-1"),
        aws_profile=os.getenv("AWS_PROFILE") or None,
    )