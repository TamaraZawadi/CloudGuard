
import os
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Settings:
    """Stores CloudGuard application configuration."""

    mode: Literal["simulation", "aws"] = "simulation"
    aws_region: str = "us-east-1"
    aws_profile: str | None = None

    def __post_init__(self):
        """Validate application configuration."""

        if self.mode not in ("simulation", "aws"):
            raise ValueError(
                "Mode must be either 'simulation' or 'aws'."
            )

        if not self.aws_region or not self.aws_region.strip():
            raise ValueError(
                "AWS region cannot be empty."
            )

        if self.aws_profile is not None and not self.aws_profile.strip():
            raise ValueError(
                "AWS profile cannot be empty."
            )


def load_settings() -> Settings:
    """Load application settings from environment variables."""

    mode = os.getenv(
        "CLOUDGUARD_MODE", "simulation"
    ).strip().lower()

    aws_region = os.getenv(
        "AWS_REGION", "us-east-1"
    ).strip()

    aws_profile = os.getenv("AWS_PROFILE")
    aws_profile = aws_profile.strip() if aws_profile else None

    if mode not in ("simulation", "aws"):
        raise ValueError(
            "CLOUDGUARD_MODE must be either 'simulation' or 'aws'."
        )

    return Settings(
        mode=mode,
        aws_region=aws_region,
        aws_profile=aws_profile,
    )
