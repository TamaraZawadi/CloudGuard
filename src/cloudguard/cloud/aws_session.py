
import boto3

from botocore.exceptions import BotoCoreError, ClientError

from cloudguard.config.settings import Settings


def create_aws_session(settings: Settings) -> boto3.Session:
    """Create an AWS session using the configured settings."""

    session_kwargs = {
        "region_name": settings.aws_region,
    }

    if settings.aws_profile:
        session_kwargs["profile_name"] = settings.aws_profile

    try:
        return boto3.Session(**session_kwargs)

    except (BotoCoreError, ValueError) as error:
        raise RuntimeError(
            f"Unable to create AWS session: {error}"
        ) from error


def verify_aws_identity(session: boto3.Session) -> dict:
    """Verify AWS credentials and return the caller identity."""

    try:
        sts = session.client("sts")
        identity = sts.get_caller_identity()

        return {
            "account": identity["Account"],
            "user_id": identity["UserId"],
            "arn": identity["Arn"],
        }

    except (BotoCoreError, ClientError) as error:
        raise RuntimeError(
            f"AWS identity verification failed: {error}"
        ) from error
