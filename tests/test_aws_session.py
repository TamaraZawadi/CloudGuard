
import boto3
from botocore.stub import Stubber

import pytest
from botocore.exceptions import ClientError

from cloudguard.cloud.aws_session import (
    create_aws_session,
    verify_aws_identity,
)
from cloudguard.config.settings import Settings


def test_create_aws_session():
    settings = Settings(aws_region="us-east-1")

    session = create_aws_session(settings)

    assert session.region_name == "us-east-1"



def test_verify_aws_identity(monkeypatch):
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    sts = session.client("sts")

    expected_response = {
        "UserId": "AIDATESTUSER",
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/test-user",
    }

    with Stubber(sts) as stubber:
        stubber.add_response(
            "get_caller_identity",
            expected_response,
            {},
        )

        monkeypatch.setattr(
            session,
            "client",
            lambda service_name: sts,
        )

        identity = verify_aws_identity(session)

    assert identity["account"] == "123456789012"
    assert identity["user_id"] == "AIDATESTUSER"
    assert identity["arn"] == "arn:aws:iam::123456789012:user/test-user"

def test_create_aws_session_invalid_profile_raises_error():
    settings = Settings(
        aws_region="us-east-1",
        aws_profile="nonexistent-cloudguard-profile",
    )

    with pytest.raises(
        RuntimeError,
        match="Unable to create AWS session",
    ):
        create_aws_session(settings)


def test_verify_aws_identity_handles_client_error(monkeypatch):
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    sts = session.client("sts")

    with Stubber(sts) as stubber:
        stubber.add_client_error(
            "get_caller_identity",
            service_error_code="AccessDenied",
            service_message="Access denied",
        )

        monkeypatch.setattr(
            session,
            "client",
            lambda service_name: sts,
        )

        with pytest.raises(
            RuntimeError,
            match="AWS identity verification failed",
        ):
            verify_aws_identity(session)
