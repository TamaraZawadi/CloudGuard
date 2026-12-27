
import boto3
from botocore.stub import Stubber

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
