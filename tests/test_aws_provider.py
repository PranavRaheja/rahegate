"""AWS API contract test with Stubber: no network traffic or real AWS changes."""
import pytest
from rahegate.remediation import AwsS3Provider
from rahegate.detections import PAB_KEYS


def test_aws_provider_enforces_expected_bucket_owner():
    boto3 = pytest.importorskip("boto3")
    from botocore.stub import Stubber
    s3 = boto3.client("s3", region_name="us-east-1",
                      aws_access_key_id="fake", aws_secret_access_key="fake")
    owner = "111122223333"
    bucket = "rahegate-contract-test"
    all_flags = {k: True for k in PAB_KEYS}
    with Stubber(s3) as stubber:
        stubber.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": all_flags},
                             {"Bucket": bucket, "ExpectedBucketOwner": owner})
        stubber.add_response("get_bucket_tagging", {"TagSet": [{"Key": "RaheGateAllowRemediate", "Value": "true"}]},
                             {"Bucket": bucket, "ExpectedBucketOwner": owner})
        stubber.add_response("put_public_access_block", {},
                             {"Bucket": bucket, "ExpectedBucketOwner": owner,
                              "PublicAccessBlockConfiguration": all_flags})
        class IdentityClient:
            def get_caller_identity(self):
                return {"Account": owner}
        class Session:
            def client(self, name, **kwargs):
                return s3 if name == "s3" else IdentityClient()
        provider = AwsS3Provider(Session(), "us-east-1")
        assert provider.flags(bucket) == all_flags
        assert provider.tags(bucket)["RaheGateAllowRemediate"] == "true"
        provider.enable(bucket)
