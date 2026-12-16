"""A tiny fake S3 client so tests and the offline demo need no AWS account or credentials."""
from botocore.exceptions import ClientError

ALL_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
          "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


def _err(code, operation):
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


class FakeS3:
    """buckets = {name: {"pab": dict|None, "encryption": "AES256"|"aws:kms"|None,
                         "versioning": "Enabled"|"Suspended"|None, "error": "AccessDenied"|"NoSuchBucket"|None}}"""

    def __init__(self, buckets):
        self.buckets = buckets

    def _get(self, bucket, operation):
        cfg = self.buckets.get(bucket)
        if cfg is None:
            raise _err("NoSuchBucket", operation)
        if cfg.get("error"):
            raise _err(cfg["error"], operation)
        return cfg

    def get_public_access_block(self, Bucket):
        cfg = self._get(Bucket, "GetPublicAccessBlock")
        if cfg.get("pab") is None:
            raise _err("NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": cfg["pab"]}

    def get_bucket_encryption(self, Bucket):
        cfg = self._get(Bucket, "GetBucketEncryption")
        if cfg.get("encryption") is None:
            raise _err("ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption")
        return {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": cfg["encryption"]}}]}}

    def get_bucket_versioning(self, Bucket):
        cfg = self._get(Bucket, "GetBucketVersioning")
        return {"Status": cfg["versioning"]} if cfg.get("versioning") else {}


class FakeSNS:
    def __init__(self):
        self.published = []

    def publish(self, **kwargs):
        self.published.append(kwargs)
        return {"MessageId": "fake-message-id"}


def demo_client():
    return FakeS3({
        "demo-secure-bucket": {"pab": dict(ALL_ON), "encryption": "aws:kms", "versioning": "Enabled"},
        "demo-no-versioning-bucket": {"pab": dict(ALL_ON), "encryption": "AES256", "versioning": None},
        "demo-public-risk-bucket": {
            "pab": {**ALL_ON, "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
            "encryption": None, "versioning": "Suspended"},
        "demo-restricted-bucket": {"error": "AccessDenied"},
    })


DEMO_BUCKETS = ["demo-secure-bucket", "demo-no-versioning-bucket",
                "demo-public-risk-bucket", "demo-restricted-bucket"]
