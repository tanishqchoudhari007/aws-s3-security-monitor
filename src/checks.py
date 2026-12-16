"""The three S3 security checks.

Each check takes a boto3 S3 client and a bucket name and returns a CheckResult.
The functions never raise for expected AWS errors (missing config, access denied);
those become FAIL or ERROR results so one bad bucket never stops the whole scan.
"""
from botocore.exceptions import ClientError

from models import ERROR, FAIL, HIGH, INFO, LOW, MEDIUM, PASS, CheckResult

PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
KMS_ALGORITHMS = ("aws:kms", "aws:kms:dsse")


def _error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _error_result(bucket: str, check: str, exc: ClientError) -> CheckResult:
    code = _error_code(exc)
    if code == "NoSuchBucket":
        msg = "Bucket not found. Check the name and that it is in the same region as the scanner."
    elif code in ("AccessDenied", "AllAccessDisabled", "403"):
        msg = "Access denied while reading bucket settings. Check the Lambda role policy."
    elif code in ("PermanentRedirect", "301", "AuthorizationHeaderMalformed"):
        msg = "Bucket appears to be in a different region than the scanner."
    else:
        msg = f"Could not read bucket settings (error code: {code or 'unknown'})."
    return CheckResult(bucket, check, ERROR, MEDIUM, msg, "Fix the error above so the bucket can be checked.")


def check_public_access_block(s3, bucket: str) -> CheckResult:
    check = "public_access_block"
    fix = (
        f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration "
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
    )
    try:
        response = s3.get_public_access_block(Bucket=bucket)
    except ClientError as exc:
        if _error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
            return CheckResult(bucket, check, FAIL, HIGH,
                               "No Block Public Access configuration is set on this bucket.", fix)
        return _error_result(bucket, check, exc)

    config = response.get("PublicAccessBlockConfiguration", {})
    disabled = [flag for flag in PAB_FLAGS if not config.get(flag, False)]
    if disabled:
        return CheckResult(bucket, check, FAIL, HIGH,
                           f"Block Public Access setting(s) disabled: {', '.join(disabled)}.", fix)
    return CheckResult(bucket, check, PASS, INFO, "All four Block Public Access settings are enabled.")


def check_encryption(s3, bucket: str, require_kms: bool = False) -> CheckResult:
    check = "encryption"
    fix = "Enable default encryption (SSE-S3 or SSE-KMS): bucket > Properties > Default encryption."
    try:
        response = s3.get_bucket_encryption(Bucket=bucket)
    except ClientError as exc:
        if _error_code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
            return CheckResult(bucket, check, FAIL, HIGH, "No default server-side encryption configured.", fix)
        return _error_result(bucket, check, exc)

    rules = response.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
    algorithms = [r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") for r in rules]
    algorithms = [a for a in algorithms if a]
    if not algorithms:
        return CheckResult(bucket, check, FAIL, HIGH, "No default server-side encryption configured.", fix)
    if any(a in KMS_ALGORITHMS for a in algorithms):
        return CheckResult(bucket, check, PASS, INFO, "Default encryption uses SSE-KMS.")
    if require_kms:
        return CheckResult(bucket, check, FAIL, LOW,
                           "Default encryption is SSE-S3 (AES256); policy requires SSE-KMS.",
                           "Switch default encryption to SSE-KMS with a KMS key.")
    return CheckResult(bucket, check, PASS, INFO, "Default encryption uses SSE-S3 (AES256).")


def check_versioning(s3, bucket: str) -> CheckResult:
    check = "versioning"
    fix = f"aws s3api put-bucket-versioning --bucket {bucket} --versioning-configuration Status=Enabled"
    try:
        response = s3.get_bucket_versioning(Bucket=bucket)
    except ClientError as exc:
        return _error_result(bucket, check, exc)

    status = response.get("Status")  # missing key means versioning was never enabled
    if status == "Enabled":
        return CheckResult(bucket, check, PASS, INFO, "Versioning is enabled.")
    if status == "Suspended":
        return CheckResult(bucket, check, FAIL, MEDIUM, "Versioning is suspended.", fix)
    return CheckResult(bucket, check, FAIL, MEDIUM, "Versioning has never been enabled.", fix)


def scan_bucket(s3, bucket: str, require_kms: bool = False) -> list:
    results = [
        check_public_access_block(s3, bucket),
        check_encryption(s3, bucket, require_kms),
        check_versioning(s3, bucket),
    ]
    # If every check failed to even read the bucket, report one clear error instead of three.
    if all(r.status == ERROR for r in results):
        first = results[0]
        return [CheckResult(bucket, "bucket_access", ERROR, MEDIUM, first.message, first.remediation)]
    return results


def scan_buckets(s3, buckets, require_kms: bool = False) -> list:
    results = []
    for bucket in buckets:
        results.extend(scan_bucket(s3, bucket, require_kms))
    return results
