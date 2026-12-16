from checks import (check_encryption, check_public_access_block, check_versioning,
                    scan_bucket, scan_buckets)
from fake_s3 import ALL_ON, FakeS3


def s3(**cfg):
    return FakeS3({"b": cfg})


# ---- public access block ----
def test_pab_all_enabled_passes():
    assert check_public_access_block(s3(pab=dict(ALL_ON)), "b").status == "PASS"


def test_pab_missing_is_high():
    r = check_public_access_block(s3(pab=None), "b")
    assert (r.status, r.severity) == ("FAIL", "HIGH")


def test_pab_partially_disabled_lists_flags():
    r = check_public_access_block(s3(pab={**ALL_ON, "BlockPublicPolicy": False}), "b")
    assert r.status == "FAIL" and "BlockPublicPolicy" in r.message


# ---- encryption ----
def test_encryption_sse_s3_passes_by_default():
    assert check_encryption(s3(encryption="AES256"), "b").status == "PASS"


def test_encryption_sse_s3_low_when_kms_required():
    r = check_encryption(s3(encryption="AES256"), "b", require_kms=True)
    assert (r.status, r.severity) == ("FAIL", "LOW")


def test_encryption_kms_passes_when_kms_required():
    assert check_encryption(s3(encryption="aws:kms"), "b", require_kms=True).status == "PASS"


def test_encryption_missing_is_high():
    r = check_encryption(s3(encryption=None), "b")
    assert (r.status, r.severity) == ("FAIL", "HIGH")


# ---- versioning ----
def test_versioning_enabled_passes():
    assert check_versioning(s3(versioning="Enabled"), "b").status == "PASS"


def test_versioning_never_enabled_is_medium():
    r = check_versioning(s3(versioning=None), "b")
    assert (r.status, r.severity) == ("FAIL", "MEDIUM")


def test_versioning_suspended_is_medium():
    r = check_versioning(s3(versioning="Suspended"), "b")
    assert r.status == "FAIL" and "suspended" in r.message


# ---- errors and scanning ----
def test_access_denied_becomes_single_error_result():
    results = scan_bucket(s3(error="AccessDenied"), "b")
    assert len(results) == 1
    assert results[0].status == "ERROR" and results[0].check == "bucket_access"


def test_missing_bucket_is_error_not_crash():
    results = scan_buckets(FakeS3({}), ["ghost"])
    assert results[0].status == "ERROR" and "not found" in results[0].message


def test_one_bad_bucket_does_not_stop_scan():
    client = FakeS3({
        "good": {"pab": dict(ALL_ON), "encryption": "AES256", "versioning": "Enabled"},
        "bad": {"error": "AccessDenied"},
    })
    results = scan_buckets(client, ["bad", "good"])
    assert {r.bucket for r in results} == {"bad", "good"}
    assert sum(1 for r in results if r.bucket == "good" and r.status == "PASS") == 3
