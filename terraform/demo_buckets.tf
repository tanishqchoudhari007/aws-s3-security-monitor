# Optional: two throw-away buckets so you can see the scanner produce real findings.
# Enable with: create_demo_buckets = true
#
# SAFETY: the "insecure" bucket only has Block Public Access switched OFF and versioning
# left off. It has NO public policy, NO public ACL and NO objects, so nothing is exposed.
# force_destroy = true lets `terraform destroy` delete the buckets cleanly.
#
# Note: since January 2023 S3 encrypts every new bucket with SSE-S3 by default and this
# cannot be turned off, so the demo bucket will not fail the encryption check
# (unless you set require_kms_encryption = true).

locals {
  demo_prefix = "${local.name_prefix}-demo"
}

# ---------- secure demo bucket (should be COMPLIANT) ----------
resource "aws_s3_bucket" "demo_secure" {
  count         = var.create_demo_buckets ? 1 : 0
  bucket        = "${local.demo_prefix}-secure-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "demo_secure" {
  count                   = var.create_demo_buckets ? 1 : 0
  bucket                  = aws_s3_bucket.demo_secure[0].id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "demo_secure" {
  count  = var.create_demo_buckets ? 1 : 0
  bucket = aws_s3_bucket.demo_secure[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }

  depends_on = [aws_s3_bucket_public_access_block.demo_secure]
}

resource "aws_s3_bucket_versioning" "demo_secure" {
  count  = var.create_demo_buckets ? 1 : 0
  bucket = aws_s3_bucket.demo_secure[0].id

  versioning_configuration {
    status = "Enabled"
  }

  depends_on = [aws_s3_bucket_server_side_encryption_configuration.demo_secure]
}

# ---------- weak demo bucket (should produce findings) ----------
resource "aws_s3_bucket" "demo_insecure" {
  count         = var.create_demo_buckets ? 1 : 0
  bucket        = "${local.demo_prefix}-insecure-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "demo_insecure" {
  count                   = var.create_demo_buckets ? 1 : 0
  bucket                  = aws_s3_bucket.demo_insecure[0].id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}
