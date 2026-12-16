data "aws_caller_identity" "current" {}

locals {
  name_prefix   = "${var.project_name}-${var.environment}"
  function_name = "${local.name_prefix}-scanner"

  demo_bucket_names = var.create_demo_buckets ? [
    aws_s3_bucket.demo_secure[0].bucket,
    aws_s3_bucket.demo_insecure[0].bucket,
  ] : []

  # Every bucket the Lambda scans (and is allowed to read settings of).
  scan_buckets = distinct(concat(var.buckets_to_scan, local.demo_bucket_names))
}

# ------------------------------------------------------------------
# SNS: where alert emails are sent
# ------------------------------------------------------------------
resource "aws_sns_topic" "alerts" {
  name = "${local.name_prefix}-alerts"
}

# Email subscriptions stay "Pending confirmation" until you click the link AWS emails you.
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

# ------------------------------------------------------------------
# CloudWatch Logs: created here so we control retention and the IAM policy
# can be limited to this one log group.
# ------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

# ------------------------------------------------------------------
# IAM: least-privilege role for the Lambda function
# ------------------------------------------------------------------
data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${local.name_prefix}-lambda-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json
}

data "aws_iam_policy_document" "lambda_permissions" {
  # Read-only, three actions, only on the buckets we were told to scan.
  statement {
    sid = "ReadBucketSecuritySettings"
    actions = [
      "s3:GetBucketPublicAccessBlock",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning",
    ]
    resources = [for b in local.scan_buckets : "arn:aws:s3:::${b}"]
  }

  # Publish only to our own alert topic.
  statement {
    sid       = "PublishToAlertTopic"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  # Write logs only to our own log group (no logs:CreateLogGroup needed).
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "${local.name_prefix}-lambda-policy"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda_permissions.json
}

# ------------------------------------------------------------------
# Lambda: the scanner (code in ../src is zipped automatically)
# ------------------------------------------------------------------
data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/lambda_package.zip"
}

resource "aws_lambda_function" "scanner" {
  function_name    = local.function_name
  description      = "Scans S3 buckets for security misconfigurations and sends an SNS report."
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  memory_size      = var.lambda_memory_mb
  timeout          = var.lambda_timeout_seconds

  environment {
    variables = {
      BUCKETS_TO_SCAN        = join(",", local.scan_buckets)
      SNS_TOPIC_ARN          = aws_sns_topic.alerts.arn
      ALERT_MIN_SEVERITY     = var.alert_min_severity
      REQUIRE_KMS_ENCRYPTION = tostring(var.require_kms_encryption)
      NOTIFY_ON_CLEAN_SCAN   = tostring(var.notify_on_clean_scan)
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.lambda,
    aws_iam_role_policy.lambda,
  ]

  lifecycle {
    precondition {
      condition     = length(local.scan_buckets) > 0
      error_message = "Nothing to scan: set buckets_to_scan or create_demo_buckets = true."
    }
  }
}

# ------------------------------------------------------------------
# EventBridge: run the Lambda on a schedule
# ------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${local.name_prefix}-schedule"
  description         = "Triggers the S3 security scanner on a schedule."
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "scanner" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.scanner.arn
}

# Allow EventBridge (and only this rule) to invoke the function.
resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}

# ------------------------------------------------------------------
# CloudWatch alarm: tells you if the scanner itself breaks
# (otherwise a silent failure would look like "no findings")
# ------------------------------------------------------------------
resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "${local.name_prefix}-scanner-errors"
  alarm_description   = "The S3 security scanner Lambda failed."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.scanner.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
