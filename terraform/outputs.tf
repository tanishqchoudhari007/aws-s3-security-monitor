output "lambda_function_name" {
  value = aws_lambda_function.scanner.function_name
}

output "sns_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.lambda.name
}

output "eventbridge_rule" {
  value = aws_cloudwatch_event_rule.schedule.name
}

output "scanned_buckets" {
  value = local.scan_buckets
}

output "test_invoke_command" {
  description = "Copy-paste command to run a scan right now (dry run = no email)."
  value       = "aws lambda invoke --function-name ${aws_lambda_function.scanner.function_name} --region ${var.aws_region} --cli-binary-format raw-in-base64-out --payload '{\"dry_run\": true}' response.json"
}
