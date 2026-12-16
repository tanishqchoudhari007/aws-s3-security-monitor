variable "aws_region" {
  description = "Region to deploy into. Buckets you scan should be in this same region."
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Prefix used in resource names."
  type        = string
  default     = "s3-security-monitor"
}

variable "environment" {
  description = "Environment label (dev, test, prod)."
  type        = string
  default     = "dev"
}

variable "buckets_to_scan" {
  description = "Existing bucket names to inspect. The Lambda IAM role is scoped to exactly these buckets."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for b in var.buckets_to_scan : can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", b))])
    error_message = "Each bucket name must be a valid S3 bucket name (lowercase letters, digits, dots, hyphens; 3-63 chars)."
  }
}

variable "notification_email" {
  description = "Email address that receives findings. AWS sends a confirmation email you must click."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.notification_email))
    error_message = "notification_email must look like an email address."
  }
}

variable "schedule_expression" {
  description = "EventBridge schedule, e.g. rate(1 day) or cron(30 3 * * ? *) (UTC)."
  type        = string
  default     = "rate(1 day)"

  validation {
    condition     = can(regex("^(rate|cron)\\(.+\\)$", var.schedule_expression))
    error_message = "schedule_expression must look like rate(...) or cron(...)."
  }
}

variable "alert_min_severity" {
  description = "Only send an email if at least one finding is at/above this level."
  type        = string
  default     = "LOW"

  validation {
    condition     = contains(["LOW", "MEDIUM", "HIGH"], var.alert_min_severity)
    error_message = "alert_min_severity must be LOW, MEDIUM or HIGH."
  }
}

variable "require_kms_encryption" {
  description = "If true, buckets using only SSE-S3 (AES256) get a LOW finding."
  type        = bool
  default     = false
}

variable "notify_on_clean_scan" {
  description = "If true, also send an email when everything is compliant."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "How long CloudWatch keeps Lambda logs (short retention keeps cost near zero)."
  type        = number
  default     = 14
}

variable "lambda_memory_mb" {
  description = "Lambda memory. 128 MB is plenty for a few buckets."
  type        = number
  default     = 128
}

variable "lambda_timeout_seconds" {
  description = "Lambda timeout. Each bucket needs 3 quick API calls."
  type        = number
  default     = 60
}

variable "create_demo_buckets" {
  description = "Create two throw-away buckets (one secure, one deliberately weak) so you can see real findings."
  type        = bool
  default     = false
}
