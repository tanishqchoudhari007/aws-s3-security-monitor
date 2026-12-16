"""AWS Lambda entry point: scan -> report -> log -> (maybe) notify.

Handler setting in Lambda: handler.lambda_handler

Optional test event:  {"dry_run": true}   (scan and log, but do not send SNS)
"""
import json
import logging

import boto3

from checks import scan_buckets
from config import load_config_from_env
from report import build_report, emf_record, format_subject, format_text, should_notify

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def _client(service: str):
    """Credentials come from the Lambda execution role automatically - nothing is hardcoded."""
    return boto3.client(service)


def lambda_handler(event, context):
    event = event or {}
    dry_run = bool(event.get("dry_run", False))
    config = load_config_from_env()

    logger.info("Scan started | buckets=%d dry_run=%s trigger=%s",
                len(config.buckets), dry_run, event.get("source", "manual"))

    results = scan_buckets(_client("s3"), config.buckets, config.require_kms)
    report = build_report(results)

    logger.info("Scan finished | %s", json.dumps(report["summary"]))
    logger.info("REPORT_JSON %s", json.dumps(report))
    print(json.dumps(emf_record(report)))  # becomes CloudWatch custom metrics (EMF)

    notification_sent = False
    if dry_run:
        logger.info("Dry run: SNS notification skipped.")
    elif not config.sns_topic_arn:
        logger.warning("SNS_TOPIC_ARN not set: notification skipped.")
    elif should_notify(report, config):
        _client("sns").publish(
            TopicArn=config.sns_topic_arn,
            Subject=format_subject(report),
            Message=format_text(report),
        )
        notification_sent = True
        logger.info("SNS notification published.")
    else:
        logger.info("No findings at or above %s: no notification sent.", config.alert_min_severity)

    return {"summary": report["summary"], "notification_sent": notification_sent,
            "finding_count": len(report["findings"])}
