"""Configuration loading.

In AWS Lambda the settings come from environment variables that Terraform sets.
For local runs you can also load the same settings from a JSON file
(see config/sample_config.json). No credentials are ever read or stored here.
"""
import json
import os
from dataclasses import dataclass

from models import LOW, SEVERITY_RANK


@dataclass(frozen=True)
class Config:
    buckets: tuple
    sns_topic_arn: str = ""
    alert_min_severity: str = LOW
    require_kms: bool = False
    notify_on_clean: bool = False


def _as_bool(value, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def config_from_dict(data: dict) -> Config:
    raw_buckets = data.get("buckets", [])
    if isinstance(raw_buckets, str):
        raw_buckets = raw_buckets.split(",")
    buckets = tuple(b.strip() for b in raw_buckets if b and b.strip())
    if not buckets:
        raise ValueError("No buckets configured. Set BUCKETS_TO_SCAN (comma separated).")

    severity = str(data.get("alert_min_severity") or LOW).upper()
    if severity not in ("LOW", "MEDIUM", "HIGH"):
        raise ValueError(f"alert_min_severity must be LOW, MEDIUM or HIGH (got {severity!r}).")

    return Config(
        buckets=buckets,
        sns_topic_arn=data.get("sns_topic_arn") or "",
        alert_min_severity=severity,
        require_kms=_as_bool(data.get("require_kms_encryption")),
        notify_on_clean=_as_bool(data.get("notify_on_clean_scan")),
    )


def load_config_from_env(env=None) -> Config:
    env = os.environ if env is None else env
    return config_from_dict(
        {
            "buckets": env.get("BUCKETS_TO_SCAN", ""),
            "sns_topic_arn": env.get("SNS_TOPIC_ARN", ""),
            "alert_min_severity": env.get("ALERT_MIN_SEVERITY", LOW),
            "require_kms_encryption": env.get("REQUIRE_KMS_ENCRYPTION", "false"),
            "notify_on_clean_scan": env.get("NOTIFY_ON_CLEAN_SCAN", "false"),
        }
    )


def load_config_from_file(path: str) -> Config:
    with open(path, encoding="utf-8") as handle:
        return config_from_dict(json.load(handle))


def meets_threshold(severity: str, minimum: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[minimum]
