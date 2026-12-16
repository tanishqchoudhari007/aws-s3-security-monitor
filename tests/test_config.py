import json

import pytest

from config import config_from_dict, load_config_from_env, load_config_from_file


def test_env_parsing():
    cfg = load_config_from_env({"BUCKETS_TO_SCAN": "a, b ,,c", "ALERT_MIN_SEVERITY": "high",
                                "REQUIRE_KMS_ENCRYPTION": "true", "SNS_TOPIC_ARN": "arn:x"})
    assert cfg.buckets == ("a", "b", "c")
    assert cfg.alert_min_severity == "HIGH" and cfg.require_kms and cfg.sns_topic_arn == "arn:x"
    assert cfg.notify_on_clean is False


def test_empty_buckets_rejected():
    with pytest.raises(ValueError):
        load_config_from_env({"BUCKETS_TO_SCAN": " , "})


def test_bad_severity_rejected():
    with pytest.raises(ValueError):
        config_from_dict({"buckets": ["a"], "alert_min_severity": "CRITICAL"})


def test_sample_config_file_is_valid(tmp_path):
    import os
    sample = os.path.join(os.path.dirname(__file__), "..", "config", "sample_config.json")
    cfg = load_config_from_file(sample)
    assert len(cfg.buckets) >= 1
