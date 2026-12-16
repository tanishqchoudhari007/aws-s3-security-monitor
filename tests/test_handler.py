import handler
from fake_s3 import DEMO_BUCKETS, FakeSNS, demo_client


def setup_env(monkeypatch, buckets=None, **extra):
    env = {"BUCKETS_TO_SCAN": ",".join(buckets or DEMO_BUCKETS),
           "SNS_TOPIC_ARN": "arn:aws:sns:ap-south-1:123456789012:test", **extra}
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    sns = FakeSNS()
    monkeypatch.setattr(handler, "_client", lambda name: demo_client() if name == "s3" else sns)
    return sns


def test_publishes_when_findings(monkeypatch):
    sns = setup_env(monkeypatch)
    result = handler.lambda_handler({"source": "test"}, None)
    assert result["notification_sent"] is True
    assert len(sns.published) == 1
    assert sns.published[0]["TopicArn"].endswith(":test")
    assert "demo-public-risk-bucket" in sns.published[0]["Message"]


def test_dry_run_never_publishes(monkeypatch):
    sns = setup_env(monkeypatch)
    result = handler.lambda_handler({"dry_run": True}, None)
    assert result["notification_sent"] is False and sns.published == []


def test_clean_scan_is_silent_by_default(monkeypatch):
    sns = setup_env(monkeypatch, buckets=["demo-secure-bucket"])
    assert handler.lambda_handler({}, None)["notification_sent"] is False
    assert sns.published == []


def test_clean_scan_notifies_when_enabled(monkeypatch):
    sns = setup_env(monkeypatch, buckets=["demo-secure-bucket"], NOTIFY_ON_CLEAN_SCAN="true")
    assert handler.lambda_handler({}, None)["notification_sent"] is True
    assert "compliant" in sns.published[0]["Subject"]
