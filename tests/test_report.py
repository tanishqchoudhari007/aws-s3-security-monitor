from checks import scan_buckets
from config import Config
from fake_s3 import DEMO_BUCKETS, demo_client
from report import (actionable_findings, build_report, emf_record, format_subject,
                    format_text, should_notify)


def make_report(buckets=None, require_kms=False):
    return build_report(scan_buckets(demo_client(), buckets or DEMO_BUCKETS, require_kms),
                        scanned_at="2026-01-01T00:00:00+00:00")


def test_summary_counts():
    s = make_report()["summary"]
    assert s["buckets_scanned"] == 4
    assert s["checks_total"] == 10          # 3 + 3 + 3 + 1 (collapsed access error)
    assert s["high"] == 2                   # missing encryption + public access block
    assert s["medium"] == 3                 # 2x versioning + 1 access error
    assert s["checks_errored"] == 1


def test_findings_sorted_high_first():
    severities = [f["severity"] for f in make_report()["findings"]]
    assert severities == sorted(severities, key=lambda x: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[x])


def test_bucket_statuses():
    status = {b["bucket"]: b["status"] for b in make_report()["buckets"]}
    assert status["demo-secure-bucket"] == "COMPLIANT"
    assert status["demo-public-risk-bucket"] == "NON_COMPLIANT"
    assert status["demo-restricted-bucket"] == "ERROR"


def test_clean_report():
    report = make_report(["demo-secure-bucket"])
    assert report["findings"] == []
    assert report["summary"]["compliance_score"] == 100.0
    assert format_subject(report) == "[S3 Security] All 1 bucket(s) compliant"
    assert "No findings" in format_text(report)


def test_subject_and_text_mention_findings():
    report = make_report()
    assert "2 HIGH" in format_subject(report) and len(format_subject(report)) <= 100
    text = format_text(report)
    assert "demo-public-risk-bucket" in text and "Fix" in text


def test_notification_rules():
    dirty, clean = make_report(), make_report(["demo-secure-bucket"])
    base = dict(buckets=("x",), alert_min_severity="LOW")
    assert should_notify(dirty, Config(**base))
    assert not should_notify(clean, Config(**base))
    assert should_notify(clean, Config(**base, notify_on_clean=True))


def test_high_only_threshold_filters_medium():
    only_medium = make_report(["demo-no-versioning-bucket"])
    assert actionable_findings(only_medium, "HIGH") == []
    assert len(actionable_findings(only_medium, "MEDIUM")) == 1


def test_emf_record_shape():
    emf = emf_record(make_report())
    assert emf["_aws"]["CloudWatchMetrics"][0]["Namespace"] == "S3SecurityMonitor"
    assert emf["BucketsScanned"] == 4 and emf["HighSeverityFindings"] == 2
