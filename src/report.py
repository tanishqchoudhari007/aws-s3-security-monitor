"""Turn a list of CheckResults into a report (dict, email text, CloudWatch metrics)."""
import time
from datetime import datetime, timezone

from config import Config, meets_threshold
from models import ERROR, FAIL, HIGH, LOW, MEDIUM, PASS, SEVERITY_RANK


def build_report(results, scanned_at=None) -> dict:
    scanned_at = scanned_at or datetime.now(timezone.utc).isoformat(timespec="seconds")

    grouped = {}
    for result in results:
        grouped.setdefault(result.bucket, []).append(result)

    buckets = []
    for name, items in grouped.items():
        if any(i.status == FAIL for i in items):
            status = "NON_COMPLIANT"
        elif any(i.status == ERROR for i in items):
            status = "ERROR"
        else:
            status = "COMPLIANT"
        buckets.append({
            "bucket": name,
            "status": status,
            "checks_passed": sum(1 for i in items if i.status == PASS),
            "checks_total": len(items),
            "checks": [i.to_dict() for i in items],
        })

    findings = sorted(
        (r.to_dict() for r in results if r.status != PASS),
        key=lambda f: (-SEVERITY_RANK[f["severity"]], f["bucket"], f["check"]),
    )
    total = len(results)
    passed = sum(1 for r in results if r.status == PASS)
    summary = {
        "buckets_scanned": len(grouped),
        "checks_total": total,
        "checks_passed": passed,
        "checks_failed": sum(1 for r in results if r.status == FAIL),
        "checks_errored": sum(1 for r in results if r.status == ERROR),
        "high": sum(1 for f in findings if f["severity"] == HIGH),
        "medium": sum(1 for f in findings if f["severity"] == MEDIUM),
        "low": sum(1 for f in findings if f["severity"] == LOW),
        "compliance_score": round(100.0 * passed / total, 1) if total else 0.0,
    }
    return {"scanned_at": scanned_at, "summary": summary, "findings": findings, "buckets": buckets}


def actionable_findings(report: dict, minimum: str) -> list:
    return [f for f in report["findings"] if meets_threshold(f["severity"], minimum)]


def should_notify(report: dict, config: Config) -> bool:
    if actionable_findings(report, config.alert_min_severity):
        return True
    return config.notify_on_clean


def format_subject(report: dict) -> str:
    s = report["summary"]
    if not report["findings"]:
        return f"[S3 Security] All {s['buckets_scanned']} bucket(s) compliant"
    parts = [f"{s[k]} {k.upper()}" for k in ("high", "medium", "low") if s[k]]
    return f"[S3 Security] {', '.join(parts)} finding(s) across {s['buckets_scanned']} bucket(s)"[:100]


def format_text(report: dict) -> str:
    s = report["summary"]
    lines = [
        "AWS S3 SECURITY REPORT",
        "=" * 60,
        f"Scan time        : {report['scanned_at']}",
        f"Buckets scanned  : {s['buckets_scanned']}",
        f"Checks           : {s['checks_total']} total | {s['checks_passed']} passed | "
        f"{s['checks_failed']} failed | {s['checks_errored']} errors",
        f"Compliance score : {s['compliance_score']}%",
        f"Findings         : HIGH {s['high']} | MEDIUM {s['medium']} | LOW {s['low']}",
        "",
    ]
    if report["findings"]:
        lines += ["FINDINGS (highest severity first)", "-" * 60]
        for f in report["findings"]:
            lines.append(f"[{f['severity']}] {f['bucket']} - {f['check']} ({f['status']})")
            lines.append(f"  Problem : {f['message']}")
            if f["remediation"]:
                lines.append(f"  Fix     : {f['remediation']}")
            lines.append("")
    else:
        lines += ["No findings. All checks passed.", ""]

    lines += ["BUCKET SUMMARY", "-" * 60]
    width = max((len(b["bucket"]) for b in report["buckets"]), default=10)
    for b in report["buckets"]:
        lines.append(f"{b['bucket'].ljust(width)}  {b['status'].ljust(13)}  "
                     f"{b['checks_passed']}/{b['checks_total']} checks passed")
    return "\n".join(lines)


def emf_record(report: dict) -> dict:
    """CloudWatch Embedded Metric Format line: printing this JSON to the Lambda log
    makes CloudWatch create custom metrics automatically (no extra API call/permission)."""
    s = report["summary"]
    return {
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": "S3SecurityMonitor",
                "Dimensions": [["Service"]],
                "Metrics": [
                    {"Name": "BucketsScanned", "Unit": "Count"},
                    {"Name": "FindingsTotal", "Unit": "Count"},
                    {"Name": "HighSeverityFindings", "Unit": "Count"},
                    {"Name": "ComplianceScore", "Unit": "Percent"},
                ],
            }],
        },
        "Service": "s3-security-monitor",
        "BucketsScanned": s["buckets_scanned"],
        "FindingsTotal": len(report["findings"]),
        "HighSeverityFindings": s["high"],
        "ComplianceScore": s["compliance_score"],
    }
