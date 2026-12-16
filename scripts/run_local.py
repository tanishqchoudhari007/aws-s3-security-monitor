#!/usr/bin/env python3
"""Run the scanner on your laptop (no Lambda, no SNS email).

  python scripts/run_local.py --demo                      # offline, fake data, NO AWS needed
  python scripts/run_local.py --buckets my-bucket-1,my-bucket-2 --profile my-sso-profile
  python scripts/run_local.py --config config/sample_config.json

Real mode is READ-ONLY: it only calls the three S3 "Get..." APIs. Credentials come from the
normal AWS credential chain (AWS_PROFILE / SSO / environment) - never from this code.
Exit code is 1 if there are findings, 0 if all clean (handy for scripts/CI).
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.dont_write_bytecode = True

from checks import scan_buckets  # noqa: E402
from config import config_from_dict, load_config_from_file  # noqa: E402
from report import build_report, format_subject, format_text  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--demo", action="store_true", help="use built-in fake buckets (offline)")
    p.add_argument("--buckets", help="comma-separated bucket names")
    p.add_argument("--config", help="JSON config file (see config/sample_config.json)")
    p.add_argument("--profile", help="AWS CLI profile name to use")
    p.add_argument("--region", help="AWS region of the buckets")
    p.add_argument("--require-kms", action="store_true", help="flag SSE-S3-only buckets (LOW)")
    p.add_argument("--json", action="store_true", help="print the JSON report instead of text")
    args = p.parse_args()

    if args.demo:
        from fake_s3 import DEMO_BUCKETS, demo_client
        s3, buckets, require_kms = demo_client(), DEMO_BUCKETS, args.require_kms
        scanned_at = "2026-12-15T09:00:00+00:00"  # fixed so sample output is reproducible
    else:
        if args.config:
            cfg = load_config_from_file(args.config)
        elif args.buckets:
            cfg = config_from_dict({"buckets": args.buckets})
        else:
            p.error("provide --demo, --buckets or --config")
        import boto3
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        s3, buckets = session.client("s3"), cfg.buckets
        require_kms = args.require_kms or cfg.require_kms
        scanned_at = None

    report = build_report(scan_buckets(s3, buckets, require_kms), scanned_at)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Subject: {format_subject(report)}\n")
        print(format_text(report))
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
