# AWS S3 Security Monitoring and Compliance Automation

A small, serverless tool that **automatically checks S3 buckets for common security misconfigurations**, builds a findings report, **emails it through SNS**, runs **on a schedule**, and **logs everything to CloudWatch**. Infrastructure is created with **Terraform**; the checking logic is **Python + boto3** running in **AWS Lambda**.

> Goal: a project you can build in a weekend and explain in 5 minutes in a Cloud/DevOps interview.

---

## 1. What it does

For every configured bucket, the Lambda function runs three read-only checks:

| Check | What is inspected | Finding | Severity |
|---|---|---|---|
| **Public access block** | `GetPublicAccessBlock` - all 4 settings (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets) | Missing config, or any setting off | **HIGH** |
| **Encryption** | `GetEncryptionConfiguration` - default server-side encryption | No default encryption | **HIGH** |
| | | SSE-S3 only, when `require_kms_encryption = true` | LOW |
| **Versioning** | `GetBucketVersioning` | Never enabled, or suspended | **MEDIUM** |
| *(access error)* | Bucket missing / access denied / wrong region | Scanner could not read the bucket | MEDIUM (status `ERROR`) |

It then produces a report with a compliance score, findings sorted by severity (each with a copy-paste fix command), and a per-bucket summary.

**Honest note about encryption:** since January 2023, AWS encrypts every new S3 bucket with SSE-S3 by default and this cannot be switched off. So a "no encryption" finding is mostly relevant for very old buckets. The more useful real-world policy is "must use KMS", which you can enable with `require_kms_encryption = true`.

## 2. Architecture

```
                  +-------------------+
   schedule       |   EventBridge     |   rate(1 day)
  -------------->  |   scheduled rule  |
                  +---------+---------+
                            | invokes
                            v
  +-------------+   +-------------------+   publishes report    +-----------+    email
  | S3 buckets  |<--|   Lambda (Python) |---------------------->|  SNS topic|---------> you
  | (read-only  |   |   boto3 checks    |                        +-----------+
  |  Get* calls)|   +---------+---------+
  +-------------+             | logs + metrics (EMF)
                              v
                  +-------------------+        +------------------------+
                  | CloudWatch Logs   |        | CloudWatch alarm:      |--> SNS (if the
                  | + custom metrics  |        | Lambda Errors >= 1     |    scanner breaks)
                  +-------------------+        +------------------------+

  IAM role (least privilege) is attached to the Lambda. No access keys anywhere.
```

Flow: EventBridge fires -> Lambda reads each bucket's settings -> builds the report -> logs it to CloudWatch -> if there are findings, publishes the report to SNS -> SNS emails you.

## 3. AWS services and why each is used

| Service | Role in this project | Why this one |
|---|---|---|
| **S3** | The thing being inspected (your buckets) | Most common source of cloud data leaks, so the best starter target for cloud security |
| **Lambda** | Runs the Python scanner | Short job once a day: no server to manage, pay per run (pennies) |
| **EventBridge** | Scheduled rule that triggers Lambda | Native, free cron/rate scheduler; no need for a server with cron |
| **SNS** | Delivers the report by email | Simple pub/sub; you could later add Slack/SMS/ticketing subscribers without code changes |
| **CloudWatch** | Lambda logs, custom metrics (EMF), and an "scanner failed" alarm | Built-in observability; the alarm stops a broken scanner looking like "no findings" |
| **IAM** | Role + policy for the Lambda | Gives the function only the exact permissions it needs |
| **Terraform** | Creates all of the above | Repeatable, reviewable, one-command teardown |

Not used on purpose: VPC, Docker, containers, databases, Config/Security Hub/GuardDuty. Those are great next steps but would hide the fundamentals.

## 4. IAM least privilege (good interview talking point)

The Lambda role (in `terraform/main.tf`) can do only this:

| Permission | Scope | Why |
|---|---|---|
| `s3:GetBucketPublicAccessBlock`, `s3:GetEncryptionConfiguration`, `s3:GetBucketVersioning` | **Only the listed buckets' ARNs** | Read-only: it can see settings but cannot read objects or change anything |
| `sns:Publish` | **Only this project's topic** | Can send the alert, nothing else |
| `logs:CreateLogStream`, `logs:PutLogEvents` | **Only this Lambda's log group** | Can write its own logs |

Also: EventBridge may invoke the function only through a `aws_lambda_permission` tied to that one rule; the scanner **cannot modify buckets** (it only suggests fix commands); no long-lived AWS access keys are stored in the source code or Terraform files. Locally, Terraform uses your configured AWS CLI/SSO credential chain; the deployed Lambda receives temporary credentials from its execution role.

## 5. Project structure

```
aws-s3-security-monitor/
├── README.md
├── src/                    # Lambda code (this folder is zipped by Terraform)
│   ├── handler.py          #   entry point: scan -> report -> log -> notify
│   ├── checks.py           #   the 3 security checks (boto3)
│   ├── report.py           #   report dict, email text, CloudWatch metrics
│   ├── config.py           #   reads settings from env vars / JSON file
│   └── models.py           #   constants + CheckResult dataclass
├── terraform/
│   ├── versions.tf         #   providers (no credentials)
│   ├── variables.tf        #   inputs with validation
│   ├── main.tf             #   SNS, logs, IAM, Lambda, EventBridge, alarm
│   ├── demo_buckets.tf     #   optional throw-away test buckets
│   ├── outputs.tf
│   └── terraform.tfvars.example
├── config/sample_config.json   # understand the settings without deploying
├── examples/               # sample report (text + JSON) and sample email
├── tests/                  # 29 pytest tests using a fake S3 client (no AWS needed)
├── scripts/run_local.py    # run offline demo or scan real buckets from your laptop
├── .github/workflows/ci.yml    # tests + terraform fmt/validate, no AWS credentials needed
├── requirements-dev.txt
└── .gitignore              # keeps state files, tfvars, secrets out of Git
```

## 6. Try it with NO AWS account (2 minutes)

Windows Command Prompt (CMD):
```cmd
python -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements-dev.txt
python scripts/run_local.py --demo
pytest
```

On macOS/Linux, activate the environment with `source .venv/bin/activate`.

Look at `config/sample_config.json` for the settings and `examples/` for sample outputs. The offline demo intentionally includes findings, so the script exits with status code `1`; that is expected and does not mean the demo crashed.

## 7. Sample output

Generated by `python scripts/run_local.py --demo` (full JSON in `examples/sample_report.json`, the email layout in `examples/sample_sns_email.txt`):

```text
Subject: [S3 Security] 2 HIGH, 3 MEDIUM finding(s) across 4 bucket(s)

AWS S3 SECURITY REPORT
============================================================
Scan time        : 2026-12-15T09:00:00+00:00
Buckets scanned  : 4
Checks           : 10 total | 5 passed | 4 failed | 1 errors
Compliance score : 50.0%
Findings         : HIGH 2 | MEDIUM 3 | LOW 0

FINDINGS (highest severity first)
------------------------------------------------------------
[HIGH] demo-public-risk-bucket - encryption (FAIL)
  Problem : No default server-side encryption configured.
  Fix     : Enable default encryption (SSE-S3 or SSE-KMS): bucket > Properties > Default encryption.

[HIGH] demo-public-risk-bucket - public_access_block (FAIL)
  Problem : Block Public Access setting(s) disabled: BlockPublicPolicy, RestrictPublicBuckets.
  Fix     : aws s3api put-public-access-block --bucket demo-public-risk-bucket --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

[MEDIUM] demo-no-versioning-bucket - versioning (FAIL)
  Problem : Versioning has never been enabled.
  Fix     : aws s3api put-bucket-versioning --bucket demo-no-versioning-bucket --versioning-configuration Status=Enabled

[MEDIUM] demo-public-risk-bucket - versioning (FAIL)
  Problem : Versioning is suspended.
  Fix     : aws s3api put-bucket-versioning --bucket demo-public-risk-bucket --versioning-configuration Status=Enabled

[MEDIUM] demo-restricted-bucket - bucket_access (ERROR)
  Problem : Access denied while reading bucket settings. Check the Lambda role policy.
  Fix     : Fix the error above so the bucket can be checked.

BUCKET SUMMARY
------------------------------------------------------------
demo-secure-bucket         COMPLIANT      3/3 checks passed
demo-no-versioning-bucket  NON_COMPLIANT  2/3 checks passed
demo-public-risk-bucket    NON_COMPLIANT  0/3 checks passed
demo-restricted-bucket     ERROR          0/1 checks passed
```

## 8. Prerequisites for deploying

1. An AWS account (a personal sandbox account is best) with a **billing budget alert** set up.
2. [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2.html) and [Terraform >= 1.5](https://developer.hashicorp.com/terraform/install).
3. Credentials configured **outside the code**, preferably IAM Identity Center (SSO) or a named profile. On Windows Command Prompt (CMD):
   ```cmd
   aws configure sso --profile s3-monitor
   set AWS_PROFILE=s3-monitor
   aws sts get-caller-identity
   ```
   In PowerShell, use `$env:AWS_PROFILE="s3-monitor"` instead of `set`.
   The identity that runs `terraform apply` needs permission to create IAM roles, Lambda, SNS, EventBridge, CloudWatch and (for demo buckets) S3. Use a dedicated IAM Identity Center permission set or IAM deployment role with only the permissions needed to create and manage this project's IAM role/policy, Lambda function, SNS topic/subscription, EventBridge rule/target/permission, CloudWatch log group/alarm, and (when enabled) the two demo S3 buckets. Avoid using the root user or granting permanent `AdministratorAccess`. For a short-lived learning account, a broad temporary sandbox permission set may be convenient, but it is not a least-privilege deployment design.
4. An email address you can access.

## 9. Deploy

Windows Command Prompt (CMD):
```cmd
cd terraform
copy terraform.tfvars.example terraform.tfvars
notepad terraform.tfvars
```

Edit `terraform.tfvars`:
- **Learning mode (recommended first):** `create_demo_buckets = true` creates one secure and one weak bucket so you see real findings.
- **Real mode:** `create_demo_buckets = false` and `buckets_to_scan = ["your-bucket"]` (buckets must be in the same region as `aws_region`).

```cmd
terraform init
terraform fmt -check
terraform validate
terraform plan
terraform apply
```
Review the plan before applying and type `yes` only if the resources and region are correct. With the current configuration, Terraform defines 10 base resources, or 16 when the two demo buckets and their four supporting configuration resources are enabled.

**Then, manually:** open your inbox and click **"Confirm subscription"** in the email from AWS Notifications. Until you do, no reports are delivered.

## 10. Test the deployment

Use the actual function name and region from `terraform output`. For the deployed example below (replace the function name and region with your Terraform outputs if different), Windows CMD commands are:
```cmd
aws lambda invoke --function-name s3-security-monitor-dev-scanner --region ap-south-1 --cli-binary-format raw-in-base64-out --payload "{\"dry_run\": true}" response.json
type response.json

aws lambda invoke --function-name s3-security-monitor-dev-scanner --region ap-south-1 response.json
type response.json

aws logs tail /aws/lambda/s3-security-monitor-dev-scanner --region ap-south-1 --since 15m
```
The first invocation is a dry run (no email); the second is a real scan and sends an email only when notification rules are met.

**Expected with Terraform demo buckets:** the secure bucket should pass all three checks. The deliberately weak bucket should produce two findings: *public_access_block* (HIGH) and *versioning* (MEDIUM). S3 applies SSE-S3 by default to new buckets, so the demo bucket does not fail the encryption check unless `require_kms_encryption = true`. The offline demo (`--demo`) uses four simulated buckets and its sample report is illustrative; its findings are not expected to match the two real Terraform-created demo buckets exactly. You should receive an email like `examples/sample_sns_email.txt` after confirming the SNS subscription.

More test ideas:

| Test | How | Expected |
|---|---|---|
| Fix a finding | Enable versioning on the insecure demo bucket in the console, re-invoke | That finding disappears |
| KMS policy | Set `require_kms_encryption = true`, apply, invoke | LOW finding for SSE-S3 buckets |
| Threshold | Set `alert_min_severity = "HIGH"` | MEDIUM-only results send no email |
| Missing bucket | Add a non-existent bucket name | `ERROR` finding "Bucket not found" (scan still completes) |
| Break the scanner | Set `SNS_TOPIC_ARN` env var to garbage in the console, invoke | Lambda error, then the `...-scanner-errors` alarm emails you |
| Schedule | In the console, EventBridge > Rules > shorten to `rate(5 minutes)` temporarily | Automatic runs appear in CloudWatch Logs |

Automated tests: `pytest` runs 29 unit tests (each check, error handling, severity sorting, notification rules, the handler with a fake SNS).

## 11. Where to see things in CloudWatch

- **Logs:** CloudWatch > Log groups > `/aws/lambda/s3-security-monitor-dev-scanner`. Each run logs "Scan started", the summary, a one-line `REPORT_JSON`, and the notification result.
- **Custom metrics:** namespace `S3SecurityMonitor` (BucketsScanned, FindingsTotal, HighSeverityFindings, ComplianceScore), created automatically from a log line in Embedded Metric Format. Graph them to show compliance over time.
- **Alarm:** `...-scanner-errors` fires if the Lambda itself fails.

## 12. Cost considerations

At one run per day with a few buckets, this should cost **roughly nothing (typically cents per month at most)**:

- **Lambda:** ~30 short runs/month at 128 MB is far below the always-free tier.
- **EventBridge scheduled rule:** no meaningful charge at this scale.
- **SNS:** the first 1,000 email deliveries per month are free.
- **CloudWatch:** a few KB of logs per run; 14-day retention keeps it tiny. One alarm and 4 custom metrics are within the usual free allowances.
- **S3 demo buckets:** empty, so effectively free.
- **Terraform state:** local file, free.

Cost traps to avoid: setting `schedule_expression` to every minute, forgetting resources after learning (run `terraform destroy`), and uploading big files to the demo buckets. Pricing and free-tier rules change and differ by account age, so check the [AWS pricing pages](https://aws.amazon.com/pricing/) and keep a budget alert.

## 13. Cleanup (destroy everything)

```cmd
cd terraform
terraform destroy
```
Review the destroy plan and type `yes` to confirm.

This removes the Lambda, role, topic and subscription, rule, log group, alarm, and the demo buckets (they use `force_destroy`). **It never touches buckets you listed in `buckets_to_scan`** because Terraform did not create them. Afterwards, check the console for leftovers (Lambda, SNS, CloudWatch Logs, S3) and delete the local `terraform.tfstate*` files if you like.

## 14. What still needs manual AWS configuration

1. **Create/choose the AWS account**, enable a billing budget alert, and set up credentials (SSO or profile) locally.
2. **Confirm the SNS email subscription** - Terraform cannot click the link for you.
3. **Provide your real bucket names** (if not using demo buckets); they must exist and be in the deployment region.
4. Make sure your deploying identity has enough permissions (see section 8).
5. *Optional, not included:* remote Terraform state (S3 + DynamoDB lock), and GitHub Actions deployment with OIDC (you already know this from your first project - good extension).

## 15. Limitations (be upfront about these in interviews)

- Checks only **three** settings; it does not analyse bucket policies/ACL contents, object-level encryption, MFA delete, access logging, lifecycle rules, or **account-level** Block Public Access.
- Buckets must be in the **same region** as the Lambda. Cross-region scanning would need per-region clients.
- It **reports but does not auto-remediate** - deliberate, to keep IAM read-only and safe.
- The bucket list is explicit (this is what makes IAM least-privilege). Discovering all buckets would need `s3:ListAllMyBuckets` on `*`.
- SNS emails are plain text and the report is not stored long-term other than in CloudWatch Logs.
- Terraform state is local; a team would use remote state.

## 16. Interview talking points

- **Problem:** misconfigured S3 buckets are a leading cause of data exposure; manual checks don't scale.
- **Why serverless:** a short daily job doesn't justify a server; pay-per-use, nothing to patch.
- **Design choices:** read-only IAM scoped to named buckets; pure-Python checks separated from AWS plumbing so they are unit-testable with a fake client; one failing bucket never aborts the scan; an alarm on the scanner itself to avoid silent failures.
- **Security:** no static credentials; role-based access; least privilege; `.gitignore` for state and tfvars.
- **Trade-offs:** explicit bucket list vs. discovery; report-only vs. auto-fix; email vs. richer integrations.
- **Extensions:** AWS Config managed rules, Security Hub, auto-remediation Lambda, Slack via SNS/HTTPS, DynamoDB/S3 report history, multi-region/multi-account, GitHub Actions + OIDC deployment.

## 17. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| No email arrives | Subscription not confirmed (check spam), or there were no findings at/above `alert_min_severity` |
| `ERROR ... Access denied` | Bucket not in `buckets_to_scan`, so the IAM policy does not cover it - add it and `terraform apply` |
| `ERROR ... different region` | Bucket region differs from `aws_region` |
| `BucketAlreadyExists` on apply | Demo bucket names include your account ID; if you changed `project_name`, pick another |
| `terraform apply` says nothing to scan | Set `buckets_to_scan` or `create_demo_buckets = true` |
| Lambda timeout | Increase `lambda_timeout_seconds` (many buckets) |
