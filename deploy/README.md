# Deploying RaheGate to an AWS sandbox

This deploys the multi-account pipeline described in [docs/architecture.md](../docs/architecture.md)
into accounts **you own**. Two accounts are recommended; one account also works.

Use a fresh Terraform state for RaheGate. Do not apply this configuration over state from an earlier release with different AWS resource identifiers.

| Account | Profile | Contains |
|---|---|---|
| Security tooling | `rahegate-security` | Lambdas, Step Functions, DynamoDB, SQS, Object Lock audit bucket, approver role |
| Workload (scanned) | `rahegate-workload` | `RaheGateScannerRole` (read-only), `RaheGateRemediatorRole` (one API), the lab bucket |

**Expected cost:** under $1/month at lab volume (Lambda, Step Functions, DynamoDB and SQS stay in the
free tier; ~14 CloudWatch alarms cost about $0.10 each beyond the free 10). A $5 budget alarm is
created when you set `notification_email`. Enabling Security Hub CSPM starts a 30-day free trial.
Check Cost Explorer after a day.

## 0. Prerequisites

- AWS Organizations with two member accounts (free), or one account.
- IAM Identity Center user with an admin permission set in both accounts, used **only to deploy**.
- AWS CLI v2, Terraform ≥ 1.7, Python ≥ 3.11.

```bash
aws configure sso --profile rahegate-security
aws configure sso --profile rahegate-workload
aws sts get-caller-identity --profile rahegate-security
aws sts get-caller-identity --profile rahegate-workload
```

## 1. Turn on the account-level S3 Block Public Access in the workload account

This is the lab's safety net: the bucket-level settings are deliberately incomplete, so the account
setting must guarantee nothing can be public. (The scanner also reports `S3_ACCOUNT_PAB_INCOMPLETE` if it is off.)

```bash
WL=$(aws sts get-caller-identity --profile rahegate-workload --query Account --output text)
aws s3control put-public-access-block --account-id "$WL" --profile rahegate-workload \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3control get-public-access-block --account-id "$WL" --profile rahegate-workload
```

## 2. Configure and apply

Approvers are **IAM users** (`approver_principal_arns`). The approver role forces the session name to
equal the IAM user name, so an approval is attributed to a person AWS vouches for. Single-account labs
can set `security_profile = workload_profile = "default"`.

```bash
aws sts get-caller-identity --query Arn --output text   # use this IAM user ARN as the approver
```

```bash
cd deploy/terraform/envs/lab
cp terraform.tfvars.example terraform.tfvars   # edit: profiles, approver ARN, email
terraform init
terraform plan -out lab.plan
terraform apply lab.plan
```

Confirm the SNS subscription email (approval requests and alarms arrive there).

## 3. Approver profile (separate identity from the deployer)

Add to `~/.aws/config`, using `terraform output -raw approver_role_arn`:

```ini
[profile rahegate-approver]
source_profile    = rahegate-security
role_arn          = arn:aws:iam::<SECURITY_ACCOUNT>:role/RaheGateApprover
role_session_name = <your IAM user name>   # must match, or AssumeRole is denied
```

```bash
export RAHEGATE_APPROVAL_URL=$(terraform output -raw approval_url)
export RAHEGATE_APPROVER_PROFILE=rahegate-approver
export RAHEGATE_REQUEST_URL=$(terraform output -raw request_url)
```

## 4. Run it

```bash
aws lambda invoke --profile rahegate-security \
  --function-name "$(terraform output -raw scanner_function_name)" /tmp/scan.json && cat /tmp/scan.json
rahegate cloud-pending
rahegate cloud-approve --approval-id <ID> --reason "Empty lab bucket; verified account-level block is on"
```

If a request expires, the next scan asks again. After a rejection it does not, until the evidence
changes. To request manually (recorded as you, so a *different* person must approve):

```bash
rahegate cloud-request --finding-id <FINDING_ID> --profile <your requester profile>
```

Follow [docs/case-study-s3.md](../docs/case-study-s3.md) to run the negative tests and capture evidence.

## 5. Tear down

```bash
terraform destroy
```

Audit records are under Object Lock (GOVERNANCE, 1 day by default) and the bucket policy denies
`s3:BypassGovernanceRetention` to everyone. `destroy` therefore fails on the audit bucket until the
records expire. Either wait 24 hours and run `destroy` again, or set `audit_break_glass_arns` to your
admin role, apply, then destroy. With `audit_retention_mode = "COMPLIANCE"` not even the root user can
delete records early. That is the point, so keep retention short in a lab.

Afterwards, confirm nothing remains: `aws resourcegroupstaggingapi get-resources --tag-filters Key=Project,Values=RaheGate`
in both accounts.

## Implementation notes

- Security Hub CSPM **ASFF** is supported; enhanced Security Hub **OCSF** (`Findings Imported V2`) is not.
- In two-account mode, the workload account forwards Security Hub events to the security account's
  default event bus (`RaheGateEventForwarder`); the bus policy accepts only the listed accounts.
- EventBridge rejects `PutEvents` with an `aws.*` source, so forged-event tests are sent straight to SQS.
- Terraform state contains account IDs and the external ID. Keep it out of Git (it is git-ignored);
  use an encrypted S3 backend for anything longer-lived than a lab.
