# AWS IAM: role separation

All roles are defined in Terraform (`deploy/terraform/modules`). Nobody, including the pipeline,
holds long-lived access keys.

## Workload account

| Role | Trusted by | Permissions |
|---|---|---|
| `RaheGateScannerRole` | scanner + verify Lambda roles (+ optional operators), `sts:ExternalId` | Read-only: S3 list/location/PAB (bucket + account), EC2 SG describe, RDS describe, IAM user/key metadata, CloudTrail describe |
| `RaheGateRemediatorRole` | **only** the execute Lambda role, `sts:ExternalId`, session name `rahegate-remediate-*` | `s3:Get/PutBucketPublicAccessBlock`, `s3:GetBucketTagging` on listed bucket ARNs; `s3:GetAccountPublicAccessBlock` |
| `RaheGateEventForwarder` | EventBridge | `events:PutEvents` to the security account default bus |

## Security account (one role per Lambda)

| Function | Can | Cannot |
|---|---|---|
| scanner | assume scanner roles, write findings, write `system:scanner` request records, query approvals by finding, start the workflow | assume remediator, change approvals |
| ingest | read SQS, write findings/events | start workflows, assume any role |
| preflight | read findings | write anything except audit |
| request_approval | read findings, claim request records, create pending approval, publish SNS | decide approvals |
| request_api | record the SigV4 caller as requester, start the workflow | decide approvals, assume roles |
| approval_api | decide approvals, `SendTaskSuccess/Failure` (on `*`: these actions have no resource-level permissions) | assume roles, read findings |
| execute | consume approvals, assume remediator role | resolve findings |
| verify | assume scanner role, resolve findings | assume remediator |
| record_outcome | append audit records | everything else |

All functions: write to their own log group, `s3:PutObject` under `audit/` in the Object Lock bucket, X-Ray.

## Humans

- **Deployer:** Identity Center admin; used for `terraform apply` only.
- **Approver:** an IAM user who assumes `RaheGateApprover`. Trust is the account principal plus an
  `aws:PrincipalArn` match on `approver_principal_arns` (IAM users only, enforced by Terraform
  validation) **and** `sts:RoleSessionName = ${aws:username}`, so the session name, which becomes the
  approver's identity, is the IAM user name rather than a label the caller picked. Optional MFA.
- **Requester:** any IAM user or Identity Center session in the account (configurable) calling the
  request URL; recorded server-side and never able to approve its own request.
  The function's resource policy lets it call the URL and invoke the function **only via the URL**
  (`invoked_via_function_url`); the role itself has no Allow statements and an explicit Deny on
  non-URL `lambda:InvokeFunction`.

## Local CLI (offline / single-account mode)

`docs/iam-scanner-policy.json` and `docs/iam-s3-remediator-policy.example.json` remain for running
`scan-aws` / `remediate` from a laptop. For cross-account local scans:
`rahegate scan-aws --profile <you> --role-arn <workload_scanner_role_arn> --external-id <id>`
(add your principal to `operator_principal_arns` first).

## Model security

Run the LLM agent without AWS credentials (it refuses to start if credential env vars are present),
ideally in a separate container with network egress limited to the model provider.
