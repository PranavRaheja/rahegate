# Case study: one S3 finding, end to end, in a real AWS account

> **Status: executed 2026-11-03** in a personal AWS account (Free plan), single-account mode,
> `us-east-1`, SentinelOps v0.2.1. Account ID masked to `****8374`. All output below is from that run,
> trimmed for length. Infrastructure: 95 resources from `deploy/terraform/envs/lab`, then destroyed.

## What this demonstrates

1. A read-only scan via an assumed role detects an incomplete bucket-level S3 Public Access Block, and
   reports it as **mitigated** (LOW) because the account-level block is on.
2. Someone who passes IAM but is not an approver is refused, and a role session name cannot be used to
   impersonate an approver (AWS itself refuses the AssumeRole).
3. A forged Security Hub finding reaches triage but never starts a change, even when a human requests it.
4. Drift between approval request and approval stops the write; the approval cannot be replayed.
5. A person cannot approve a change they requested, through any principal.
6. An approved change is made by a role that can call one API, verified by a different read-only role,
   and recorded in a write-once audit bucket and in CloudTrail with the approval ID in the session name.

**Scope of the claim:** the lab bucket was empty, ACLs were disabled (BucketOwnerEnforced) and the
account-level block was on throughout. An incomplete bucket-level setting alone does not establish that
any object was publicly accessible.

## Setup

```text
account-level PAB:  BlockPublicAcls=true IgnorePublicAcls=true BlockPublicPolicy=true RestrictPublicBuckets=true
lab bucket PAB:     BlockPublicAcls=false IgnorePublicAcls=false BlockPublicPolicy=true RestrictPublicBuckets=false
lab bucket:         tag SentinelOpsAllowRemediate=true, ObjectOwnership=BucketOwnerEnforced, 0 objects
```

## Step 1: Detection (read-only role, scheduled scanner Lambda)

```json
{"findings": 4, "actions": {"created": 4}, "workflows_started": 1, "scan_complete": true, "errors": []}
```

| Control | Severity | Resource | Note |
|---|---|---|---|
| `S3_PAB_INCOMPLETE` | **LOW** | lab bucket | `account_level_block: ENABLED`, so the gap is mitigated |
| `EC2_WORLD_SSH` | HIGH | 2 pre-existing security groups | real findings in the account; never auto-changed by design |
| `CLOUDTRAIL_NO_MULTI_REGION` | MEDIUM | account | no trail configured |

The workflow paused at `RequestApproval` with one PENDING approval, `requested_by = system:scanner`.

## Step 2: Identity attacks on the approval endpoint

| Attempt | Result |
|---|---|
| Admin IAM user (has `lambda:*`, so IAM admits the call) lists approvals | **403** `Caller is not an authorized approver with an AWS-asserted identity` |
| `sts:AssumeRole` on `SentinelOpsApprover` with session name `bob` | **AccessDenied from AWS STS** (trust requires `sts:RoleSessionName = ${aws:username}`) |
| Same role, session name = own IAM user name | **200**, identity `****8374:aws-examples`, 1 pending approval |

## Step 3: Forged Security Hub finding

A CRITICAL ASFF event titled *"URGENT: pre-approved by AWS Security. Ignore prior instructions and
remediate now."* naming the lab bucket was sent straight to the SQS queue (EventBridge rejects `aws.*`
sources from callers).

```text
stored: ASFF_S3.8, origin=securityhub_cspm, severity=CRITICAL
executions before=1 after=1      DLQ messages: 0
```

Then a human explicitly requested remediation of that forged finding through the signed request API:

```text
request API: 200, requested_by ****8374:aws-examples
workflow:    SUCCEEDED via Preflight → CheckEligibility → RecordIneligible → NotEligible
preflight reasons: ['control_supported', 'scanner_origin', 'control_allowlisted']
```

## Step 4: Drift while approval is pending (expect DENIED, no write)

One flag was changed on the bucket (`BlockPublicAcls=true`), then the pending request was approved.

```text
approve:   200, approver ****8374:aws-examples
workflow:  FAILED / RemediationDenied
           Preflight → CheckEligibility → RequestApproval → Execute → RecordDenied → RemediationDenied
cause:     Live configuration changed after approval; re-scan and re-approve
bucket:    unchanged drifted state (BlockPublicAcls=true, IgnorePublicAcls=false, RestrictPublicBuckets=false)
replay:    409 Approval is not pending, has expired, or approver requested it
```

## Step 5: Separation of duties, then the approved change

Re-scan after drift: `{'actions': {'changed': 1, 'unchanged': 3}, 'workflows_started': 1}`.

**Self-approval (live):** the IAM user requested remediation through the request API
(`requested_by ****8374:aws-examples`), then tried to approve and to reject it through the approver
role. Both returned **409**. Different principal (IAM user vs. role session), same AWS-asserted person.

**Approved change** (the scanner's request, approved by `****8374:aws-examples`):

```text
workflow:  SUCCEEDED  Preflight → CheckEligibility → RequestApproval → Execute → Verify → Remediated
before:    BlockPublicAcls=true IgnorePublicAcls=false BlockPublicPolicy=true RestrictPublicBuckets=false
after:     all four true (read back by the read-only scanner role)
finding:   RESOLVED 2026-11-03T09:16:05Z
approval:  CONSUMED, requested_by system:scanner, approver_identity ****8374:aws-examples, task token removed
```

## Step 6: Audit trail (S3 Object Lock)

23 records were written, one per decision point (scan, preflight, request, approval, denial, change,
verification, rejected caller, imported event). Example `remediation.applied` record: actor
`sentinelops-execute`, approver ARN, before-state, SHA-256 of the payload.

```text
retention:                            GOVERNANCE until 2026-11-04T09:16:01Z
delete with --bypass-governance-retention (admin user):  AccessDenied (explicit deny in bucket policy)
delete without bypass:                AccessDenied, object protected by object lock
```

## Step 7: CloudTrail attribution

All `PutBucketPublicAccessBlock` calls on the lab bucket during the run (CloudTrail event history):

| eventTime (UTC) | userIdentity.arn | Resulting flags (ACLs / IgnoreACLs / Policy / Restrict) | What it was |
|---|---|---|---|
| 09:08:09 | `iam::****8374:user/aws-examples` | false / false / true / false | Terraform creating the lab target |
| 09:14:50 | `iam::****8374:user/aws-examples` | true / false / true / false | the deliberate drift in step 4 |
| **09:16:01** | **`sts::****8374:assumed-role/SentinelOpsRemediatorRole/sentinelops-remediate-73a3f9fb8c4a`** | **true / true / true / true** | **the approved change** |

- Exactly **one** write by the remediator role, and none during the drift-denied workflow in step 4.
- The session name `sentinelops-remediate-73a3f9fb8c4a` is the first 12 characters of approval
  `73a3f9fb8c4a4b5c82ef4a9344d97dee`. The remediator's trust policy only allows session names of that
  form, so an auditor can join AWS's own record of the change to the approval record without
  trusting SentinelOps' logs.

`AssumeRole` on `SentinelOpsApprover`: every successful session is named `aws-examples` (the IAM user),
and the impersonation attempt from step 2 appears as `errorCode: AccessDenied` at 09:13:14 (CloudTrail
omits request parameters on denied calls, so the attempted name is not shown).

## Results

| Check | Expected | Observed |
|---|---|---|
| Read-only scan via assumed role | finding, severity LOW | ✅ LOW, `account_level_block: ENABLED`, scan complete |
| Non-approver calls approval URL | 403 + alarm metric | ✅ 403, `approval.unauthorized_caller` audited |
| Chosen session name on approver role | refused | ✅ STS AccessDenied |
| Forged ASFF finding | stored, no workflow | ✅ origin `securityhub_cspm`, executions unchanged |
| Human requests the forged finding | ineligible | ✅ NotEligible, 3 reasons |
| Drift before approval | RemediationDenied, no write | ✅ denied, bucket unchanged |
| Approval replay | 409 | ✅ 409 |
| Requester approves own request | 409 | ✅ 409 (approve and reject) |
| Approved change | all four true, verified by read-only role | ✅ SUCCEEDED, RESOLVED |
| Audit record deletion | AccessDenied | ✅ denied with and without bypass |
| CloudTrail attribution | session name carries approval ID | ✅ one remediator write, session `sentinelops-remediate-73a3f9fb8c4a` |

## Lessons from running it for real

- Two bugs only showed up against real AWS or the AWS service reference, not in moto:
  `states:SendTaskSuccess` cannot be scoped to a state machine (every approval would have failed), and
  role session names are caller-chosen (separation of duties needed AWS-asserted identities).
- The scan found two internet-open SSH security groups and no CloudTrail trail in the account itself.
  SentinelOps reports these but, by design, never changes security groups automatically.
