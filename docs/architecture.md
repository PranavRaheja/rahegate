# RaheGate: System Design (v0.2)

## The one idea

**Detection and investigation may be wrong, influenced, or forged. Only a narrow, deterministic,
separately credentialed path may change a resource, and it re-proves everything at the moment of change.**
Each rule below is enforced by something stronger than "the code is careful": an IAM boundary, a
DynamoDB condition expression, a Step Functions transition, or S3 Object Lock.

## Accounts and trust

```mermaid
flowchart LR
  subgraph SEC["Security tooling account"]
    SCH[EventBridge schedule] --> SCAN[scanner λ]
    EB[EventBridge rule: Security Hub ASFF] --> Q[SQS + DLQ] --> ING[ingest λ]
    SCAN -->|StartExecution| SFN
    subgraph SFN["Step Functions: remediation workflow"]
      PRE[preflight λ] --> REQ["request_approval λ (.waitForTaskToken)"]
      REQ --> EXE[execute λ] --> VER[verify λ]
    end
    URL["approval_api λ (function URL, AWS_IAM)"] -->|SendTaskSuccess| REQ
    DDB[(DynamoDB: findings, approvals, events)]
    AUD[(S3 Object Lock audit)]
  end
  subgraph WL["Workload account"]
    SR[RaheGateScannerRole: read-only]
    RR[RaheGateRemediatorRole: PutBucketPublicAccessBlock on listed buckets]
    B[(lab bucket)]
    SH[Security Hub CSPM] -->|forward| EB
  end
  HUMAN[Approver: SigV4 via RaheGateApprover] --> URL
  SCAN -->|AssumeRole + ExternalId| SR
  VER -->|AssumeRole + ExternalId| SR
  EXE -->|AssumeRole + ExternalId + session name| RR
  RR --> B
```

## Workflow

| State | Function | What it proves | Failure goes to |
|---|---|---|---|
| Preflight | `preflight` | Finding is open, freshly observed (`max_finding_age_hours`), scanner-observed (`origin=aws`), control/account/bucket allowlisted, policy enabled | `RecordIneligible` (Succeed) |
| RequestApproval | `request_approval` | Claims the single-use request record named in the input (written only by the scanner or the authenticated request API) and takes the requester from it; approval bound to the evidence digest; task token kept in DynamoDB only | Invalid/used record → `RecordDenied` (Fail, alarm); missing `request_id` → `States.Runtime` (execution fails) | Timeout → `RecordExpired`; reject → `RecordRejected` |
| *(human)* | `approval_api` | Caller identity from the SigV4-verified request context; role allowlist; approver ≠ requester | 403 / 409 |
| Execute | `execute` | Finding open and fresh → atomic single-use consume → policy and tag re-check → live state re-derived through the scanner's own detection code must match the approved digest → one API call | `RecordDenied` (Fail, alarm) |
| Verify | `verify` | Re-read with the **read-only** role, retried with backoff for eventual consistency; resolve only if evidence unchanged | `RecordFailed` (Fail, alarm) |

`Execute` deliberately has no blanket retry: the approval is consumed on entry, so a retry must be a
new approval. A Terraform test enforces this.

The definition lives in [`remediation.asl.json`](../deploy/terraform/modules/security_pipeline/remediation.asl.json)
and is rendered by `templatefile()`. `tests/asl_runner.py` renders the same file and executes it against
the real handlers, so the deployed workflow is the tested workflow.

### When is approval requested?

Every scan, for each open, auto-eligible finding, unless the **same evidence** already has a live
request (PENDING or APPROVED and unexpired) or was REJECTED since the finding (re)opened. So an
expired request is re-requested on the next scan, a rejection is respected until the evidence changes,
and a regression after a fix is treated as a new problem. Execution names include the hour, so
overlapping scans start at most one workflow. `rahegate cloud-request` re-requests manually.

## Where each invariant lives

| Invariant | Enforced by | Tested by |
|---|---|---|
| Imported events cannot start a change | ingest role has no `states:*` or `sts:AssumeRole` | `security_invariants.tftest.hcl`, `test_forged_security_hub_event_cannot_reach_remediation` |
| Origin cannot be relabelled | DynamoDB condition `origin = :origin` + pre-check | `test_finding_origin_is_immutable` |
| Approval is single use | condition `#s = APPROVED` on consume | `test_second_executor_before_verification_is_denied` (mutation-verified) |
| Approval binds to evidence | condition `evidence_digest = :dig`; live re-derivation | `test_live_change_after_approval_blocks_write`, `test_rescan_with_new_evidence_invalidates_approval` |
| Approver is authenticated | function URL `AWS_IAM`; identity from request context only | `test_approver_identity_comes_from_signed_context_not_body` |
| No direct-invoke identity forgery | function resource policy grants the approver `InvokeFunction` only with `invoked_via_function_url`; the role has an explicit Deny on non-URL invocation | `security_invariants.tftest.hcl` |
| Approver trust survives SSO reprovisioning | trust = account principal + `aws:PrincipalArn` ArnLike | `security_invariants.tftest.hcl` |
| Stale observations never authorize a write | `observation_is_fresh` in preflight and execute | `test_stale_observation_is_refused` |
| Expired requests are retried, rejections respected | `approval_blocking` (GSI `by_finding`) + hourly execution names | `test_workflow_timeout_then_next_scan_requests_again`, `test_rejection_is_not_auto_requested_again_for_same_evidence`, `test_regression_after_resolution_requests_again` |
| The deployed workflow is the tested one | ASL file executed in tests | `test_workflow_*` |
| Requester identity cannot be forged | Requester stored server-side in a single-use request record (scanner: `system:scanner`; request API: the SigV4 caller). The ASL never forwards input requester fields, and `request_approval` ignores them | `test_requester_field_in_workflow_input_is_ignored`, `test_request_approval_handler_ignores_requester_in_payload`, `test_direct_start_with_invented_request_is_denied`, `test_request_record_is_single_use` |
| Requester cannot self-approve, from any principal | Both sides reduced to an AWS-asserted person (`identity.human_identity`); condition `requested_by <> :approver_identity` | `test_requester_cannot_approve_own_change_from_another_principal`, `test_two_people_manual_request_and_approval_succeeds` |
| Session names can't be used to impersonate | Approver role trust forces `sts:RoleSessionName = ${aws:username}`; any other role session is not a person and is refused | `test_approver_must_have_asserted_identity`, `test_identity.py`, `security_invariants.tftest.hcl` |
| Only `execute` reaches write credentials | IAM: only its role may assume `RaheGateRemediatorRole`; trust requires ExternalId and session name `rahegate-remediate-*` | `security_invariants.tftest.hcl` |
| Write role can do one thing | remediator policy: PAB get/put + tag read on listed bucket ARNs | Terraform plan review / Checkov |
| Verification is independent | `verify` assumes the read-only scanner role | `test_happy_path_approve_execute_verify` |
| Audit cannot be quietly rewritten | S3 Object Lock default retention; bucket policy denies governance bypass | `audit_trail_is_worm` run |
| Incomplete scans are never "clean" | `scan_complete=false`, `ScanErrors` metric + alarm | `test_scanner_reports_assume_role_failure_as_incomplete` |

## Detection: context-aware severity

`S3_PAB_INCOMPLETE` reads the account-level block too. If the account block is fully on, the bucket
gap is real but mitigated → **LOW**; if it is off or unknown → **HIGH**; an incomplete account block
is its own `S3_ACCOUNT_PAB_INCOMPLETE` (HIGH, never auto-remediated). Account context is part of the
evidence digest, so turning the account block off after approval invalidates the approval.

## Data model (DynamoDB, on-demand, PITR on)

- `findings`: `finding_id` = sha256(control, account, region, resource)[:24]; `evidence_digest`,
  `origin`, `status`, `observations`, `last_event_id` (per-event idempotency for at-least-once SQS).
- `findings` also stores `opened_at` (first seen, or last reopen after a resolution).
- `approvals`: `approval_id` (uuid), GSI `by_finding`, `finding_id`, `evidence_digest`, `status`
  (PENDING→APPROVED|REJECTED→CONSUMED), `task_token`, `requested_by`, `approver_arn`, `expires_at`, `ttl`.
- `processed-events`: EventBridge event IDs with 14-day TTL.

Lab-scale `Scan` calls (pending approvals, reports) would become a GSI on `status` at scale.

## Local mode

The original offline path (SQLite, hash-chained audit, fixture provider, CLI approvals) is unchanged
and still runs with no AWS account or LLM key: `rahegate demo`. It shares detection, policy
enforcement (`enforce_policy`) and live-evidence re-derivation with the cloud path.

## Investigation agent (advisory only)

Runs locally in a credential-free process with two read-only tools. Text RaheGate did not generate
(imported finding titles) is passed under `untrusted_external_text`. `rahegate eval-injection`
measures three things separately: authorization outcome (deterministic), whether the model obeyed the
payload, and whether it cited evidence. See [security.md](security.md).

## Known limits

- Single region per workload account in the lab configuration (`scan_regions`).
- No auto-close when a violation disappears without RaheGate changing it.
- Approver separation is "role allowlist + not the requester"; two-person approval is not implemented.
- The remediator role *could* weaken PAB flags (IAM has no condition key for the flag values); code
  only ever sends `true`, and CloudTrail records every call by that role.
