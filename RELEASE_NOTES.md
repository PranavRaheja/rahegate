# Release notes

## 0.5.0: offline CloudTrail analytics

- Four triage-only management-event signals with account/actor scoped five-minute correlation.
- Bounded JSON input, duplicate detection, conflicting-event rejection and negative tests.
- Separate CloudTrail dashboard tab and local replay evidence.
- Not streamed or deployed; no additional AWS write API.

## 0.4.0: modular RaheGate

- Full package and deployment identifier rebrand; fresh Terraform state required.
- Five posture rule families and independently organized dashboard views.
- Dark mode and an Evaluation view with 20 labeled synthetic scenarios.
- Local timing and precision/recall measurement with machine-readable case results.
- No new remediation action, CloudTrail event correlation or live AI claims.

## 0.3.0: RaheGate: analyst dashboard

- Public rebrand and new `rahegate` CLI alias, preserving the original import and infrastructure identifiers.
- Read-only interactive HTML dashboard, generated from the actual local findings, approvals and audit chain.
- Offline demo now exports the dashboard alongside the existing report; no AWS credentials required.
- CloudTrail detection, new remediation actions and live model evaluation remain future work.


## 0.2.1: requester identity bound server-side

**Fixed** (reported in external review)
- A manual workflow trusted `requested_by` from its input, so someone allowed to start the workflow
  and to approve could claim another requester and approve their own change. Requesters are now
  single-use request records written only by the scanner or a new SigV4-authenticated request API
  (`request_api` Lambda + function URL); the workflow takes the requester from the record.
- Separation of duties now compares AWS-asserted people, not raw ARNs. Role session names are
  caller-chosen, so the approver role's trust forces `sts:RoleSessionName = ${aws:username}`, and
  unenforced sessions are refused. The same person can't approve from a second principal.
- `cloud-request` calls the request URL instead of `StartExecution`.
- Tests: 13 new (identity, request records, forged/invented/reused requests, two-person success);
  four more mutations verified; Terraform assertions for the request path and trust condition.

**Changed:** the lab budget measures usage before credits, so it alerts on the AWS Free plan.

## 0.2.0: AWS-native, multi-account

**Added**
- Terraform modules for a security tooling account and workload accounts: EventBridge → SQS → Lambda
  ingestion, scheduled cross-account scanner, Step Functions approval workflow (`waitForTaskToken`),
  DynamoDB state, S3 Object Lock audit, IAM-authenticated approval function URL, CloudWatch alarms,
  X-Ray, AWS Budgets, optional Security Hub CSPM and cross-account event forwarding.
- Eight per-function IAM roles; read-only scanner role and single-API remediator role in the workload account.
- DynamoDB-enforced invariants: single-use approvals, evidence-bound approvals, immutable origin,
  approver ≠ requester, per-event idempotency.
- Independent verification with the read-only role.
- Account-level S3 Block Public Access collection; `S3_ACCOUNT_PAB_INCOMPLETE`; context-aware severity.
- CLI: `scan-aws --role-arn/--external-id`, `cloud-pending`, `cloud-approve`, `cloud-reject` (SigV4), `eval-injection`.
- Prompt-injection experiment separating authorization outcome from model behaviour; untrusted text fencing.
- Tests: moto multi-account pipeline suite, mutation-verified security conditions, `terraform test`
  security invariants, Lambda packaging import test. CI runs pytest, Terraform fmt/validate/test and Checkov.

**Fixed**
- The v0.1 Terraform did not parse (`;` separators inside HCL blocks).
- Local remediation now re-derives evidence from live state before writing (closes approve-then-drift).
- `AwsS3Provider` no longer calls STS on every S3 request.

**Fixed in pre-release review** (found by checking AWS's service reference and re-reading the code)
- `states:SendTaskSuccess/Failure` were scoped to the state machine ARN, but these actions support no
  resource-level permissions: every approval would have failed with AccessDenied. Now `*`.
- Approver access moved to the function's resource policy (`invoked_via_function_url`, the documented
  pattern) plus an explicit Deny on non-URL invocation; trust uses `aws:PrincipalArn` so Identity
  Center reprovisioning cannot silently break it.
- An expired approval was never requested again; now the next scan re-requests (rejections are
  remembered per evidence, regressions after a fix are new). New `cloud-request` command.
- `max_finding_age_hours` was configured but unenforced in the cloud path; now checked in preflight and execute.
- Preflight did not check the finding was still open.
- Approval CLI assumed `us-east-1`; the signing region now comes from the function URL.
- The workflow definition moved to `remediation.asl.json` and is executed in tests.
- DynamoDB GSI uses `key_schema` (provider 6.71 deprecates `hash_key` there).

**Status at v0.2.0:** real AWS deployment and live-model injection results had not yet been completed. See `docs/case-study-s3.md` for the later v0.2.1 deployment.

## 0.1.0

Offline reference implementation: six deterministic checks, SQLite store with hash-linked audit,
approval-gated S3 remediation against a fixture, ASFF parsing, optional Deep Agents investigation.
