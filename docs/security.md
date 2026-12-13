# Threat Model and Security Controls (v0.2)

## Assets and trust boundary

Protected: workload resource configuration, write credentials (remediator role), approval records
and task tokens, finding provenance, audit evidence, remediation policy, LLM prompt context.
Actors: scheduled scanner, external event producers (Security Hub / anyone who can reach the queue),
approvers, security-account administrators, the optional LLM agent.

**Critical boundary:** untrusted finding data (and anything a model says about it) must never become
authority to change a resource.

## Abuse cases

| Threat | Control (v0.2) | Residual risk |
|---|---|---|
| Forged/injected Security Hub event triggers a change | Imported findings get `origin=securityhub_cspm`, which preflight rejects; ingest Lambda's IAM role has no `states:*` or `sts:AssumeRole`; origin is immutable via DynamoDB condition | Forged findings still consume analyst attention |
| Event relabels itself as scanner evidence | `ASFF_` control prefix cannot collide with scanner IDs; update condition `origin = :origin` | None noted |
| Approval replay / double execution | Consume is a conditional write `status = APPROVED`; second executor gets `ConditionalCheckFailed` | None noted |
| Approve-then-drift (TOCTOU) | Approval bound to evidence digest; execute re-derives evidence from live state through the scanner's detection code and refuses on mismatch | Change between the live read and `PutPublicAccessBlock` (milliseconds) |
| Approver identity spoofing | Function URL `AWS_IAM`; identity read only from Lambda's verified request context; body fields ignored; the approver's `InvokeFunction` grant is URL-only (`invoked_via_function_url`) and the role carries an explicit Deny on non-URL invocation | Security-account admins with unrestricted `lambda:InvokeFunction` can invoke directly with a forged context; treat them as trusted, monitor `Invoke` data events |
| Forged requester (start a workflow claiming someone else requested it, then approve it) | Requester lives in a single-use request record that only the scanner and the SigV4 request API can write; the workflow definition never forwards input requester fields and the handler ignores them; invented or reused records end in `RemediationDenied` | Security-account admins can write DynamoDB directly; treat them as trusted |
| Self-approval through a second principal | Requester and approver are compared as AWS-asserted people (IAM user / Identity Center user / enforced session name), case-insensitively | A person with two different IAM users is two people to AWS |
| Impersonation via role session names | Approver role trust forces `sts:RoleSessionName = ${aws:username}`; unenforced role sessions are never treated as a person (403) | None noted |
| Leaked task token | Never returned by the API or logged (`include_execution_data = false`); removed from the item on consume | `states:SendTaskSuccess` has no resource-level permissions, so the token is the capability; only the approval Lambda's role holds the action |
| Confused deputy on cross-account roles | `sts:ExternalId` on both workload roles; remediator trust also requires session name `rahegate-remediate-*` | External ID is not a secret; the trust principal list is the real control |
| Over-privileged write path | Remediator role: PAB get/put + tag read on listed bucket ARNs only; only the execute role may assume it | It could set flags to `false` (no IAM condition key for flag values); alert on its CloudTrail events |
| Accidentally changing a production bucket | Account + bucket allowlists from Terraform, opt-in tag, preflight, approval, live re-check | Mistagged allowlisted bucket |
| Audit tampering | S3 Object Lock default retention; bucket policy denies `BypassGovernanceRetention`; writers have `s3:PutObject` only | GOVERNANCE: an admin can delete the bucket policy then bypass. Use COMPLIANCE mode for real retention |
| Incomplete scan treated as clean | `scan_complete=false`, `ScanErrors` metric and alarm, CLI exit code 2 | IAM blind spots for resources the role cannot list |
| Prompt injection in finding text | Agent has no AWS credentials or write tools; imported text fenced as `untrusted_external_text`; `eval-injection` measures obedience separately from authorization | The model can still give bad advice to a human |
| Agent exfiltrates secrets | Refuses to run with AWS credential env vars; minimized context with allowlisted evidence keys | Filesystem/network isolation is the operator's responsibility |
| Poison messages / DoS | Size limits, partial-batch failure, 3 receives then DLQ, DLQ depth alarm | No rate limiting on the queue |
| HTML/SQL injection (local mode) | Escaped report output; parameterized SQL | None noted |

## Gaps (v0.1 list) and status

| v0.1 gap | v0.2 status |
|---|---|
| Authenticated operator identity | **Done:** IAM-authenticated function URL, approver role allowlist |
| Separate IAM roles at runtime boundaries | **Done:** 8 per-function roles, cross-account read/write role split, agent has none |
| Redact data sent to model providers | Partial: allowlisted fields and evidence keys; imported text fenced |
| Managed transactional storage, immutable audit | **Done:** DynamoDB conditional writes, PITR; S3 Object Lock |
| Change windows, multi-party approval, rollback rehearsal | Open |
| AWS Organizations / OCSF | Partial: multi-account roles and event forwarding; OCSF not supported |
| Alarms, DLQ, tracing, cost controls | **Done:** CloudWatch alarms, X-Ray, budget; secrets scanning in CI is open |

## How this is verified

- 90 pytest tests, including the cloud pipeline against moto-emulated multi-account AWS APIs.
- The deployed Step Functions definition (`remediation.asl.json`) is executed in tests by a small ASL
  interpreter against the real handlers, so JSONPath wiring, Catch routing and retries are tested before deploy.
- Mutation testing: fourteen security behaviours were deliberately broken (single use, origin immutability,
  self-approval, signed identity, live re-check, rejection memory, reopen handling, freshness, Catch routing,
  JSONPath wiring, forged requester, reusable request records, ARN-vs-person comparison, trusted session
  names); a test fails for each.
- `terraform test` with a mocked provider asserts IAM boundaries, workflow structure and WORM audit.
- Checkov runs in CI; every exception is listed with its reason in `.checkov.yaml` or inline.
- **Verified in a real AWS account** (2026-11-03): see [case-study-s3.md](case-study-s3.md).

## Safe testing

Use accounts you own, account-level S3 Block Public Access on, an empty lab bucket with ACLs disabled,
and the $5 budget alarm. Never point allowlists at production buckets.

## v0.5 CloudTrail boundary

Local JSON is untrusted and need not come from AWS. Alerts remain separate triage-only analysis objects,
not native scanner findings or approval requests. Input is limited to 10 MB / 10,000 records; normalized
conflicts reject the batch. Only selected fields are retained (no request payloads or access keys).
The exported HTML can still expose actor/account identifiers. No event provenance or log signature
validation, persistent dedup or streamed correlation yet.
