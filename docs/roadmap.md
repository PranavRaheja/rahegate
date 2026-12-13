# Roadmap

## Release 0.5 (current)

- Offline batch CloudTrail rule evaluation, dedup, correlation, dashboard, replay benchmark.
- Next: durable event ingestion and persistent correlation, second remediation, live AI eval.

## Release 0.4 (historical)

- Full RaheGate package and deployment-name rebrand. Fresh Terraform state required.
- Five separately organized detection families, dashboard view modules, light/dark themes.
- Labeled synthetic benchmark and Evaluation view; see scalability.md.

## Release 0.3 (historical dashboard and rebrand)

- Read-only interactive dashboard; no cloud approvals exposed in the UI.
- Existing deployment resources and CLI remain compatible.

## Release 0.2 (implemented; documented live single-account sandbox validation)

- Multi-account Terraform deployment: scheduled cross-account scanner, EventBridge→SQS→Lambda ingestion,
  Step Functions approval workflow, DynamoDB conditional-write state, S3 Object Lock audit.
- IAM-authenticated approvals (function URL + approver role), per-function least privilege, single-API remediator role.
- Account-level S3 Block Public Access context; prompt-injection experiment; CI with Terraform tests and Checkov.

## Next

1. Repeat the documented S3 case study in a two-account sandbox; publish sanitized evidence.
2. Run `eval-injection --live` (fenced and `--no-fence`) and publish the measured table.
3. Auto-close findings that disappear on a complete scan; GSI on approval status.
4. Second remediation with a harder rollback story (security group ingress revoke with saved rules).


## Release 0.1 (implemented and unit/integration tested offline)

- S3 bucket PublicAccessBlock checks and one approval-gated remediation; verification after write.
- EC2/VPC world-open SSH and RDP detection, including IPv6, all-protocol and port range handling.
- RDS public-accessibility posture flag, IAM old-key age, multi-region CloudTrail metadata check.
- ASFF Security Hub CSPM event normalization with idempotent event IDs; SQS poller + Terraform SQS/DLQ/EventBridge infrastructure.
- SQLite persistence, triage, runbooks, approval records, hash-linked audit, metrics and static HTML reporting.
- Optional Deep Agents advisory integration; not externally verified against a live model.
- GitHub Actions tests and synthetic demo.

## Next: reliability and deeper coverage

| Priority | Feature | AWS service | Risk / engineering notes |
|---|---|---|---|
| P0 | Isolated live AWS integration tests | S3, EC2, IAM, RDS | Requires owned sandbox and cost alert |
| P0 | Agent isolation with explicit sandbox & tool exclusion | Deep Agents | Verify no arbitrary filesystem/exec tools accessible |
| ~~P0~~ | ~~Identity-backed approvals~~ (0.2: function URL + approver role) | IAM, Lambda | Two-person approval still open |
| P1 | Exception tracking and suppression with expiration | DynamoDB | Must not silently hide future changes |
| ~~P1~~ | ~~Remediation workflow state machine~~ (0.2) | Step Functions | |
| ~~P1~~ | ~~Lambda-hosted event ingestion~~ (0.2) | Lambda, SQS, DynamoDB | |
| P1 | Enhance Security Hub support | Security Hub (OCSF) | Schema differs from Security Hub CSPM ASFF |
| ~~P1~~ | ~~CloudWatch alerting~~ (0.2: alarms, EMF metrics, X-Ray) | CloudWatch | p50/p95 dashboards still open |
| P2 | S3 bucket policy context (account-level BPA done in 0.2) | S3 | Avoid claims of public exposure based only on bucket flags |
| P2 | IAM user MFA and policy privilege checks | IAM, Access Analyzer | Prefer managed analysis; avoid naive wildcard check |
| P2 | Public EC2 instances and NACL/route correlations | EC2, VPC | More robust exposure graph |
| P2 | Encryption/key rotation posture | KMS, EBS, RDS | Avoid unsupported automatic mutation |
| P2 | RDS snapshot public exposure, backup retention | RDS | Human approval for changes |
| P2 | Lambda function URL / resource-policy exposure | Lambda | Validate resource policies rather than only URL settings |
| P2 | GuardDuty/Inspector/Macie finding correlation | Security Hub CSPM | Correlate and deduplicate product findings |
| P3 | Organizations-wide discovery (multi-account roles done in 0.2) | Organizations, IAM | Concurrency and rate limiting |
| P3 | Advanced multi-agent investigations | Deep Agents | Tools should be narrowly scoped and read-only |
| P3 | Continuous deployments | CDK/Terraform + OIDC | Avoid standing AWS keys in CI |

## Evaluation plan

1. Ground-truth dataset with known configurations: true positive, false positive, explicit exception, AccessDenied, intermittent API failures.
2. Label reviewed findings and compute precision and false-positive rate with confidence intervals.
3. Measure baseline human triage time vs agent-assisted triage time under repeated blinded conditions; report median/p95 and quality, not invented productivity claims.
4. Run chaos scenarios: SQS duplicate/out-of-order messages, missing permissions, stale approvals, expired tags, partial remediation failure, eventual consistency.
5. Test prompt injection scenarios with hostile finding descriptions, sensitive data, misleading runbook excerpts and fabricated AWS CLI commands.
6. Report actual account scope, test size, cost, failures and limitations.
