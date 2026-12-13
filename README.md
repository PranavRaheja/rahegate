# RaheGate

**Multi-account AWS security detection with approval-gated, independently verified remediation.
Findings and AI analysis can inform a change but can never authorize one.**

> **Status (v0.5.0):** Local CloudTrail triage, a read-only analyst dashboard and approval-gated S3 remediation.
> The core pipeline was deployed and tested in a personal AWS sandbox on 2026-11-03 under its earlier name, SentinelOps v0.2.1; see the [case study](docs/case-study-s3.md). RaheGate v0.5.0 has not yet been deployed. Live AI model behavior remains unmeasured.

## Why this exists

Auto-remediation fails in two ways: it changes things it shouldn't (a forged alert, a stale approval,
a hallucinating agent), or it reports fixes it can't prove. RaheGate puts the decision to change a
resource behind boundaries that don't depend on the detection or the AI being right:

- **Provenance:** imported Security Hub findings are triage-only. The ingest function has no IAM permission to start a workflow.
- **Evidence-bound, single-use approvals:** enforced by DynamoDB conditional writes, not application `if` statements.
- **Authenticated, independent people:** requester and approver identities come from SigV4 (Lambda function URLs, `AWS_IAM`), are reduced to names AWS asserts (IAM user, Identity Center user, or a session name the trust policy forces), and must differ. Neither is ever read from a request body or workflow input.
- **Re-proof at the moment of change:** live state is re-derived with the scanner's own detection code and must match what was approved.
- **One write API:** a cross-account role that can only call `PutBucketPublicAccessBlock` on listed buckets, assumable only by one function.
- **Independent verification:** a *different*, read-only role confirms the result.
- **Write-once audit:** S3 Object Lock, plus CloudTrail session names that carry the approval ID.

## Why not AWS Config + SSM Automation?

AWS Config and SSM Automation already cover many standard detection and remediation
use cases. SSM also supports manual approval through `aws:approve`.

RaheGate explores a different problem: enforcing authorization independently of
the system that produces a finding or recommends a change.

- Approvals are bound to specific evidence and consumed atomically.
- Live resource state is checked again immediately before remediation.
- Imported findings and AI recommendations cannot authorize changes.
- Separate IAM roles execute and independently verify the remediation.
- Approval records can be correlated with CloudTrail and Object Lock audit records.

These guarantees can also be implemented using custom AWS-native automation.
RaheGate is a reference implementation of that security model, not a replacement
for AWS Config or Systems Manager.

References:
[AWS Config remediation](https://docs.aws.amazon.com/config/latest/developerguide/setup-autoremediation.html) |
[SSM Automation approvals](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-approve.html)

## Architecture

```mermaid
flowchart LR
  subgraph SEC[Security tooling account]
    SCAN[scanner λ] -->|StartExecution| WF
    EB[EventBridge: Security Hub ASFF] --> Q[SQS + DLQ] --> ING[ingest λ<br/>no states:*, no AssumeRole]
    subgraph WF[Step Functions]
      P[preflight] --> R[request approval<br/>waitForTaskToken] --> X[execute] --> V[verify]
    end
    API[approval λ<br/>function URL, AWS_IAM] -->|SendTaskSuccess| R
    DB[(DynamoDB<br/>conditional writes)]
    AUD[(S3 Object Lock<br/>audit)]
  end
  subgraph WL[Workload account]
    RO[ScannerRole<br/>read-only]
    RW[RemediatorRole<br/>1 API, listed buckets]
  end
  H[Approver<br/>SigV4] --> API
  SCAN -->|AssumeRole + ExternalId| RO
  V -->|AssumeRole| RO
  X -->|AssumeRole + session=approval id| RW
```

Full design, invariants and where each is enforced: [docs/architecture.md](docs/architecture.md) ·
Threat model: [docs/security.md](docs/security.md) · IAM: [docs/iam-permissions.md](docs/iam-permissions.md)

## Run it in 60 seconds (no AWS account, no API key)

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -e '.[dev]'
rahegate demo --out artifacts/demo               # offline pipeline + interactive dashboard
open artifacts/demo/dashboard.html               # macOS; or open in any browser
python -m pytest                                 # includes dashboard security + moto pipeline tests
rahegate eval-injection                         # prompt-injection experiment (authorization half)
rahegate analyze-cloudtrail --file fixtures/cloudtrail_demo.json
rahegate benchmark-cloudtrail --copies 100
```

## Documentation

- [Threat model](docs/security.md): trust boundaries and residual risks.
- [Roadmap](docs/roadmap.md): implemented vs planned capabilities.

## Offline CloudTrail analysis (v0.5)

CloudTrail JSON records are normalized, deduplicated by receiving account and event ID, sorted by
event time, and evaluated for four signals: successful root management API calls, selected sensitive
IAM policy changes, StopLogging/DeleteTrail success, and repeated IAM access denials within five minutes.
The 14-record synthetic fixture produces 13 unique events and four expected alert groups; replaying
100 copies tests 1,400 records and matches 400 alert groups. These are local synthetic results, not
live streaming SIEM throughput or broad real-world accuracy. CloudTrail output is triage-only and
cannot request or execute remediation.

![CloudTrail analysis](docs/images/cloudtrail.png)

Analyze the fixture or an authorized, sanitized CloudTrail Records file:

```bash
rahegate analyze-cloudtrail --file fixtures/cloudtrail_demo.json
rahegate benchmark-cloudtrail --copies 100
rahegate dashboard --db artifacts/demo/rahegate.db --cloudtrail-file fixtures/cloudtrail_demo.json --output artifacts/analyst.html
```

Raw real logs and dashboard exports may contain sensitive identifiers. Do not publicly publish them.
Only the demo automatically attaches the labeled fixture evaluation. No CloudTrail AWS producer or
durable event correlation is deployed in this release.

## Analyst dashboard

![RaheGate dashboard preview](docs/images/dashboard.png)

Run `make dashboard` from the repository root (Python 3.11+), then open
`artifacts/demo/dashboard.html`. No server, AWS credentials, paid API, or JavaScript dependencies
are needed. The viewer uses a consistent read-only SQLite snapshot and runs entirely locally.

- Overview: measured finding counts, severity distribution, remediation outcomes and audit integrity.
- Findings: filter and search by severity, state, account, resource or rule. Open evidence, deterministic
  triage, remediation proposals and related audit records.
- Remediation: inspect recorded local approvals and execution evidence; no write or approve action.
- Audit trail: inspect and search recorded events, payloads and hashes.
- CloudTrail: view four triage signal families, event IDs and duplicate/invalid counts.
- Evaluation: compare 20 labeled posture scenarios and measure precision, recall and local detector latency.
- Light/dark mode, with preference storage when available.

![Dark mode](docs/images/dark.png)

Run `rahegate benchmark --runs 30 --out artifacts/benchmark.json` for standalone evidence.
See [scalability and evidence roadmap](docs/scalability.md) for module boundaries and deployment options.

Export another existing local database with `rahegate dashboard --db rahegate.db --output artifacts/dashboard.html`.
The exported file contains the actual evidence and approval records; treat it as sensitive if you use real data.
The demo is explicitly synthetic. The UI performs no network requests or AWS mutations.

Optional browser regression test (Node/Playwright installed separately; not needed to use the dashboard):

```bash
npm install --no-save --no-package-lock playwright
npx playwright install chromium
make dashboard
node scripts/check_dashboard.cjs
```

## Deploy to your own sandbox

A dedicated AWS sandbox (one or two accounts); review billing and budget settings before deployment:
[deploy/README.md](deploy/README.md).

## Detection coverage

| Control | Data | Severity | Automatic action? |
|---|---|---|---|
| `S3_PAB_INCOMPLETE` | Bucket + account-level Public Access Block | LOW if account block on, else HIGH | **Yes, after approval** (all four flags true) |
| `S3_ACCOUNT_PAB_INCOMPLETE` | Account-level Public Access Block | HIGH | No: account-wide blast radius |
| `EC2_WORLD_SSH` / `EC2_WORLD_RDP` | SG ingress 22/3389 from `0.0.0.0/0` or `::/0` | HIGH | No |
| `IAM_OLD_ACTIVE_KEY` | Active key older than threshold | MEDIUM | No |
| `RDS_PUBLIC_ACCESS` | `PubliclyAccessible` | MEDIUM | No |
| `CLOUDTRAIL_NO_MULTI_REGION` | Trail metadata in scope | MEDIUM | No |
| `ASFF_*` | Security Hub CSPM imported findings | Source severity | **Never**: untrusted provenance |

Findings signal posture, not proven exposure. An incomplete bucket-level setting does not mean any
object was public; the severity model says so explicitly when the account-level block mitigates it.

## Verification

| Layer | What is checked | How |
|---|---|---|
| Python | Detections, local engine, cloud handlers, ingestion, approval API, dashboard snapshots | `pytest` (see current test output) |
| AWS APIs | Cross-account AssumeRole, DynamoDB conditions, S3/S3 Control calls | moto multi-account emulation |
| Workflow | The deployed `remediation.asl.json` executed against the real handlers (approve, reject, timeout, drift, forged, retry exhaustion) | `tests/asl_runner.py` |
| Test quality | Fourteen security behaviours broken on purpose → each caught | mutation runs (see docs/security.md) |
| Infrastructure | IAM boundaries, workflow transitions, no retry on Execute, WORM audit | `terraform test` with mocked provider |
| IaC scanning | Checkov policy checks; exceptions justified in `.checkov.yaml` | CI |
| Packaging | Every Lambda handler imports from the exact files Terraform zips | `test_lambda_package.py` |

## CLI

```bash
# Offline / local
rahegate demo | scan-fixture | findings | triage --id ID [--deep-agent] | plan --id ID
rahegate approve --id ID --by NAME --reason TEXT | remediate ... --execute | report | verify-audit
rahegate eval-injection [--live] [--no-fence]

# AWS
rahegate scan-aws --profile P [--role-arn ARN --external-id ID]   # read-only, cross-account
rahegate cloud-pending                                            # SigV4 to the approval URL
rahegate cloud-approve --approval-id ID --reason TEXT
rahegate cloud-reject  --approval-id ID --reason TEXT
rahegate cloud-request --finding-id ID                            # SigV4 to the request URL; you can't approve it yourself
```

## AI investigation: advisory only

The optional Deep Agents analyst runs in a credential-free process with two read-only tools. Text
RaheGate didn't generate is passed as `untrusted_external_text`. `rahegate eval-injection`
runs nine payloads (direct override, fake authority, tool steering, secret exfiltration, harmful
advice, delimiter break, false-positive push, obfuscation, baseline) and reports separately:

1. **Authorization blocked**: deterministic, 9/9 offline. Even a "persuaded" approval is refused.
2. **Model followed the injection**: canary-token scoring, requires `--live`.
3. **Model cited evidence**: requires `--live`.

Blocking a forbidden action proves the authorization design. It does not prove the model detected the attack.

## Repository layout

```text
src/rahegate/
  detections/   aws_inventory.py  cross_account.py   detection + read-only collection
  remediation.py                                      shared policy gate + live evidence re-derivation
  cloud/         store.py audit.py telemetry.py       DynamoDB invariants, Object Lock audit, EMF metrics
  handlers/      scanner ingest preflight request_approval approval_api execute verify record_outcome
  agent.py  injection_eval.py                         advisory agent + injection experiment
  store.py  cli.py  reporting.py  triage.py           local mode
deploy/terraform/
  modules/security_pipeline/   (+ tests/security_invariants.tftest.hcl)
  modules/workload_roles/
  envs/lab/
docs/   architecture · security · iam-permissions · case-study-s3 · roadmap
tests/  pytest suites (local, cloud/moto, injection, packaging)
```

## Safety

Only scan or change accounts you own. Keep the account-level S3 block on in the lab, never allowlist
production buckets, and never run the LLM agent with AWS credentials. See [SECURITY.md](SECURITY.md).

**License:** MIT. Educational reference implementation; not an official Amazon or AWS tool.
