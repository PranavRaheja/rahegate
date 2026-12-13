# Deployment and growth plan

RaheGate is a modular application with a serverless AWS execution architecture. The local
CLI is a convenient development and evaluation boundary, not a production monolith.

| Component | Current responsibility | Growth path |
|---|---|---|
| Inventory and ingestion | AWS inventory snapshots and Security Hub input | Add independently tested source adapters and CloudTrail event normalization |
| Detection | Five rule-family modules exposing a stable aggregate detection interface | Add per-source rules, then correlation with bounded event windows and deduplication |
| Evaluation | Hand-labeled posture scenarios; metrics and JSON evidence | Add independent test datasets, event fixtures, drift and scale tests |
| Investigation | Deterministic runbooks, optional agent | Evaluate evidence citations, prompt injection and refusal; no write capability |
| Response | Approval, least-privilege execution, independent verification | Add one separately scoped security-group handler, with tests for impact and drift |
| Storage and audit | Local SQLite; cloud DynamoDB/S3 audit | Indexed account/status/time read model; retain immutable cloud audit |
| Presentation | Dashboard pages separated from snapshot exporter | Private, paginated read API; dashboard never holds AWS credentials |

## Three presentation modes

1. **Local (implemented):** static interactive HTML export, no server or AWS credentials.
2. **Public synthetic demo (planned):** publish only the synthetic demonstration HTML at a static
   host such as GitHub Pages. No real account IDs, findings, identities or audit payloads.
3. **Private live analyst console (planned):** authenticated web UI behind CloudFront and a
   private origin, identity provider, API Gateway/Lambda read-only API, scoped read model in
   DynamoDB, account RBAC, pagination, freshness labels and explicit tenant isolation. The existing
   signed approval API remains separate. No direct browser-to-AWS write credentials.

Scale the detection/ingestion and response paths independently; use queue backpressure, idempotent
event handling, bounded concurrency and DLQ monitoring. Do not claim throughput at AWS scale from
the local detector microbenchmark. Measure API latency, queue lag, time to verified resolution,
cost per workload, and unauthorized-action refusal on a real sandbox before claiming them.

## Evidence roadmap

- **CloudTrail**: label risky IAM changes, root events, logging tampering and suspicious event
  sequences, including benign lookalikes. Report precision, recall, deduplication and correlation.
- **Security-group remediation**: independent validation of scoped revocation, authorized success,
  denied unauthorized attempts, stale evidence, replay, and verification. No automatic broad rule deletion.
- **Agent evaluation**: measure grounded conclusions and injection resistance on labeled inputs;
  distinguish deterministic authorization tests from actual model behavior.
- **Scale**: test increasing event volumes with repeatable workload and environment records.
