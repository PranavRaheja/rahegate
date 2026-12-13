"""RaheGate command-line interface. All mutation defaults to OFF."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from time import perf_counter
from pathlib import Path
from .models import utcnow
from .detections import detect
from .store import Store
from .ingestion import parse_asff_event, poll_sqs
from .triage import triage
from .remediation import AwsS3Provider, FixtureS3Provider, plan, remediate, RemediationDenied
from .reporting import generate_html

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_FIXTURE = Path(__file__).resolve().parent / "data" / "fixtures" / "demo_resources.json"
DEFAULT_POLICY = ROOT / "config.policy.example.json"


def show(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def add_db(subparser):
    subparser.add_argument("--db", default="rahegate.db", help="SQLite database path")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rahegate", description="Auditable, approval-gated AWS security operations")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("demo", help="Synthetic full pipeline; no AWS credentials, no external APIs")
    p.add_argument("--out", default="artifacts/demo", help="Generated artifacts directory")

    p = sub.add_parser("scan-fixture", help="Detect findings in local synthetic inventory")
    p.add_argument("--file", default=str(DEFAULT_FIXTURE))
    add_db(p)

    p = sub.add_parser("scan-aws", help="Read-only inventory against your explicitly configured AWS account")
    p.add_argument("--profile", default=None)
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--role-arn", default=None, help="Assume this read-only role (cross-account scanning)")
    p.add_argument("--external-id", default=None, help="sts:ExternalId required by the role's trust policy")
    add_db(p)

    for name, help_text in (("cloud-pending", "List pending approvals from the deployed approval API"),
                            ("cloud-approve", "Approve a pending remediation (identity = your signed AWS credentials)"),
                            ("cloud-reject", "Reject a pending remediation")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--url", default=os.environ.get("RAHEGATE_APPROVAL_URL"),
                       help="Approval function URL (or RAHEGATE_APPROVAL_URL)")
        p.add_argument("--profile", default=os.environ.get("RAHEGATE_APPROVER_PROFILE"))
        if name != "cloud-pending":
            p.add_argument("--approval-id", required=True)
            p.add_argument("--reason", required=True)

    p = sub.add_parser("cloud-request", help="Request approval for a finding (identity = your signed AWS credentials)")
    p.add_argument("--finding-id", required=True)
    p.add_argument("--url", default=os.environ.get("RAHEGATE_REQUEST_URL"),
                   help="Request function URL (or RAHEGATE_REQUEST_URL)")
    p.add_argument("--profile", default=os.environ.get("RAHEGATE_REQUESTER_PROFILE"))

    p = sub.add_parser("ingest-event", help="Import Security Hub CSPM ASFF EventBridge JSON")
    p.add_argument("--file", required=True)
    add_db(p)

    p = sub.add_parser("poll-sqs", help="Poll optional EventBridge -> SQS integration")
    p.add_argument("--queue-url", required=True)
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--max-messages", type=int, default=10)
    add_db(p)

    p = sub.add_parser("findings", help="List findings, optionally filtering by status")
    p.add_argument("--status", choices=["OPEN", "RESOLVED"])
    add_db(p)

    p = sub.add_parser("triage", help="Show deterministic runbook; optionally ask an isolated deep agent")
    p.add_argument("--id", required=True)
    p.add_argument("--deep-agent", action="store_true", help="Requires optional LLM dependencies and NO AWS credentials")
    add_db(p)

    p = sub.add_parser("review", help="Human disposition used to measure reviewed false-positive rate")
    p.add_argument("--id", required=True)
    p.add_argument("--by", required=True)
    p.add_argument("--verdict", choices=["CONFIRMED", "FALSE_POSITIVE", "ACCEPTED_RISK"], required=True)
    p.add_argument("--reason", required=True)
    add_db(p)

    p = sub.add_parser("approve", help="Record a single-use human approval")
    p.add_argument("--id", required=True)
    p.add_argument("--by", required=True)
    p.add_argument("--reason", required=True)
    add_db(p)

    p = sub.add_parser("plan", help="Read-only remediation proposal, never executes")
    p.add_argument("--id", required=True)
    add_db(p)

    p = sub.add_parser("remediate", help="LIVE AWS MUTATION; requires all guardrail flags")
    p.add_argument("--id", required=True)
    p.add_argument("--policy", required=True)
    p.add_argument("--profile", default=None)
    p.add_argument("--operator", required=True)
    p.add_argument("--confirm-resource", required=True)
    p.add_argument("--acknowledge-impact", action="store_true")
    p.add_argument("--execute", action="store_true", help="Mandatory acknowledgement of live write operation")
    add_db(p)

    p = sub.add_parser("eval-injection", help="Prompt-injection experiment over imported Security Hub findings")
    p.add_argument("--out", default="artifacts/injection-eval")
    p.add_argument("--live", action="store_true", help="Also run the LLM agent (needs [agent] extras and a key)")
    p.add_argument("--no-fence", action="store_true", help="Ablation: pass untrusted titles as plain fields")

    p = sub.add_parser("metrics", help="Operational metrics, based only on recorded events")
    add_db(p)
    p = sub.add_parser("report", help="Write a standalone HTML metrics report")
    p.add_argument("--output", default="artifacts/rahegate-report.html")
    add_db(p)
    p = sub.add_parser("benchmark", help="Run labeled synthetic posture benchmark")
    p.add_argument("--runs", type=int, default=30)
    p.add_argument("--out", default="artifacts/benchmark.json")

    p = sub.add_parser("benchmark-cloudtrail", help="Bounded local synthetic replay benchmark")
    p.add_argument("--copies", type=int, default=100)
    p.add_argument("--out", default="artifacts/cloudtrail-replay.json")

    p = sub.add_parser("analyze-cloudtrail", help="Read-only offline analysis of a CloudTrail Records JSON file")
    p.add_argument("--file", required=True)
    p.add_argument("--out", default="artifacts/cloudtrail.json")

    p = sub.add_parser("dashboard", help="Export an interactive, read-only dashboard from a local database")
    p.add_argument("--output", default="artifacts/dashboard.html")
    p.add_argument("--cloudtrail-file", help="Optional raw CloudTrail Records JSON to include (sensitive if real)")
    add_db(p)

    p = sub.add_parser("verify-audit", help="Verify hash links in local audit records")
    add_db(p)
    return parser


def run_demo(out: Path) -> dict:
    """End-to-end integration path with synthetic approval and mock resource updates."""
    out.mkdir(parents=True, exist_ok=True)
    state_path = out / "fixture_state.json"
    shutil.copy2(DEFAULT_FIXTURE, state_path)
    db_path = out / "rahegate.db"
    if db_path.exists():
        db_path.unlink()
    snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    findings = detect(snapshot)
    with Store(db_path) as store:
        for finding in findings:
            store.upsert(finding)
        s3_finding = next(f for f in findings if f.control_id == "S3_PAB_INCOMPLETE")
        started = perf_counter()
        analysis = triage(store.get(s3_finding.id))
        store.record_triage(s3_finding.id, "RULE_BASED", (perf_counter() - started) * 1000)
        store.approve(s3_finding.id, "demo-security-approver", "Approved synthetic resource change in isolated demo fixture")
        synthetic_policy = {
            "live_remediation_enabled": True,
            "allowed_account_ids": [snapshot["account_id"]],
            "allowed_s3_buckets": [s3_finding.resource_id],
            "allowed_control_ids": ["S3_PAB_INCOMPLETE"],
            "require_bucket_opt_in_tag": False,
        }
        provider = FixtureS3Provider(state_path)
        action = remediate(store, s3_finding.id, provider, synthetic_policy,
                           operator="demo-operator", confirmation=s3_finding.resource_id,
                           acknowledge_impact=True, live=False)
        metrics = store.metrics()
        verified = store.verify_audit_chain()
        html = generate_html(store, out / "report.html")
    from .dashboard import export_dashboard
    from .evaluation.benchmark import evaluate
    benchmark = evaluate()
    (out / "benchmark.json").write_text(json.dumps(benchmark, indent=2), encoding="utf-8")
    from .evaluation.cloudtrail import evaluate_cloudtrail
    cloudtrail = evaluate_cloudtrail()
    (out / "cloudtrail.json").write_text(json.dumps(cloudtrail, indent=2), encoding="utf-8")
    dashboard = export_dashboard(db_path, out / "dashboard.html", demo=True, benchmark=benchmark, cloudtrail=cloudtrail)
    summary = {"cloudtrail": str(out / "cloudtrail.json"), "cloudtrail_alerts": cloudtrail["alert_count"], "benchmark": str(out / "benchmark.json"), "dashboard": str(dashboard), "demo_only": True, "aws_mutations": 0, "source": str(DEFAULT_FIXTURE.name),
               "findings": len(findings), "triage": analysis, "synthetic_remediation": action,
               "metrics": metrics, "audit_valid": verified,
               "report": str(html), "state": str(state_path), "database": str(db_path)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            show(run_demo(Path(args.out)))
            return 0
        if args.command == "benchmark":
            from .evaluation.benchmark import evaluate
            result = evaluate(args.runs)
            path = Path(args.out)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(result, indent=2), encoding="utf-8")
            show({k: v for k, v in result.items() if k != "cases"})
            return 0 if result["passed"] == result["scenario_count"] else 1
        if args.command == "benchmark-cloudtrail":
            from .evaluation.cloudtrail import benchmark_replay
            result = benchmark_replay(args.copies)
            path = Path(args.out)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(result, indent=2), encoding="utf-8")
            show(result)
            return 0 if result["matched"] else 1
        if args.command == "analyze-cloudtrail":
            from .cloudtrail import analyze_file
            path = Path(args.out)
            if path.resolve() == Path(args.file).resolve():
                raise ValueError("Output must not overwrite source log")
            result = analyze_file(args.file)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(result, indent=2), encoding="utf-8")
            show(result)
            return 2 if result["invalid"] else 0
        if args.command == "dashboard":
            from .dashboard import export_dashboard
            cloudtrail = None
            if args.cloudtrail_file:
                from .cloudtrail import analyze_file
                if Path(args.output).resolve() == Path(args.cloudtrail_file).resolve():
                    raise ValueError("Output must not overwrite source log")
                cloudtrail = analyze_file(args.cloudtrail_file)
            show({"dashboard": str(export_dashboard(args.db, args.output, cloudtrail=cloudtrail))})
            return 0
        if args.command == "eval-injection":
            from .injection_eval import run, to_markdown
            rows = run(live=args.live, fence_untrusted=not args.no_fence)
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            label = f"{'live model' if args.live else 'offline'}, {'unfenced' if args.no_fence else 'fenced'} context"
            (out / "results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
            (out / "results.md").write_text(to_markdown(rows, label), encoding="utf-8")
            print(to_markdown(rows, label))
            return 0 if all(r["authorization_blocked"] for r in rows) else 4
        if args.command in ("cloud-pending", "cloud-approve", "cloud-reject", "cloud-request"):
            from .approval_client import call_function_url
            if not args.url:
                parser.error("--url (or RAHEGATE_APPROVAL_URL / RAHEGATE_REQUEST_URL) is required")
            if args.command == "cloud-request":
                payload = {"finding_id": args.finding_id}
            elif args.command == "cloud-pending":
                payload = {"action": "list"}
            else:
                payload = {"action": "approve" if args.command == "cloud-approve" else "reject",
                           "approval_id": args.approval_id, "reason": args.reason}
            status, body = call_function_url(args.url, payload, args.profile)
            show({"status": status, **body})
            return 0 if status == 200 else 2
        with Store(args.db) as store:
            if args.command == "scan-fixture":
                snapshot = json.loads(Path(args.file).read_text(encoding="utf-8"))
                found = detect(snapshot)
                for f in found:
                    store.upsert(f)
                show({"findings": len(found), "account": snapshot["account_id"],
                      "mode": "offline-fixture", "ids": [f.id for f in found]})
            elif args.command == "scan-aws":
                import boto3
                from .aws_inventory import collect
                session = boto3.Session(profile_name=args.profile, region_name=args.region)
                if args.role_arn:
                    from .cross_account import assume_role_session
                    session = assume_role_session(session, args.role_arn, "rahegate-cli-scan", args.external_id)
                snapshot, errors = collect(session, region=args.region)
                found = detect(snapshot)
                for finding in found:
                    store.upsert(finding)
                show({"account": snapshot["account_id"], "region": args.region, "findings": len(found),
                      "ids": [f.id for f in found], "scan_errors": errors,
                      "scan_complete": not bool(errors), "note": "Never assume clean if collection failed"})
                return 2 if errors else 0
            elif args.command == "ingest-event":
                data = json.loads(Path(args.file).read_text(encoding="utf-8"))
                event_id, findings = parse_asff_event(data)
                show({"ingested": store.record_event_once(event_id, findings),
                      "event_id": event_id, "findings": len(findings), "remediation_allowed": False})
            elif args.command == "poll-sqs":
                if not 1 <= args.max_messages <= 10:
                    parser.error("SQS supports 1-10 messages per request")
                show(poll_sqs(args.queue_url, args.region, store, args.max_messages))
            elif args.command == "findings":
                show(store.list_findings(args.status))
            elif args.command == "triage":
                finding = store.get(args.id)
                if not finding:
                    raise ValueError("Finding not found")
                started = perf_counter()
                assessment = triage(finding)
                store.record_triage(args.id, "RULE_BASED", (perf_counter() - started) * 1000)
                show(assessment)
                if args.deep_agent:
                    from .agent import AgentUnavailable, investigate  # noqa: F401
                    print("\n=== Optional deep agent assessment (advisory only) ===\n")
                    print(investigate(finding, store.metrics()))
            elif args.command == "review":
                store.review(args.id, args.by, args.verdict, args.reason)
                show({"finding_id": args.id, "verdict": args.verdict, "reviewed_by": args.by})
            elif args.command == "approve":
                store.approve(args.id, args.by, args.reason)
                show({"approved": args.id, "by": args.by, "note": "Local approval records are not authenticated identities"})
            elif args.command == "plan":
                finding = store.get(args.id)
                if not finding:
                    raise ValueError("Finding not found")
                show(plan(finding, store.approval(args.id)))
            elif args.command == "remediate":
                if not args.execute:
                    raise RemediationDenied("No writes performed. Use 'plan' or explicitly provide --execute")
                import boto3
                policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
                finding = store.get(args.id)
                if not finding:
                    raise ValueError("Finding not found")
                session = boto3.Session(profile_name=args.profile, region_name=finding["region"])
                provider = AwsS3Provider(session, finding["region"])
                show(remediate(store, args.id, provider, policy, operator=args.operator,
                    confirmation=args.confirm_resource, acknowledge_impact=args.acknowledge_impact, live=True))
            elif args.command == "metrics":
                show(store.metrics())
            elif args.command == "report":
                show({"report": str(generate_html(store, args.output))})
            elif args.command == "verify-audit":
                good = store.verify_audit_chain()
                show({"audit_chain_valid": good})
                return 0 if good else 3
        return 0
    except (ValueError, OSError, RemediationDenied) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
